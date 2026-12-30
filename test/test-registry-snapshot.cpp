/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <set>

#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "block/mc-config.h"
#include "crypto/pq/pq-bytes.h"
#include "crypto/pq/pq-consensus.h"
#include "quic/quic-sender.h"
#include "smc-envelope/SmartContract.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/base64.h"
#include "td/utils/filesystem.h"
#include "td/utils/tests.h"
#include "validator/registry-snapshot.h"
#include "validator/registry-status.h"
#include "validator/registry-watcher.hpp"
#include "vm/boc.h"

using namespace tos;
using namespace tos::validator;
using Status = RegistryTable::Status;
using State = RegistryRow::State;

namespace {

constexpr td::uint32 kPublicIp = 0x08080808, kPrivateIp = 0x0a000001;
constexpr td::uint64 kCoin = 1000000000;

td::Bits256 id(unsigned n) {
  td::Bits256 result = td::Bits256::zero();
  result.data()[0] = static_cast<unsigned char>(n >> 8);
  result.data()[1] = static_cast<unsigned char>(n);
  result.data()[2] = 0x55;
  return result;
}

adnl::AdnlNodeIdShort adnl_id(unsigned n) {
  return adnl::AdnlNodeIdShort{id(n)};
}

std::string source_file(const std::string &path) {
  return (std::filesystem::path(__FILE__).parent_path().parent_path() / path).string();
}

struct Member {
  unsigned validator;
  unsigned adnl;
  td::uint64 weight = 1;
};

td::Ref<vm::Cell> set_header_and_list(td::uint64 total, td::uint64 weight, td::Ref<vm::Cell> list) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x12, 8) && cb.store_long_bool(1, 32) && cb.store_long_bool(1 << 30, 32) &&
        cb.store_long_bool(total, 16) && cb.store_long_bool(total, 16) && cb.store_long_bool(weight, 64) &&
        cb.store_maybe_ref(std::move(list)));
  return cb.finalize();
}

td::Ref<vm::Cell> validator_set(const std::vector<Member> &members) {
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

td::Ref<vm::Cell> registry_param(const StdSmcAddress &address) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(1, 8) && cb.store_bits_bool(address.cbits(), 256));
  return cb.finalize();
}

struct TableRow {
  td::uint32 ip = 0;
  int port = 0;
  unsigned operator_id = 0;
};

td::Ref<vm::Cell> registry_data(const std::map<unsigned, TableRow> &rows, td::uint32 salt = 0,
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
td::Ref<vm::Cell> relay_list(const std::map<unsigned, TableRow> &rows) {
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

td::Ref<vm::Cell> contract_code() {
  static const auto code = [] {
    std::map<std::string, std::string> codes;
    auto with_tvm_code = [&](std::string name, std::string base64) { codes[name] = std::move(base64); };
#include "smartcont/auto/validator-registry-code.cpp"
    return vm::std_boc_deserialize(td::base64_decode(codes.at("validator-registry")).move_as_ok()).move_as_ok();
  }();
  return code;
}

StdSmcAddress registry_address(td::uint32 salt = 0) {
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

const std::vector<Member> kFour = {{1, 101, 10}, {2, 102, 20}, {3, 103, 30}, {4, 104, 40}};
const std::map<unsigned, TableRow> kFourRows = {
    {1, {kPublicIp, 1001, 11}}, {2, {kPublicIp, 1002, 12}}, {3, {kPublicIp, 1003, 13}}, {4, {kPublicIp, 1004, 14}}};

State state_of(const RegistrySnapshot &snapshot, unsigned validator) {
  auto row = snapshot.find(ValidatorId{id(validator)});
  CHECK(row);
  return row->state;
}

// Runs the compiled contract on the TVM with the configuration of `chain`.
void send_register(Chain &chain, unsigned sender, unsigned validator, unsigned operator_id, td::uint32 ip, int port) {
  auto &account = chain.registry();
  vm::CellBuilder body;
  CHECK(body.store_long_bool(0x52454731, 32) && body.store_long_bool(7, 64) &&
        body.store_bits_bool(id(validator).cbits(), 256) && body.store_bits_bool(id(operator_id).cbits(), 256) &&
        body.store_long_bool(ip, 32) && body.store_long_bool(port, 16));
  std::shared_ptr<const block::Config> config = chain.config(block::Config::needCapabilities);
  auto contract = SmartContract::create({account.code, account.data});
  auto answer = contract.write().send_internal_message(
      body.finalize(), SmartContract::Args{}
                           .set_now(2000)
                           .set_config(config)
                           .set_amount(kCoin)
                           .set_balance(account.balance + kCoin)
                           .set_address(block::StdAddress{masterchainId, registry_address()})
                           .set_sender_address(block::StdAddress{masterchainId, id(sender)}));
  LOG_CHECK(answer.success) << "exit code " << answer.code;
  account.data = answer.new_state.data;
}

}  // namespace

TEST(RegistrySnapshot, addresses_follow_from_the_compiled_contract) {
  auto text = td::read_file_str(source_file("crypto/smartcont/validator-registry-vectors.json")).move_as_ok();
  auto json = td::json_decode(td::MutableSlice(text)).move_as_ok();
  auto &vectors = json.get_object();
  auto hash = [](td::JsonObject &object, td::Slice name) {
    td::Bits256 result;
    CHECK(result.from_hex(object.get_required_string_field(name).move_as_ok()) == 256);
    return result;
  };
  const auto &known = known_registries();
  ASSERT_EQ(1u, known.size());
  ASSERT_EQ(hash(vectors, "code_hash"), known[0].code_hash);
  ASSERT_EQ(vectors.get_required_int_field("code_depth").move_as_ok(), known[0].code_depth);
  ASSERT_EQ(known[0].code_hash, td::Bits256{contract_code()->get_hash().bits()});
  ASSERT_EQ(known[0].code_depth, contract_code()->get_depth());
  auto states = vectors.extract_required_field("initial_states", td::JsonValue::Type::Array).move_as_ok();
  ASSERT_EQ(2u, states.get_array().size());
  for (auto &state : states.get_array()) {
    auto salt = state.get_object().get_required_int_field("salt").move_as_ok();
    ASSERT_EQ(hash(state.get_object(), "address"), registry_address(salt));
  }
  ASSERT_EQ(0u, known[0].salt);
}

TEST(RegistrySnapshot, registered_members_are_read) {
  auto chain = Chain::with(kFour, kFourRows);
  auto snapshot = chain.read();
  ASSERT_TRUE(snapshot.status == Status::ok);
  ASSERT_EQ(registry_address(), snapshot.registry_address.value());
  ASSERT_EQ(100 * kCoin, snapshot.balance);
  ASSERT_EQ(4u, snapshot.rows.size());
  ASSERT_EQ(chain.block(), snapshot.mc_block);
  ASSERT_EQ(1001u, snapshot.mc_time);
  for (unsigned i = 1; i <= 4; i++) {
    auto row = snapshot.find(ValidatorId{id(i)});
    ASSERT_TRUE(row && row->state == State::ok);
    ASSERT_EQ(id(10 + i), row->operator_id);
    ASSERT_EQ(PSTRING() << "8.8.8.8:" << 1000 + i,
              PSTRING() << row->endpoint->get_ip_str() << ":" << row->endpoint->get_port());
    ASSERT_TRUE(row->seats[1] && row->seats[1]->adnl_id == adnl_id(100 + i));
    ASSERT_TRUE(!row->seats[0] && !row->seats[2]);
  }
  ASSERT_EQ(4u, snapshot.totals_of(RegistrySet::current).members);
  ASSERT_EQ(0u, snapshot.totals_of(RegistrySet::next).members);
  ASSERT_TRUE(snapshot.usable_for(chain.block()));
  ASSERT_TRUE(snapshot.find(ValidatorId{id(5)}) == nullptr);
}

// A network without parameter 46 behaves as before: nothing is read, nobody has an address.
TEST(RegistrySnapshot, nothing_is_read_while_the_parameter_is_absent) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.params.erase(46);
  auto absent = chain.read();
  chain.params[46] = registry_param(StdSmcAddress::zero());
  auto zero = chain.read();
  for (const auto &snapshot : {absent, zero}) {
    ASSERT_TRUE(snapshot.status == Status::unset);
    ASSERT_TRUE(!snapshot.usable_for(chain.block()));
    ASSERT_TRUE(!snapshot.registry_address);
    ASSERT_EQ(0u, snapshot.balance);
    ASSERT_EQ(4u, snapshot.rows.size());
    ASSERT_TRUE(state_of(snapshot, 1) == State::missing);
    ASSERT_TRUE(snapshot.addresses().empty());
    ASSERT_EQ(4u, snapshot.totals_of(RegistrySet::current).members);
  }
}

// This version reads the rows of the validators only.
TEST(RegistrySnapshot, a_list_of_relays_changes_nothing) {
  auto chain = Chain::with(kFour, kFourRows);
  auto without = chain.read();
  vm::Dictionary relays{256};
  CHECK(relays.set_builder(id(77), vm::CellBuilder{}.store_long(kPublicIp, 32).store_long(5, 16).store_zeroes(288)));
  chain.registry().data = registry_data(kFourRows, 0, relays.get_root_cell());
  auto with = chain.read();
  ASSERT_TRUE(with.status == Status::ok);
  ASSERT_EQ(4u, with.addresses().size());
  ASSERT_TRUE(with.addresses() == without.addresses());
}

// The code is right in every one of these, so checking the code hash alone would accept them.
TEST(RegistrySnapshot, a_contract_at_another_address_is_refused) {
  auto expect_refused = [](Chain chain, const StdSmcAddress &address, td::Ref<vm::Cell> data) {
    chain.contracts[address] = Chain::Account{Chain::Account::Kind::active, contract_code(), std::move(data)};
    chain.params[46] = registry_param(address);
    auto snapshot = chain.read();
    ASSERT_TRUE(snapshot.status == Status::wrong_contract);
    ASSERT_EQ(address, snapshot.registry_address.value());
    ASSERT_EQ(0u, snapshot.balance);
    ASSERT_TRUE(snapshot.addresses().empty());
  };
  auto chain = Chain::with(kFour, {});
  td::Bits256 prefilled;
  CHECK(prefilled.from_hex("dcaa7249c6dff244ccb1cf8b9de4578af52a69e2a9ff314f8ca8a68065f99743") == 256);
  expect_refused(chain, prefilled, registry_data(kFourRows));
  // A salt that this version does not know yet.
  expect_refused(chain, registry_address(1), registry_data(kFourRows, 1));
}

TEST(RegistrySnapshot, every_known_deployment_is_accepted) {
  RegistryReadOptions options;
  options.deployments.push_back(options.deployments[0]);
  options.deployments[1].salt = 1;
  auto chain = Chain::with(kFour, kFourRows);
  chain.contracts[registry_address(1)] =
      Chain::Account{Chain::Account::Kind::active, contract_code(), registry_data({{2, {kPublicIp, 5, 12}}}, 1)};
  ASSERT_EQ(4u, chain.read(options).addresses().size());
  chain.params[46] = registry_param(registry_address(1));
  auto second = chain.read(options);
  ASSERT_TRUE(second.status == Status::ok);
  ASSERT_EQ(1u, second.addresses().size());
}

TEST(RegistrySnapshot, a_contract_that_does_not_run_is_not_active) {
  auto chain = Chain::with(kFour, kFourRows);
  for (auto kind : {Chain::Account::Kind::uninit, Chain::Account::Kind::frozen}) {
    chain.registry().kind = kind;
    ASSERT_TRUE(chain.read().status == Status::not_active);
  }
  chain.contracts.clear();
  ASSERT_TRUE(chain.read().status == Status::not_active);
}

TEST(RegistrySnapshot, an_unreadable_state_never_stops_the_node) {
  auto good = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  auto expect_unreadable = [&](Chain chain, const char *what) {
    auto snapshot = chain.read(reader);
    LOG_CHECK(snapshot.status == Status::unreadable) << what << ": " << registry_status_name(snapshot.status);
    ASSERT_TRUE(snapshot.addresses().empty());
    // The next good state is read again.
    ASSERT_TRUE(good.read(reader).status == Status::ok);
  };
  auto with_data = [&](td::Ref<vm::Cell> data) {
    auto chain = good;
    chain.registry().data = std::move(data);
    return chain;
  };
  auto cell = [](std::function<void(vm::CellBuilder &)> fill, bool special = false) {
    vm::CellBuilder cb;
    fill(cb);
    return cb.finalize(special);
  };
  auto header = [](vm::CellBuilder &cb, int tag, int salt) {
    CHECK(cb.store_long_bool(tag, 8) && cb.store_long_bool(salt, 32) && cb.store_long_bool(4, 16));
  };
  auto empty = cell([](auto &) {});
  auto library = cell([](auto &cb) { CHECK(cb.store_long_bool(2, 8) && cb.store_zeroes_bool(256)); }, true);
  expect_unreadable(with_data(empty), "empty data");
  expect_unreadable(with_data(library), "library data");
  expect_unreadable(with_data(vm::CellBuilder::do_create_pruned_branch(registry_data(kFourRows), 1)), "pruned data");
  expect_unreadable(with_data({}), "no data");
  expect_unreadable(with_data(cell([&](auto &cb) {
                      header(cb, 1, 0);
                      cb.store_long(0, 2);
                    })),
                    "tag");
  expect_unreadable(with_data(registry_data(kFourRows, 1)), "salt");
  expect_unreadable(with_data(cell([&](auto &cb) {
                      header(cb, 2, 0);
                      cb.store_long(0, 3);
                    })),
                    "trailing bit");
  for (const auto &rows : {empty, library, cell([](auto &cb) { cb.store_ones(700); })}) {
    expect_unreadable(with_data(cell([&](auto &cb) {
                        header(cb, 2, 0);
                        cb.store_maybe_ref(rows);
                        cb.store_long(0, 1);
                      })),
                      "dictionary");
  }
  vm::Dictionary long_row{256};
  CHECK(long_row.set_builder(id(2), vm::CellBuilder{}.store_zeroes(305)));
  expect_unreadable(with_data(cell([&](auto &cb) {
                      header(cb, 2, 0);
                      cb.store_maybe_ref(long_row.get_root_cell());
                      cb.store_long(0, 1);
                    })),
                    "row size");
  auto code = good;
  code.registry().code = empty;
  expect_unreadable(code, "code");
  code.registry().code = {};
  expect_unreadable(code, "no code");
  auto param = good;
  param.params[46] = empty;
  expect_unreadable(param, "parameter 46");
  for (const auto &set : std::vector<td::Ref<vm::Cell>>{empty, library, set_header_and_list(4, 4, {})}) {
    for (int number : {32, 34, 36}) {
      auto sets = good;
      sets.params[number] = set;
      expect_unreadable(sets, "validator set");
    }
  }
  ASSERT_TRUE(reader.read(td::Ref<vm::Cell>{empty}, good.block(), 1, false).status == Status::unreadable);
  ASSERT_TRUE(reader.read(td::Ref<vm::Cell>{}, good.block(), 1, false).status == Status::unreadable);
  ASSERT_TRUE(reader.read(library, good.block(), 1, false).status == Status::unreadable);
}

TEST(RegistrySnapshot, a_set_that_is_too_large_is_refused_by_its_header) {
  // The list is garbage: a reader that unpacked the set first would report it as unreadable.
  auto garbage = vm::CellBuilder{}.store_ones(9).finalize();
  for (int number : {32, 34, 36}) {
    auto chain = Chain::with(kFour, kFourRows);
    chain.params[number] = set_header_and_list(22, 22, garbage);
    auto snapshot = chain.read();
    ASSERT_TRUE(snapshot.status == Status::too_many_members);
    ASSERT_TRUE(snapshot.rows.empty());
    ASSERT_EQ(registry_address(), snapshot.registry_address.value());
    ASSERT_TRUE(!snapshot.usable_for(chain.block()));
  }
  std::vector<Member> members;
  for (unsigned i = 1; i <= 21; i++) {
    members.push_back({i, 100 + i});
  }
  auto chain = Chain::with(members, kFourRows);
  for (unsigned i = 0; i < 21; i++) {
    members[i].validator += 21;
    members[i].adnl += 21;
  }
  chain.params[32] = validator_set(members);
  for (unsigned i = 0; i < 21; i++) {
    members[i].validator += 21;
    members[i].adnl += 21;
  }
  chain.params[36] = validator_set(members);
  auto largest = chain.read();
  ASSERT_TRUE(largest.status == Status::ok);
  ASSERT_EQ(63u, largest.rows.size());
  ASSERT_EQ(4u, largest.addresses().size());
}

TEST(RegistrySnapshot, an_alternate_set_makes_it_unusable_but_leaves_the_rows) {
  for (const auto &numbers : std::vector<std::vector<int>>{{35}, {37}, {35, 37}}) {
    auto chain = Chain::with(kFour, kFourRows);
    RegistryReader reader{{}};
    ASSERT_TRUE(chain.read(reader).usable_for(chain.block()));
    for (int number : numbers) {
      chain.params[number] = validator_set({{9, 109}});
    }
    auto snapshot = chain.read(reader);
    ASSERT_TRUE(snapshot.status == Status::ok);
    ASSERT_TRUE(snapshot.alternate_set);
    ASSERT_TRUE(!snapshot.usable_for(chain.block()));
    ASSERT_EQ(4u, snapshot.addresses().size());
    chain.params.erase(35);
    chain.params.erase(37);
    ASSERT_TRUE(chain.read(reader).usable_for(chain.block()));
  }
}

TEST(RegistrySnapshot, row_states) {
  auto chain = Chain::with(kFour, {{1, {0, 0, 11}}, {2, {kPrivateIp, 1, 12}}, {3, {kPublicIp, 0, 13}}});
  auto snapshot = chain.read();
  ASSERT_TRUE(state_of(snapshot, 1) == State::no_address);
  ASSERT_EQ(id(11), snapshot.find(ValidatorId{id(1)})->operator_id);
  ASSERT_TRUE(state_of(snapshot, 2) == State::bad_address);
  ASSERT_TRUE(bool(snapshot.find(ValidatorId{id(2)})->endpoint));
  ASSERT_TRUE(state_of(snapshot, 3) == State::bad_address);
  ASSERT_TRUE(state_of(snapshot, 4) == State::missing);
  ASSERT_TRUE(snapshot.addresses().empty());

  RegistryReadOptions options;
  options.allow_private = true;
  auto local = chain.read(options);
  ASSERT_TRUE(state_of(local, 2) == State::ok);
  ASSERT_TRUE(state_of(local, 3) == State::bad_address);
  ASSERT_EQ(1u, local.addresses().size());
}

TEST(RegistrySnapshot, a_deposit_or_a_freeze_alone_is_seen) {
  auto chain = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  chain.read(reader);
  chain.seqno++;
  chain.read(reader);
  ASSERT_EQ(1u, reader.decoded());
  chain.registry().balance += 5;
  ASSERT_EQ(100 * kCoin + 5, chain.read(reader).balance);
  chain.registry().kind = Chain::Account::Kind::frozen;
  ASSERT_TRUE(chain.read(reader).status == Status::not_active);
  chain.params.erase(46);
  ASSERT_TRUE(chain.read(reader).status == Status::unset);
}

// The hashes are the same, so what could not be read must not be remembered.
TEST(RegistrySnapshot, an_incomplete_state_is_read_again) {
  auto chain = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  auto data = chain.registry().data;
  ASSERT_TRUE(chain.read(reader).status == Status::ok);
  // The next state has a deposit, and of the data only the hash, as when it is not complete on disk.
  for (td::uint64 balance_after : {100 * kCoin, 100 * kCoin + 1}) {
    chain.registry().balance = 100 * kCoin + 1;
    chain.registry().data = vm::CellBuilder::create_pruned_branch(data, 1)->virtualize(0);
    ASSERT_EQ(data->get_hash(), chain.registry().data->get_hash());
    auto snapshot = chain.read(reader);
    ASSERT_TRUE(snapshot.status == Status::unreadable && !snapshot.usable_for(chain.block()));
    ASSERT_EQ(registry_address(), snapshot.registry_address.value());
    // Neither what was read before nor what could not be read is taken for this state.
    chain.registry().balance = balance_after;
    chain.registry().data = data;
    ASSERT_TRUE(chain.read(reader).status == Status::ok);
  }
}

TEST(RegistrySnapshot, catching_up_is_seen_without_a_change_on_the_chain) {
  auto chain = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  auto before = chain.read(reader, true);
  ASSERT_TRUE(before.dial_only && !before.usable_for(chain.block()));
  ASSERT_EQ(4u, before.addresses().size());
  auto after = chain.read(reader, false);
  ASSERT_TRUE(!after.dial_only && after.usable_for(chain.block()));
  ASSERT_EQ(1u, reader.decoded());
}

TEST(RegistrySnapshot, usable_for_one_block_only) {
  auto chain = Chain::with(kFour, kFourRows);
  auto snapshot = chain.read();
  ASSERT_TRUE(snapshot.usable_for(chain.block()));
  chain.seqno++;
  ASSERT_TRUE(!snapshot.usable_for(chain.block()));
  auto fork = snapshot.mc_block;
  fork.root_hash = id(77);
  ASSERT_TRUE(!snapshot.usable_for(fork));
}

TEST(RegistrySnapshot, an_older_snapshot_keeps_the_address_it_was_read_from) {
  auto chain = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  auto before = chain.read(reader);
  for (const auto &address : {registry_address(1), StdSmcAddress::zero(), registry_address()}) {
    chain.seqno++;
    chain.params[46] = registry_param(address);
    auto after = chain.read(reader);
    ASSERT_EQ(before.rows.size(), after.rows.size());
    ASSERT_EQ(!address.is_zero(), bool(after.registry_address));
    if (after.registry_address) {
      ASSERT_EQ(address, after.registry_address.value());
    }
    ASSERT_EQ(registry_address(), before.registry_address.value());
  }
}

TEST(RegistrySnapshot, new_transport_identities_keep_the_registered_address) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.params[36] = validator_set({{1, 201}, {2, 202}, {3, 203}, {4, 204}, {5, 205}});
  auto snapshot = chain.read();
  ASSERT_EQ(5u, snapshot.rows.size());
  auto addresses = snapshot.addresses();
  ASSERT_EQ(8u, addresses.size());
  for (unsigned i = 1; i <= 4; i++) {
    ASSERT_EQ(static_cast<int>(1000 + i), addresses.at(adnl_id(100 + i)).get_port());
    ASSERT_EQ(static_cast<int>(1000 + i), addresses.at(adnl_id(200 + i)).get_port());
  }
  ASSERT_EQ(5u, snapshot.totals_of(RegistrySet::next).members);
}

TEST(RegistrySnapshot, a_shared_transport_identity_goes_to_the_current_holder) {
  auto chain = Chain::with({{1, 100}}, kFourRows);
  chain.params[36] = validator_set({{2, 100}, {4, 110}});
  chain.params[32] = validator_set({{3, 110}});
  auto addresses = chain.read().addresses();
  ASSERT_EQ(2u, addresses.size());
  ASSERT_EQ(1001, addresses.at(adnl_id(100)).get_port());
  ASSERT_EQ(1004, addresses.at(adnl_id(110)).get_port());
}

TEST(RegistrySnapshot, what_the_contract_writes_is_what_is_read) {
  auto chain = Chain::with(kFour, {});
  // Two staking accounts open their rows for an operator; the first operator then registers.
  send_register(chain, 1, 1, 11, 0, 0);
  send_register(chain, 2, 2, 12, kPublicIp, 65535);
  auto opened = chain.read();
  ASSERT_TRUE(opened.status == Status::ok);
  ASSERT_TRUE(state_of(opened, 1) == State::no_address);
  ASSERT_TRUE(state_of(opened, 2) == State::ok);
  send_register(chain, 11, 1, 11, kPublicIp + 1, 30303);
  auto registered = chain.read();
  auto row = registered.find(ValidatorId{id(1)});
  ASSERT_TRUE(row->state == State::ok);
  ASSERT_EQ(id(11), row->operator_id);
  ASSERT_EQ("8.8.8.9", row->endpoint->get_ip_str().str());
  ASSERT_EQ(30303, row->endpoint->get_port());
  ASSERT_TRUE(state_of(registered, 2) == State::ok);
  send_register(chain, 11, 1, 11, 0, 0);
  ASSERT_TRUE(state_of(chain.read(), 1) == State::no_address);
}

namespace {

// So many relays in use, and so many that were removed.
std::map<unsigned, TableRow> relay_rows(unsigned in_use, unsigned removed) {
  std::map<unsigned, TableRow> rows;
  for (unsigned i = 0; i < in_use + removed; i++) {
    rows[501 + i] = i < in_use ? TableRow{kPublicIp + 1 + i, 2000, 21} : TableRow{};
  }
  return rows;
}

RegistrySnapshot with_relays(const std::map<unsigned, TableRow> &relays, RegistryReadOptions options = {}) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.registry().data = registry_data(kFourRows, 0, relay_list(relays));
  return chain.read(std::move(options));
}

}  // namespace

TEST(RegistryRelays, those_in_use_are_read) {
  for (auto [in_use, removed] : std::vector<std::pair<unsigned, unsigned>>{{0, 0}, {1, 0}, {0, 32}, {16, 16}}) {
    auto snapshot = with_relays(relay_rows(in_use, removed));
    ASSERT_TRUE(snapshot.status == Status::ok);
    ASSERT_EQ(in_use, snapshot.relays.size());
    for (unsigned i = 0; i < in_use; i++) {
      ASSERT_EQ(adnl_id(501 + i), snapshot.relays[i].adnl_id);
      ASSERT_TRUE(snapshot.relays[i].state == State::ok);
      ASSERT_EQ(kPublicIp + 1 + i, snapshot.relays[i].endpoint->get_ipv4());
      ASSERT_EQ(2000, snapshot.relays[i].endpoint->get_port());
    }
    // They are dialled like the members, and no member is lost by them.
    ASSERT_EQ(4 + in_use, snapshot.addresses().size());
    ASSERT_EQ(4u, snapshot.rows.size());
    ASSERT_TRUE(state_of(snapshot, 1) == State::ok);
  }
}

// The contract cannot write such a list, so nothing in the table can be relied on.
TEST(RegistryRelays, a_list_that_cannot_be_is_unreadable) {
  auto check = [](td::Ref<vm::Cell> relays) {
    auto chain = Chain::with(kFour, kFourRows);
    chain.registry().data = registry_data(kFourRows, 0, std::move(relays));
    auto snapshot = chain.read();
    ASSERT_TRUE(snapshot.status == Status::unreadable);
    ASSERT_TRUE(snapshot.relays.empty() && snapshot.addresses().empty());
    ASSERT_TRUE(state_of(snapshot, 1) == State::missing);
  };
  check(relay_list(relay_rows(17, 0)));
  check(relay_list(relay_rows(1, 32)));
  check(relay_list(relay_rows(0, 33)));
  for (unsigned bits : {0u, 32u + 16 + 256 + 31, 32u + 16 + 256 + 33}) {
    vm::Dictionary dict{relay_list(relay_rows(2, 0)), 256};
    vm::CellBuilder cb;
    CHECK(cb.store_ones_bool(bits) && dict.set_builder(id(502), cb));
    check(dict.get_root_cell());
  }
}

TEST(RegistryRelays, an_unusable_address_is_not_dialled) {
  const std::map<unsigned, TableRow> rows{{501, {kPrivateIp, 2000, 21}},
                                          {502, {0, 0, 21}},
                                          {503, {kPublicIp, 0, 21}},
                                          {504, {0, 2000, 21}},
                                          {505, {0xe0000001, 2000, 21}}};
  auto snapshot = with_relays(rows);
  ASSERT_TRUE(snapshot.status == Status::ok);
  ASSERT_EQ(5u, snapshot.relays.size());
  for (const auto &relay : snapshot.relays) {
    ASSERT_TRUE(relay.state == (relay.adnl_id == adnl_id(502) ? State::no_address : State::bad_address));
  }
  ASSERT_EQ(4u, snapshot.addresses().size());
  RegistryReadOptions options;
  options.allow_private = true;
  snapshot = with_relays(rows, options);
  ASSERT_EQ(5u, snapshot.addresses().size());
  ASSERT_EQ(kPrivateIp, snapshot.addresses().at(adnl_id(501)).get_ipv4());
}

TEST(RegistryRelays, a_member_goes_before_a_relay_with_its_identity) {
  auto snapshot = with_relays({{101, {kPublicIp + 9, 2000, 21}}});
  ASSERT_EQ(1u, snapshot.relays.size());
  ASSERT_EQ(4u, snapshot.addresses().size());
  ASSERT_EQ(1001, snapshot.addresses().at(adnl_id(101)).get_port());
  // Without an address of its own it is reached at the one of the relay.
  auto chain = Chain::with(kFour, {});
  chain.registry().data = registry_data({}, 0, relay_list({{101, {kPublicIp + 9, 2000, 21}}}));
  ASSERT_EQ(2000, chain.read().addresses().at(adnl_id(101)).get_port());
}

TEST(RegistryRelays, certificates_are_signed_by_a_current_list_only) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.registry().data = registry_data(kFourRows, 0, relay_list(relay_rows(2, 1)));
  const std::set<adnl::AdnlNodeIdShort> configured{adnl_id(502), adnl_id(900)};
  const std::set<adnl::AdnlNodeIdShort> with_the_list{adnl_id(501), adnl_id(502), adnl_id(900)};
  RegistryReader reader{{}};
  auto old = chain.read(reader, true);
  ASSERT_EQ(2u, old.relays.size());
  ASSERT_TRUE(certificate_targets(configured, old) == configured);
  ASSERT_TRUE(certificate_targets(configured, chain.read(reader)) == with_the_list);
  // Another validator set does not make the list an old one.
  chain.params[35] = chain.params[34];
  auto alternate = chain.read(reader);
  ASSERT_TRUE(alternate.alternate_set);
  ASSERT_TRUE(certificate_targets(configured, alternate) == with_the_list);
}

TEST(RegistryRelays, a_change_of_the_list_is_noticed) {
  RegistryReader reader{{}};
  auto chain = Chain::with(kFour, kFourRows);
  ASSERT_TRUE(chain.read(reader).relays.empty());
  chain.registry().data = registry_data(kFourRows, 0, relay_list(relay_rows(2, 0)));
  ASSERT_EQ(2u, chain.read(reader).relays.size());
  chain.registry().data = registry_data(kFourRows, 0, relay_list(relay_rows(1, 1)));
  ASSERT_EQ(1u, chain.read(reader).relays.size());
  chain.registry().kind = Chain::Account::Kind::frozen;
  ASSERT_TRUE(chain.read(reader).relays.empty());
}

// The rows of the vectors of the contract, which its own tests write by its messages.
TEST(RegistryRelays, the_vectors_of_the_contract_are_read) {
  auto text = td::read_file_str(source_file("crypto/smartcont/validator-registry-vectors.json")).move_as_ok();
  auto json = td::json_decode(td::MutableSlice(text)).move_as_ok();
  auto relay = json.get_object().extract_required_field("relay", td::JsonValue::Type::Object).move_as_ok();
  auto &object = relay.get_object();
  auto hex = [&](td::Slice name) {
    td::Bits256 result;
    CHECK(result.from_hex(object.get_required_string_field(name).move_as_ok()) == 256);
    return result;
  };
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0xcb007107, 32) && cb.store_long_bool(30303, 16) &&
        cb.store_bits_bool(hex("operator").cbits(), 256) &&
        cb.store_long_bool(object.get_required_long_field("created_at").move_as_ok(), 32));
  vm::Dictionary dict{256};
  CHECK(dict.set_builder(hex("adnl_id"), cb));
  // The hash is that of the whole data of the contract, with the row of one account beside the relay.
  vm::CellBuilder row;
  CHECK(row.store_long_bool(0xcb007107, 32) && row.store_long_bool(30303, 16) &&
        row.store_bits_bool(hex("operator").cbits(), 256));
  td::Bits256 account = td::Bits256::zero();
  account.as_slice()[0] = 0x55;
  vm::Dictionary rows{256};
  CHECK(rows.set_builder(account, row));
  vm::CellBuilder data;
  CHECK(data.store_long_bool(2, 8) && data.store_long_bool(0, 32) && data.store_long_bool(1, 16) &&
        data.store_maybe_ref(rows.get_root_cell()) && data.store_maybe_ref(dict.get_root_cell()));
  ASSERT_EQ(hex("table_hash"), td::Bits256{data.finalize()->get_hash().bits()});
  auto chain = Chain::with(kFour, kFourRows);
  chain.registry().data = registry_data(kFourRows, 0, dict.get_root_cell());
  auto snapshot = chain.read();
  ASSERT_EQ(1u, snapshot.relays.size());
  ASSERT_EQ(hex("adnl_id"), snapshot.relays[0].adnl_id.bits256_value());
  ASSERT_EQ("203.0.113.7", snapshot.relays[0].endpoint->get_ip_str().str());
}

TEST(RegistrySnapshot, a_whole_state_is_read_like_its_parts) {
  auto chain = Chain::with(kFour, kFourRows);
  RegistryReader reader{{}};
  auto snapshot = reader.read(chain.root(), chain.block(), 1001, false);
  ASSERT_TRUE(snapshot.status == Status::ok);
  ASSERT_EQ(4u, snapshot.addresses().size());
  ASSERT_TRUE(snapshot.usable_for(chain.block()));
}

namespace {

// A node with the heights and block age given, classified as the manager classifies it.
struct SyncedNode {
  RegistryCatchUp catch_up;
  startup_catchup::SyncInputs in{.masterchain_seqno = 1000, .shard_client_seqno = 1000, .known_key_block_seqno = 900};
  bool validates = true;

  bool dial_only(double now, double block_age = 1) {
    in.now = 1'000'000 + now;
    in.block_unix_time = in.now - block_age;
    auto reason = startup_catchup::classify_sync_after_catchup(in, true, [&] { return validates; });
    return catch_up.dial_only(reason, false, in.masterchain_seqno, in.known_key_block_seqno, td::Timestamp::at(now));
  }
  void apply(BlockSeqno seqno) {
    in.masterchain_seqno = in.shard_client_seqno = seqno;
  }
};

constexpr double kStaleAge = 100;

}  // namespace

TEST(RegistryCatchUp, true_until_the_node_is_first_in_sync) {
  SyncedNode node;
  node.validates = false;
  ASSERT_TRUE(node.dial_only(1, kStaleAge));
  // Fresh, but below a key block that is known.
  node.in.known_key_block_seqno = 1005;
  ASSERT_TRUE(node.dial_only(2));
  node.apply(1005);
  ASSERT_TRUE(!node.dial_only(3));

  using startup_catchup::SyncReason;
  RegistryCatchUp catch_up;
  auto of = [&](SyncReason reason, bool active) {
    return catch_up.dial_only(reason, active, 10, 10, td::Timestamp::at(1));
  };
  ASSERT_TRUE(of(SyncReason::StaleValidator, true));
  ASSERT_TRUE(!of(SyncReason::StaleValidator, false));
}

TEST(RegistryCatchUp, a_standing_chain_is_not_falling_behind) {
  SyncedNode node;
  ASSERT_TRUE(!node.dial_only(1));
  ASSERT_TRUE(!node.dial_only(10'000, kStaleAge));
  node.validates = false;
  ASSERT_TRUE(!node.dial_only(20'000, kStaleAge));
  node.in.shard_client_seqno = 900;
  ASSERT_TRUE(!node.dial_only(30'000));
}

// At every election a healthy node hears of the key block before it has applied it.
TEST(RegistryCatchUp, a_key_block_applied_in_time_changes_nothing) {
  SyncedNode node;
  ASSERT_TRUE(!node.dial_only(1));
  for (unsigned i = 1; i <= 20; i++) {
    const double now = 40 * i;
    node.in.known_key_block_seqno = 1000 + 10 * i;
    // Also when the chain stood still before it.
    ASSERT_TRUE(!node.dial_only(now, i % 2 ? 1 : kStaleAge));
    ASSERT_TRUE(!node.dial_only(now + 30));
    node.apply(1000 + 10 * i);
    ASSERT_TRUE(!node.dial_only(now + 31));
  }
}

TEST(RegistryCatchUp, a_key_block_that_stays_missing_counts_whatever_else_is_true) {
  for (bool shard_client_lags : {false, true}) {
    for (double age : {1.0, kStaleAge}) {
      SyncedNode node;
      ASSERT_TRUE(!node.dial_only(1));
      node.in.known_key_block_seqno = 1005;
      if (shard_client_lags) {
        node.in.shard_client_seqno = 1000 - startup_catchup::kMaxShardClientGapAfterCatchup - 1;
      }
      ASSERT_TRUE(!node.dial_only(100, age));
      ASSERT_TRUE(!node.dial_only(159, age));
      ASSERT_TRUE(node.dial_only(160, age));
      // Blocks below it are applied and later ones become known: the node is still behind.
      node.apply(1004);
      node.in.known_key_block_seqno = 1050;
      ASSERT_TRUE(node.dial_only(161, age));
      node.apply(1050);
      ASSERT_TRUE(!node.dial_only(162));
      // The time is counted anew.
      node.in.known_key_block_seqno = 1060;
      ASSERT_TRUE(!node.dial_only(163));
      ASSERT_TRUE(!node.dial_only(222));
      ASSERT_TRUE(node.dial_only(223));
    }
  }
}

TEST(LatestOnly, a_reader_is_woken_once_and_finds_the_newest) {
  LatestOnly<int> slot;
  ASSERT_TRUE(!slot.take());
  ASSERT_TRUE(slot.put(1));
  ASSERT_TRUE(!slot.put(2));
  ASSERT_TRUE(!slot.put(3));
  ASSERT_EQ(3, *slot.take());
  ASSERT_TRUE(!slot.take());
  ASSERT_TRUE(slot.put(4));
}

TEST(RegistryWatcher, only_the_newest_state_is_read) {
  auto chain = Chain::with(kFour, kFourRows);
  td::actor::Scheduler scheduler({0});
  td::actor::ActorOwn<RegistryWatcher> watcher;
  auto states = std::make_shared<RegistryWatcher::States>();
  int woken = 0;
  std::vector<std::shared_ptr<const RegistrySnapshot>> answers;
  auto put = [&](bool dial_only) {
    if (states->put({chain.root(), chain.block(), 1000 + chain.seqno, dial_only})) {
      woken++;
      td::actor::send_closure(watcher, &RegistryWatcher::state_changed);
    }
  };
  auto ask = [&] {
    td::actor::send_closure(watcher, &RegistryWatcher::get_report, [&](td::Result<RegistryReport> R) {
      answers.push_back(R.is_ok() ? R.ok().snapshot : nullptr);
    });
  };
  auto run_until_answered = [&](size_t count) {
    auto deadline = td::Timestamp::in(20);
    while (answers.size() < count) {
      CHECK(!deadline.is_in_past());
      scheduler.run(0.001);
    }
  };
  scheduler.run_in_context([&] {
    watcher = td::actor::create_actor<RegistryWatcher>("registry", RegistryReadOptions{}, states);
    ask();
  });
  run_until_answered(1);
  ASSERT_TRUE(!answers[0]);

  // Three states come before the watcher runs: it is woken once, and only the last one is read.
  scheduler.run_in_context([&] {
    put(true);
    chain.seqno++;
    put(true);
    chain.seqno++;
    put(false);
    ask();
  });
  run_until_answered(2);
  ASSERT_EQ(1, woken);
  ASSERT_TRUE(answers[1] && answers[1]->usable_for(chain.block()));
  scheduler.run_in_context([&] { watcher.reset(); });
  for (int i = 0; i < 10; i++) {
    scheduler.run(0.001);
  }
}

namespace {

td::IPAddress ip4(td::uint32 ip, int port) {
  td::IPAddress result;
  result.init_host_port(td::IPAddress::ipv4_to_str(ip), port).ensure();
  return result;
}

// A node that validates for `validator` with the transport identities and addresses given.
RegistryLocal local_node(unsigned validator, std::map<unsigned, std::vector<td::IPAddress>> addresses) {
  RegistryLocal local;
  local.validator_id = ValidatorId{id(validator)};
  for (auto &[adnl, list] : addresses) {
    local.quic_addresses[adnl_id(adnl)] = std::move(list);
  }
  return local;
}

RegistryReport report_of(const Chain &chain, const RegistryLocal &local, bool allow_private = false,
                         bool dial_only = false) {
  RegistryReadOptions options;
  options.allow_private = allow_private;
  RegistryReader reader{std::move(options)};
  return make_registry_report(std::make_shared<RegistrySnapshot>(chain.read(reader, dial_only)), local, allow_private);
}

bool shows_mismatch(const RegistryReport &report) {
  return registry_metrics(report).render().find("registry_own_mismatch 1") != std::string::npos;
}

std::string reason_of(const Chain &chain, const RegistryLocal &local, bool allow_private = false) {
  return registry_reason_name(report_of(chain, local, allow_private));
}

}  // namespace

TEST(RegistryStatus, own_row_is_compared_with_the_configuration) {
  auto chain = Chain::with(kFour, {{1, {kPublicIp, 1001, 11}}, {2, {0, 0, 12}}, {4, {kPrivateIp, 1004, 14}}});
  const auto address = ip4(kPublicIp, 1001);
  ASSERT_EQ("", reason_of(chain, local_node(1, {{101, {address}}})));
  ASSERT_EQ("mismatch", reason_of(chain, local_node(1, {{101, {ip4(kPublicIp, 1002)}}})));
  ASSERT_EQ("mismatch", reason_of(chain, local_node(1, {{101, {ip4(kPublicIp + 1, 1001)}}})));
  ASSERT_EQ("no_address", reason_of(chain, local_node(2, {{102, {address}}})));
  ASSERT_EQ("no_row", reason_of(chain, local_node(3, {{103, {address}}})));
  // Registered with an address nobody outside can dial.
  ASSERT_EQ("mismatch", reason_of(chain, local_node(4, {{104, {address}}})));
  // Not elected, or not a validator: nothing to register.
  ASSERT_EQ("", reason_of(chain, local_node(9, {{101, {ip4(kPublicIp, 7)}}})));
  ASSERT_EQ("", reason_of(chain, RegistryLocal{}));
}

TEST(RegistryStatus, exactly_one_public_address_must_be_advertised) {
  auto chain = Chain::with(kFour, kFourRows);
  const auto address = ip4(kPublicIp, 1001), other = ip4(kPublicIp, 1009), reserved = ip4(kPrivateIp, 1001);
  ASSERT_EQ("ambiguous_config", reason_of(chain, local_node(1, {})));
  ASSERT_EQ("ambiguous_config", reason_of(chain, local_node(1, {{101, {}}})));
  ASSERT_EQ("ambiguous_config", reason_of(chain, local_node(1, {{101, {address, other}}})));
  ASSERT_EQ("ambiguous_config", reason_of(chain, local_node(1, {{101, {reserved}}})));
  // The addresses of identities that are in no set are not looked at.
  ASSERT_EQ("", reason_of(chain, local_node(1, {{101, {address}}, {999, {address, other}}})));

  // Two identities in two sets must be reachable at the same address.
  chain.params[36] = validator_set({{1, 201, 10}, {2, 102, 20}});
  ASSERT_EQ("ambiguous_config", reason_of(chain, local_node(1, {{101, {address}}, {201, {other}}})));
  ASSERT_EQ("", reason_of(chain, local_node(1, {{101, {address}}, {201, {address}}})));
  // One that has served in the previous set need not be.
  chain.params.erase(36);
  chain.params[32] = validator_set({{1, 201, 10}});
  ASSERT_EQ("", reason_of(chain, local_node(1, {{101, {address}}, {201, {other}}})));

  // A local test network registers private addresses.
  chain = Chain::with(kFour, {{1, {kPrivateIp, 1001, 11}}});
  ASSERT_EQ("", reason_of(chain, local_node(1, {{101, {reserved}}}), true));
}

// One address that only the reader accepts would make the transport refuse the whole list.
TEST(RegistryStatus, the_transport_takes_every_address_that_is_read) {
  struct Case {
    td::CSlice ip;
    bool with_private;
    bool without;
  };
  for (const auto &[ip, with_private, without] : std::vector<Case>{{"8.8.8.8", true, true},
                                                                   {"127.0.0.1", true, false},
                                                                   {"192.168.1.1", true, false},
                                                                   {"223.255.255.255", true, true},
                                                                   {"224.0.0.0", false, false},
                                                                   {"239.255.255.255", false, false},
                                                                   {"240.0.0.0", true, false},
                                                                   {"255.255.255.254", true, false},
                                                                   {"255.255.255.255", false, false},
                                                                   {"0.0.0.0", false, false}}) {
    td::IPAddress address;
    address.init_ipv4_port(ip, 1001).ensure();
    auto chain = Chain::with(kFour, {{1, {address.get_ipv4(), 1001, 11}}});
    for (bool allow_private : {false, true}) {
      RegistryReadOptions options;
      options.allow_private = allow_private;
      const bool expected = allow_private ? with_private : without;
      ASSERT_TRUE(state_of(chain.read(options), 1) == (expected ? State::ok : State::bad_address));
      ASSERT_TRUE(!expected || adnl::is_single_host_ipv4(address.get_ipv4()));
      auto report = report_of(chain, local_node(1, {{101, {address}}}), allow_private);
      ASSERT_EQ(expected, report.configured.has_value());
    }
  }
}

// 64536 plus the offset of the QUIC port wraps to port 0, which cannot be registered.
TEST(RegistryStatus, a_port_that_wraps_to_zero_is_no_address) {
  auto chain = Chain::with(kFour, kFourRows);
  auto reason_with = [&](int udp_port) {
    adnl::AdnlAddressList list;
    list.add_udp_adnl_address(ip4(kPublicIp, udp_port)).ensure();
    auto addresses = quic::QuicSender::dialed_addresses(list);
    CHECK(addresses.size() == 1);
    ASSERT_EQ((udp_port + 1000) % 65536, addresses[0].get_port());
    auto report = report_of(chain, local_node(1, {{101, addresses}}));
    ASSERT_EQ(udp_port != 64536, report.configured.has_value());
    return registry_reason_name(report);
  };
  ASSERT_EQ("mismatch", reason_with(64535));
  ASSERT_EQ("ambiguous_config", reason_with(64536));
  ASSERT_EQ("mismatch", reason_with(64537));
}

// The state may be from before the address was registered.
TEST(RegistryStatus, the_own_row_is_shown_but_not_judged_while_catching_up) {
  auto chain = Chain::with(kFour, {{1, {kPublicIp, 1001, 11}}, {2, {0, 0, 12}}, {4, {kPrivateIp, 1004, 14}}});
  const auto other = ip4(kPublicIp, 7);
  const std::map<unsigned, std::string> reasons{{1, "mismatch"}, {2, "no_address"}, {3, "no_row"}, {4, "mismatch"}};
  for (const auto &[validator, reason] : reasons) {
    const auto local = local_node(validator, {{100 + validator, {other}}});
    const auto behind = report_of(chain, local, false, true);
    auto answer = create_address_status(behind);
    ASSERT_EQ("catching_up", answer->reason_);
    ASSERT_TRUE(answer->dial_only_);
    ASSERT_TRUE(!shows_mismatch(behind));
    const auto after = report_of(chain, local);
    ASSERT_EQ(reason, registry_reason_name(after));
    ASSERT_TRUE(shows_mismatch(after));
    // Everything that was read is the same in both answers.
    auto judged = create_address_status(after);
    ASSERT_EQ(judged->operator_, answer->operator_);
    ASSERT_EQ(judged->registered_ip_, answer->registered_ip_);
    ASSERT_EQ(judged->registered_port_, answer->registered_port_);
    ASSERT_EQ(7, answer->configured_port_);
  }
  // Neither is a node without a configured address, nor a registry of an old state.
  ASSERT_EQ("catching_up", registry_reason_name(report_of(chain, local_node(1, {}), false, true)));
  chain.registry().kind = Chain::Account::Kind::frozen;
  const auto behind = report_of(chain, local_node(1, {{101, {other}}}), false, true);
  ASSERT_EQ("catching_up", registry_reason_name(behind));
  ASSERT_TRUE(!shows_mismatch(behind));
}

TEST(RegistryStatus, a_member_of_the_previous_set_alone_has_nothing_to_register) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.params[32] = validator_set({{5, 105, 10}});
  ASSERT_EQ("", reason_of(chain, local_node(5, {})));
  chain.params[36] = validator_set({{5, 105, 10}});
  ASSERT_EQ("no_row", reason_of(chain, local_node(5, {{105, {ip4(kPublicIp, 1005)}}})));
}

TEST(RegistryStatus, the_state_of_the_table_comes_first) {
  auto chain = Chain::with(kFour, kFourRows);
  chain.registry().kind = Chain::Account::Kind::frozen;
  ASSERT_EQ("not_active", reason_of(chain, local_node(1, {{101, {ip4(kPublicIp, 7)}}})));
}

// A table that cannot be read has no rows, and that must not look like a node without a problem.
TEST(RegistryStatus, a_table_without_rows_is_a_problem_of_every_validator) {
  const auto local = local_node(1, {{101, {ip4(kPublicIp, 1001)}}});
  auto check = [&](const std::string &expected, const RegistrySnapshot &snapshot) {
    ASSERT_TRUE(snapshot.rows.empty());
    auto shared = std::make_shared<RegistrySnapshot>(snapshot);
    const auto report = make_registry_report(shared, local, false);
    ASSERT_EQ(expected, registry_reason_name(report));
    ASSERT_EQ(expected, create_address_status(report)->reason_);
    ASSERT_TRUE(shows_mismatch(report));
    // A node that does not validate cannot do anything about it.
    ASSERT_TRUE(!shows_mismatch(make_registry_report(shared, RegistryLocal{}, false)));
    // An old state is no reason for an alert.
    shared->dial_only = true;
    const auto behind = make_registry_report(shared, local, false);
    ASSERT_EQ("catching_up", registry_reason_name(behind));
    ASSERT_TRUE(!shows_mismatch(behind));
  };
  RegistryReader reader{{}};
  auto chain = Chain::with(kFour, kFourRows);
  // The state, a validator set, and a set that is too large.
  check("unreadable", reader.read(vm::CellBuilder().finalize(), chain.block(), 1001, false));
  chain.params[34] = vm::CellBuilder().store_long(0, 8).finalize();
  check("unreadable", chain.read(reader));
  std::vector<Member> many;
  for (unsigned i = 1; i <= 22; i++) {
    many.push_back({i, 100 + i, 10});
  }
  chain.params[34] = validator_set(many);
  check("too_many_members", chain.read(reader));
}

TEST(RegistryStatus, a_matching_row_is_not_enough_with_an_alternate_set) {
  const auto local = local_node(1, {{101, {ip4(kPublicIp, 1001)}}});
  for (int number : {35, 37}) {
    auto chain = Chain::with(kFour, kFourRows);
    ASSERT_EQ("", reason_of(chain, local));
    chain.params[number] = validator_set({{9, 109}});
    auto report = report_of(chain, local);
    ASSERT_EQ("alternate_set", registry_reason_name(report));
    ASSERT_TRUE(shows_mismatch(report));
    // What is wrong with the registry itself comes first, and without one nothing is wrong.
    chain.registry().kind = Chain::Account::Kind::frozen;
    ASSERT_EQ("not_active", reason_of(chain, local));
    chain.params.erase(46);
    report = report_of(chain, local);
    ASSERT_EQ("unset", registry_reason_name(report));
    ASSERT_TRUE(!shows_mismatch(report));
  }
}

TEST(RegistryStatus, the_answer_holds_what_was_read) {
  const std::map<unsigned, TableRow> rows{{1, {kPublicIp, 1001, 11}}, {2, {0, 0, 12}}};
  auto chain = Chain::with(kFour, rows);
  chain.registry().data =
      registry_data(rows, 0, relay_list({{501, {kPublicIp, 2000, 21}}, {502, {kPrivateIp, 2000, 21}}, {503, {}}}));
  auto answer = create_address_status(report_of(chain, local_node(1, {{101, {ip4(kPublicIp, 1002)}}})));
  // What the console prints is what comes over the wire.
  auto wire = serialize_tl_object(answer, true);
  answer = fetch_tl_object<tos_api::engine_validator_addressStatus>(wire.as_slice(), true).move_as_ok();
  ASSERT_EQ("ok", answer->status_);
  ASSERT_TRUE(!answer->dial_only_);
  ASSERT_EQ(registry_address(), answer->contract_);
  ASSERT_EQ(static_cast<td::int64>(100 * kCoin), answer->balance_);
  ASSERT_EQ(1, answer->mc_seqno_);
  ASSERT_EQ(id(1), answer->validator_id_);
  ASSERT_EQ(id(11), answer->operator_);
  ASSERT_EQ(static_cast<td::int32>(kPublicIp), answer->registered_ip_);
  ASSERT_EQ(1001, answer->registered_port_);
  ASSERT_EQ(static_cast<td::int32>(kPublicIp), answer->configured_ip_);
  ASSERT_EQ(1002, answer->configured_port_);
  ASSERT_EQ("mismatch", answer->reason_);
  std::set<td::Bits256> missing(answer->not_registered_.begin(), answer->not_registered_.end());
  ASSERT_TRUE((missing == std::set<td::Bits256>{id(2), id(3), id(4)}));
  ASSERT_EQ(2u, answer->relays_.size());
  ASSERT_EQ(id(501), answer->relays_[0]->adnl_id_);
  ASSERT_EQ(static_cast<td::int32>(kPublicIp), answer->relays_[0]->ip_);
  ASSERT_EQ(2000, answer->relays_[0]->port_);
  ASSERT_TRUE(answer->relays_[0]->usable_ && !answer->relays_[1]->usable_);

  // Without the parameter the answer says so, and everything about the contract is empty.
  chain.params.erase(46);
  answer = create_address_status(report_of(chain, RegistryLocal{}));
  ASSERT_EQ("unset", answer->status_);
  ASSERT_TRUE(answer->contract_.is_zero() && answer->validator_id_.is_zero() && answer->relays_.empty());
  ASSERT_EQ("", answer->reason_);
}

TEST(RegistryStatus, metrics_name_no_addresses) {
  auto chain = Chain::with(kFour, {{1, {kPublicIp, 1001, 11}}});
  auto report = report_of(chain, local_node(1, {{101, {ip4(kPublicIp, 1002)}}}));
  auto text = registry_metrics(report).render();
  ASSERT_TRUE(text.find("registry_own_mismatch 1") != std::string::npos);
  ASSERT_TRUE(text.find("registry_contract_balance " + std::to_string(100 * kCoin)) != std::string::npos);
  ASSERT_TRUE(text.find("8.8.8.8") == std::string::npos);
  ASSERT_TRUE(text.find(id(1).to_hex()) == std::string::npos);
  // A registry that cannot be read is a problem of every member, and its balance is unknown.
  chain.registry().kind = Chain::Account::Kind::frozen;
  text = registry_metrics(report_of(chain, local_node(1, {{101, {ip4(kPublicIp, 1001)}}}))).render();
  ASSERT_TRUE(text.find("registry_own_mismatch 1") != std::string::npos);
  ASSERT_TRUE(text.find("registry_contract_balance") == std::string::npos);
  chain.params.erase(46);
  text = registry_metrics(report_of(chain, local_node(1, {}))).render();
  ASSERT_TRUE(text.find("registry_own_mismatch 0") != std::string::npos);
}

TEST(RegistryWatcher, the_report_follows_the_configuration) {
  auto chain = Chain::with(kFour, kFourRows);
  td::actor::Scheduler scheduler({0});
  td::actor::ActorOwn<RegistryWatcher> watcher;
  auto states = std::make_shared<RegistryWatcher::States>();
  std::vector<std::string> answers;
  auto ask = [&] {
    auto count = answers.size();
    scheduler.run_in_context([&] {
      td::actor::send_closure(watcher, &RegistryWatcher::get_report, [&](td::Result<RegistryReport> R) {
        answers.push_back(R.is_ok() ? registry_reason_name(R.ok()) : "not ready");
      });
    });
    auto deadline = td::Timestamp::in(20);
    while (answers.size() == count) {
      CHECK(!deadline.is_in_past());
      scheduler.run(0.001);
    }
    return answers.back();
  };
  auto set_local = [&](RegistryLocal local) {
    scheduler.run_in_context([&] { td::actor::send_closure(watcher, &RegistryWatcher::set_local, std::move(local)); });
  };
  scheduler.run_in_context(
      [&] { watcher = td::actor::create_actor<RegistryWatcher>("registry", RegistryReadOptions{}, states); });
  // The configuration is known before the first state.
  set_local(local_node(1, {{101, {ip4(kPublicIp, 7)}}}));
  ASSERT_EQ("not ready", ask());
  scheduler.run_in_context([&] {
    CHECK(states->put({chain.root(), chain.block(), 1001, false}));
    td::actor::send_closure(watcher, &RegistryWatcher::state_changed);
  });
  ASSERT_EQ("mismatch", ask());
  set_local(local_node(1, {{101, {ip4(kPublicIp, 1001)}}}));
  ASSERT_EQ("", ask());
  scheduler.run_in_context([&] { watcher.reset(); });
  for (int i = 0; i < 10; i++) {
    scheduler.run(0.001);
  }
}
