/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    Copyright 2025-2026 TOS Blockchain Teams
*/

// block::valid_config_transition() is the one predicate both the collator
// (before installing a new configuration) and the validator (in
// check_config_update) apply to an old -> new configuration pair. These
// tests pin what it accepts and rejects on real ConfigParam 12 cells, and
// pin the external-message size default that applies whenever ConfigParam 43
// is absent from the configuration.

#include <cstdlib>
#include <filesystem>
#include <optional>

#include "block/auth-policy.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "block/mc-config.h"
#include "block/transaction.h"
#include "crypto/pq/pq-bytes.h"
#include "crypto/pq/pq-consensus.h"
#include "td/utils/Timer.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/tests.h"
#include "validator/auth-policy-admission.h"
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/dict.h"

namespace {

struct WorkchainSpec {
  td::int32 id = 0;
  td::uint32 version = 1;
  td::int32 vm_version = -1;
  td::uint64 vm_mode = 0;
  bool active = true;
  td::Bits256 zerostate_root_hash = td::Bits256::zero();
};

// workchain#a6 enabled_since:uint32 monitor_min_split:(## 8) min_split:(## 8)
//   max_split:(## 8) basic:(## 1) active:Bool accept_msgs:Bool flags:(## 13)
//   zerostate_root_hash:bits256 zerostate_file_hash:bits256 version:uint32
//   format:(WorkchainFormat basic) = WorkchainDescr;
// wfmt_basic#1 vm_version:int32 vm_mode:uint64 = WorkchainFormat 1;
td::Ref<vm::Cell> make_workchain_descr(const WorkchainSpec& spec) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0xa6, 8));
  CHECK(cb.store_long_bool(0, 32));  // enabled_since
  CHECK(cb.store_long_bool(0, 8));   // monitor_min_split
  CHECK(cb.store_long_bool(0, 8));   // min_split
  CHECK(cb.store_long_bool(4, 8));   // max_split
  CHECK(cb.store_long_bool(1, 1));   // basic
  CHECK(cb.store_long_bool(spec.active ? 1 : 0, 1));
  CHECK(cb.store_long_bool(1, 1));   // accept_msgs
  CHECK(cb.store_long_bool(0, 13));  // flags
  CHECK(cb.store_bits_bool(spec.zerostate_root_hash.cbits(), 256));
  cb.store_zeroes(256);  // zerostate_file_hash
  CHECK(cb.store_long_bool(spec.version, 32));
  CHECK(cb.store_long_bool(1, 4));  // wfmt_basic#1
  CHECK(cb.store_long_bool(spec.vm_version, 32));
  CHECK(cb.store_long_bool(static_cast<long long>(spec.vm_mode), 64));
  return cb.finalize();
}

// Builds a full configuration dictionary holding only ConfigParam 12.
td::Ref<vm::Cell> make_config(const std::vector<WorkchainSpec>& workchains) {
  vm::Dictionary wc_dict{32};
  for (const auto& spec : workchains) {
    td::BitArray<32> key;
    key.store_ulong(static_cast<td::uint32>(spec.id));
    CHECK(wc_dict.set(key.cbits(), 32, vm::load_cell_slice_ref(make_workchain_descr(spec))));
  }
  vm::Dictionary cfg{32};
  td::BitArray<32> param12;
  param12.store_ulong(12);
  // _ workchains:(HashmapE 32 WorkchainDescr) = ConfigParam 12;
  // HashmapE is a presence bit followed by a reference to the dictionary root.
  vm::CellBuilder cb;
  auto root = wc_dict.get_root_cell();
  if (root.not_null()) {
    CHECK(cb.store_long_bool(1, 1) && cb.store_ref_bool(std::move(root)));
  } else {
    CHECK(cb.store_long_bool(0, 1));
  }
  CHECK(cfg.set_ref(param12.cbits(), 32, cb.finalize()));
  // Something else must be present so that the configuration root is not null.
  td::BitArray<32> param0;
  param0.store_ulong(0);
  vm::CellBuilder addr;
  addr.store_zeroes(256);
  CHECK(cfg.set_ref(param0.cbits(), 32, addr.finalize()));
  return cfg.get_root_cell();
}

void expect_ok(const td::Status& status) {
  if (status.is_error()) {
    LOG(ERROR) << "unexpected rejection: " << status;
  }
  ASSERT_TRUE(status.is_ok());
}

}  // namespace

TEST(ConfigTransition, unchanged_configuration_is_accepted) {
  auto cfg = make_config({WorkchainSpec{}});
  expect_ok(block::valid_config_transition(cfg, cfg));
}

TEST(ConfigTransition, adding_a_workchain_is_accepted) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec extra;
  extra.id = 1;
  auto new_cfg = make_config({WorkchainSpec{}, extra});
  expect_ok(block::valid_config_transition(old_cfg, new_cfg));
}

TEST(ConfigTransition, changing_a_flag_that_is_not_part_of_the_rule_is_accepted) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec inactive;
  inactive.active = false;
  auto new_cfg = make_config({inactive});
  expect_ok(block::valid_config_transition(old_cfg, new_cfg));
}

TEST(ConfigTransition, version_bump_is_rejected) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec bumped;
  bumped.version = 2;
  auto new_cfg = make_config({bumped});
  auto status = block::valid_config_transition(old_cfg, new_cfg);
  ASSERT_TRUE(status.is_error());
  ASSERT_TRUE(status.message().str().find("WorkchainDescr version") != std::string::npos);
}

TEST(ConfigTransition, vm_version_change_is_rejected) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec changed;
  changed.vm_version = 5;
  auto new_cfg = make_config({changed});
  ASSERT_TRUE(block::valid_config_transition(old_cfg, new_cfg).is_error());
}

TEST(ConfigTransition, vm_mode_change_is_rejected) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec changed;
  changed.vm_mode = 1;
  auto new_cfg = make_config({changed});
  ASSERT_TRUE(block::valid_config_transition(old_cfg, new_cfg).is_error());
}

TEST(ConfigTransition, zerostate_hash_change_is_rejected) {
  auto old_cfg = make_config({WorkchainSpec{}});
  WorkchainSpec changed;
  changed.zerostate_root_hash = td::Bits256::ones();
  auto new_cfg = make_config({changed});
  ASSERT_TRUE(block::valid_config_transition(old_cfg, new_cfg).is_error());
}

TEST(ConfigTransition, removing_a_workchain_is_rejected) {
  auto old_cfg = make_config({WorkchainSpec{}});
  auto new_cfg = make_config({});
  ASSERT_TRUE(block::valid_config_transition(old_cfg, new_cfg).is_error());
}

TEST(ConfigTransition, missing_configuration_root_is_rejected) {
  auto cfg = make_config({WorkchainSpec{}});
  ASSERT_TRUE(block::valid_config_transition({}, cfg).is_error());
  ASSERT_TRUE(block::valid_config_transition(cfg, {}).is_error());
}

TEST(ConfigTransition, malformed_param12_is_an_error_not_an_exception) {
  vm::Dictionary cfg{32};
  td::BitArray<32> param12;
  param12.store_ulong(12);
  vm::CellBuilder garbage;
  garbage.store_ones(64);
  CHECK(cfg.set_ref(param12.cbits(), 32, garbage.finalize()));
  auto good = make_config({WorkchainSpec{}});
  ASSERT_TRUE(block::valid_config_transition(good, cfg.get_root_cell()).is_error());
  ASSERT_TRUE(block::valid_config_transition(cfg.get_root_cell(), good).is_error());
}

TEST(ConfigTransition, external_message_size_default_is_64k) {
  // Applied whenever ConfigParam 43 is absent; every validator parses and
  // broadcasts external messages up to this size before any gas is paid.
  block::SizeLimitsConfig::ExtMsgLimits limits;
  ASSERT_EQ(65535u, limits.max_size);
}

namespace {
td::Ref<vm::Cell> auth_policy_cell(td::uint64 sequence = 0, int retired = 0, td::uint32 deadline = 0,
                                   int network = 123) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0xa1, 8));
  cb.store_zeroes(224);
  CHECK(cb.store_long_bool(network, 32));
  CHECK(cb.store_long_bool(static_cast<long long>(sequence), 64));
  CHECK(cb.store_long_bool(retired, 16));
  if (deadline) {
    vm::Dictionary schedule{8};
    vm::CellBuilder entry;
    CHECK(entry.store_long_bool(deadline, 32));
    CHECK(schedule.set(td::BitArray<8>{1}, vm::load_cell_slice_ref(entry.finalize())));
    CHECK(cb.store_long_bool(1, 1) && cb.store_ref_bool(schedule.get_root_cell()));
  } else {
    CHECK(cb.store_long_bool(0, 1));
  }
  td::Bits256 spec;
  td::sha256(block::auth_policy_profile, spec.as_slice());
  CHECK(cb.store_bits_bool(spec.cbits(), 256));
  return cb.finalize();
}

td::Ref<vm::Cell> auth_config(td::Ref<vm::Cell> policy, int version = 16, bool mandatory = true, bool critical = true) {
  vm::Dictionary cfg{make_config({WorkchainSpec{}}), 32};
  vm::CellBuilder ver;
  CHECK(ver.store_long_bool(0xc4, 8) && ver.store_long_bool(version, 32) && ver.store_long_bool(0, 64));
  CHECK(cfg.set_ref(td::BitArray<32>{8}, ver.finalize()));
  if (policy.not_null()) {
    CHECK(cfg.set_ref(td::BitArray<32>{48}, policy));
  }
  vm::Dictionary membership{32};
  CHECK(membership.set(td::BitArray<32>{48}, vm::load_cell_slice_ref(vm::CellBuilder{}.finalize())));
  if (mandatory) {
    CHECK(cfg.set_ref(td::BitArray<32>{9}, membership.get_root_cell()));
  }
  if (critical) {
    CHECK(cfg.set_ref(td::BitArray<32>{10}, membership.get_root_cell()));
  }
  return cfg.get_root_cell();
}
}  // namespace

namespace {

const td::Bits256& test_elector_address() {
  static const auto address = [] {
    td::Bits256 addr = td::Bits256::zero();
    addr.data()[0] = 0xa7;
    return addr;
  }();
  return address;
}

td::Ref<vm::Cell> consensus_config(unsigned suites, td::uint64 sequence, unsigned freeze, bool ack, int version = 17) {
  vm::Dictionary cfg{auth_config(auth_policy_cell(), version), 32};
  vm::CellBuilder addr;
  CHECK(addr.store_bits_bool(test_elector_address().cbits(), 256));
  CHECK(cfg.set_ref(td::BitArray<32>{1}, addr.finalize()));
  if (suites) {
    CHECK(cfg.set_ref(td::BitArray<32>{49}, vm::CellBuilder{}.store_long(0xa2, 8).store_long(suites, 8).finalize()));
  }
  if (sequence) {
    vm::CellBuilder state;
    CHECK(state.store_long_bool(0xa3, 8) && state.store_long_bool(sequence, 64) && state.store_long_bool(freeze, 8) &&
          state.store_bool_bool(ack));
    CHECK(cfg.set_ref(td::BitArray<32>{50}, state.finalize()));
  }
  return cfg.get_root_cell();
}

using ConsensusSuite = tos::pq::PQAlgorithmId;

td::Ref<vm::Cell> with_consensus_set(td::Ref<vm::Cell> config, int param,
                                     const std::vector<std::optional<ConsensusSuite>>& suites) {
  vm::Dictionary members{16};
  for (unsigned i = 0; i < suites.size(); ++i) {
    const td::BitArray<16> index{i};
    td::Bits256 identity = td::Bits256::zero();
    identity.bits().copy_from(index.cbits(), 16);
    identity.data()[2] = 0x27;
    vm::CellBuilder member;
    if (const auto suite = suites[i]) {
      const auto key_size = *suite == ConsensusSuite::mldsa65   ? tos::pq::mldsa65_public_key_bytes
                            : *suite == ConsensusSuite::mldsa87 ? tos::pq::mldsa87_public_key_bytes
                                                                : tos::pq::mldsa44_public_key_bytes;
      std::string key(key_size, 'v');
      key[0] = static_cast<char>(i >> 8);
      key[1] = static_cast<char>(i);
      const auto id = tos::pq::derive_key_id(*suite, key);
      CHECK(id);
      auto encoded_key = tos::pq::pack_pq_bytes(td::Slice(key), key_size).move_as_ok();
      CHECK(member.store_long_bool(0xb3, 8) && member.store_bits_bool(identity.cbits(), 256) &&
            member.store_long_bool(static_cast<td::uint16>(*suite), 16) &&
            member.store_bytes_bool(reinterpret_cast<const char*>(id->data()), id->size()) &&
            member.store_ref_bool(encoded_key) && member.store_long_bool(1, 64) &&
            member.store_bits_bool(identity.cbits(), 256));
    } else {
      CHECK(member.store_long_bool(0x53, 8) && member.store_long_bool(0x8e81278a, 32) &&
            member.store_bits_bool(identity.cbits(), 256) && member.store_long_bool(1, 64));
    }
    CHECK(members.set_builder(index, member));
  }

  vm::CellBuilder set;
  const auto count = suites.size();
  CHECK(set.store_long_bool(0x12, 8) && set.store_long_bool(1, 32) && set.store_long_bool(2 + param, 32) &&
        set.store_long_bool(count, 16) && set.store_long_bool(count, 16) && set.store_long_bool(count, 64) &&
        set.store_maybe_ref(members.get_root_cell()));
  vm::Dictionary cfg{std::move(config), 32};
  CHECK(cfg.set_ref(td::BitArray<32>{param}, set.finalize()));
  return cfg.get_root_cell();
}

td::Ref<vm::Cell> with_consensus_set(td::Ref<vm::Cell> config, int param, ConsensusSuite suite) {
  return with_consensus_set(std::move(config), param, std::vector<std::optional<ConsensusSuite>>{suite});
}

vm::AugmentedDictionary elector_accounts(ConsensusSuite algorithm) {
  vm::Dictionary candidates{256};
  vm::CellBuilder member;
  CHECK(member.store_long_bool(0, 4) && member.store_long_bool(0, 64));
  member.store_zeroes(512);
  CHECK(member.store_long_bool(static_cast<td::uint16>(algorithm), 16) &&
        member.store_ref_bool(vm::CellBuilder{}.finalize()));
  CHECK(candidates.set_builder(td::Bits256::zero(), member));

  vm::CellBuilder election;
  CHECK(election.store_long_bool(0, 64) && election.store_long_bool(0, 8) &&
        election.store_maybe_ref(candidates.get_root_cell()) && election.store_long_bool(0, 2));
  vm::CellBuilder data;
  CHECK(data.store_maybe_ref(election.finalize()));

  const auto& elector = test_elector_address();
  vm::CellBuilder account;
  CHECK(account.store_bool_bool(true));
  CHECK(block::tlb::t_MsgAddressInt.store_std_address(account, block::StdAddress{-1, elector}));
  // Zero storage statistics, transaction LT and balance, followed by an active StateInit.
  account.store_zeroes(3 + 3 + 3 + 32 + 1 + 64);
  CHECK(block::CurrencyCollection{td::make_refint(0)}.store(account));
  CHECK(account.store_long_bool(1, 1) && account.store_long_bool(0, 3) && account.store_maybe_ref(data.finalize()) &&
        account.store_bool_bool(false));

  vm::CellBuilder entry;
  CHECK(entry.store_ref_bool(account.finalize()));
  entry.store_zeroes(320);
  vm::AugmentedDictionary accounts{256, block::tlb::aug_ShardAccounts};
  CHECK(accounts.set_builder(elector, entry));
  return accounts;
}

}  // namespace

TEST(ConfigTransition, pq_consensus_retirement_checks_live_candidates) {
  auto mixed = consensus_config(3, 0, 0, false);
  auto freeze = consensus_config(3, 1, 1, false);
  auto acknowledged = consensus_config(3, 1, 1, true);
  auto retired = consensus_config(2, 1, 1, true);
  auto pending87 = elector_accounts(ConsensusSuite::mldsa87);

  expect_ok(block::valid_config_transition(mixed, freeze));
  expect_ok(block::valid_config_transition(freeze, acknowledged, &pending87));
  expect_ok(block::valid_config_transition(acknowledged, retired, &pending87));
}

TEST(ConfigTransition, pq_retirement_cannot_start_acknowledged) {
  auto accounts = elector_accounts(ConsensusSuite::mldsa87);
  ASSERT_TRUE(
      block::valid_config_transition(consensus_config(3, 0, 0, false), consensus_config(3, 1, 1, true), &accounts)
          .is_error());
}

TEST(ConfigTransition, pq_retirement_cannot_acknowledge_pending_candidate) {
  auto accounts = elector_accounts(ConsensusSuite::mldsa44);
  ASSERT_TRUE(
      block::valid_config_transition(consensus_config(3, 1, 1, false), consensus_config(3, 1, 1, true), &accounts)
          .is_error());
}

TEST(ConfigTransition, pq_retirement_cannot_remove_pending_candidate) {
  auto accounts = elector_accounts(ConsensusSuite::mldsa44);
  ASSERT_TRUE(
      block::valid_config_transition(consensus_config(3, 1, 1, true), consensus_config(2, 1, 1, true), &accounts)
          .is_error());
}

TEST(ConfigTransition, pq_retirement_requires_committed_acknowledgement) {
  auto accounts = elector_accounts(ConsensusSuite::mldsa87);
  ASSERT_TRUE(
      block::valid_config_transition(consensus_config(3, 1, 1, false), consensus_config(2, 1, 1, true), &accounts)
          .is_error());
}

TEST(ConfigTransition, pq_retirement_requires_elector_state) {
  ASSERT_TRUE(
      block::valid_config_transition(consensus_config(3, 1, 1, true), consensus_config(2, 1, 1, true)).is_error());
}

TEST(ConfigTransition, pq_policy_requires_global_version_17) {
  auto absent_v16 = consensus_config(0, 0, 0, false, 16);
  auto mixed_v16 = consensus_config(3, 0, 0, false, 16);
  auto mixed_v17 = consensus_config(3, 0, 0, false, 17);
  auto absent_v17 = consensus_config(0, 0, 0, false, 17);

  auto before = block::valid_config_transition(absent_v16, mixed_v16);
  ASSERT_TRUE(before.is_error() && before.message() == "invalid consensus signature policy (ConfigParam 49)");
  auto downgrade = block::valid_config_transition(mixed_v17, mixed_v16);
  ASSERT_TRUE(downgrade.is_error() && downgrade.message() == "invalid consensus signature policy (ConfigParam 49)");
  expect_ok(block::valid_config_transition(absent_v16, absent_v17));
  expect_ok(block::valid_config_transition(absent_v17, mixed_v17));
}

TEST(ConfigTransition, pq_policy_requires_version_17_in_previous_block) {
  auto absent_v16 = consensus_config(0, 0, 0, false, 16);
  auto mixed_v17 = consensus_config(3, 0, 0, false, 17);
  auto simultaneous = block::valid_config_transition(absent_v16, mixed_v17);
  ASSERT_TRUE(simultaneous.is_error());
}

TEST(ConfigTransition, pq_policy_rejects_empty_mask) {
  auto old = consensus_config(0, 0, 0, false);
  vm::Dictionary cfg{old, 32};
  CHECK(cfg.set_ref(td::BitArray<32>{49}, vm::CellBuilder{}.store_long(0xa2, 8).store_long(0, 8).finalize()));
  auto status = block::valid_config_transition(old, cfg.get_root_cell());
  ASSERT_TRUE(status.is_error() && status.message() == "invalid consensus signature policy (ConfigParam 49)");
}

TEST(ConfigTransition, pq_policy_rejects_unknown_suite) {
  auto status = block::valid_config_transition(consensus_config(1, 0, 0, false), consensus_config(8, 0, 0, false));
  ASSERT_TRUE(status.is_error() && status.message() == "invalid consensus signature policy (ConfigParam 49)");
}

TEST(ConfigTransition, pq_mldsa65_admission_and_retirement) {
  const auto pre_activation = consensus_config(0, 0, 0, false, 16);
  const auto mixed = consensus_config(7, 0, 0, false);
  const auto activation = block::valid_config_transition(pre_activation, mixed);
  ASSERT_TRUE(activation.is_error() &&
              activation.message() == "consensus signature policy requires committed global version 17");
  expect_ok(block::valid_config_transition(consensus_config(3, 0, 0, false), mixed));
  for (unsigned suites = 1; suites <= 7; ++suites) {
    auto config = consensus_config(suites, 0, 0, false);
    expect_ok(block::valid_config_transition(config, config));
  }
  const auto mixed_set =
      with_consensus_set(mixed, 34, {ConsensusSuite::mldsa44, ConsensusSuite::mldsa65, ConsensusSuite::mldsa87});
  expect_ok(block::valid_config_transition(mixed, mixed_set));
  const auto default_set = with_consensus_set(consensus_config(0, 0, 0, false), 34, ConsensusSuite::mldsa65);
  ASSERT_TRUE(block::valid_config_transition(consensus_config(0, 0, 0, false), default_set).is_error());

  const auto freeze = consensus_config(7, 1, 4, false);
  const auto acknowledged = consensus_config(7, 1, 4, true);
  const auto retired = consensus_config(3, 1, 4, true);
  auto pending65 = elector_accounts(ConsensusSuite::mldsa65);
  auto pending87 = elector_accounts(ConsensusSuite::mldsa87);
  expect_ok(block::valid_config_transition(mixed, freeze));
  ASSERT_TRUE(block::valid_config_transition(freeze, acknowledged, &pending65).is_error());
  ASSERT_TRUE(block::valid_config_transition(acknowledged, retired, &pending65).is_error());
  expect_ok(block::valid_config_transition(freeze, acknowledged, &pending87));
  for (int param : {34, 35, 36, 37}) {
    auto proposed = with_consensus_set(retired, param, ConsensusSuite::mldsa65);
    auto status = block::valid_config_transition(acknowledged, proposed, &pending87);
    ASSERT_TRUE(status.is_error() &&
                status.message().str().find("has a disallowed consensus signature suite") != std::string::npos);
  }
  auto history = with_consensus_set(retired, 32, ConsensusSuite::mldsa65);
  expect_ok(block::valid_config_transition(acknowledged, history, &pending87));
}

TEST(ConfigTransition, pq_mldsa65_cannot_freeze_in_admission_block) {
  const auto before = consensus_config(3, 0, 0, false);
  const auto simultaneous = consensus_config(7, 1, 4, false);
  const auto status = block::valid_config_transition(before, simultaneous);
  ASSERT_TRUE(status.is_error() && status.message() == "invalid suites in consensus signature retirement request");
}

TEST(ConfigTransition, pq_policy_cannot_retire_current_or_next_suite) {
  auto accounts = elector_accounts(ConsensusSuite::mldsa87);
  auto acknowledged = consensus_config(3, 1, 1, true);
  auto retired = consensus_config(2, 1, 1, true);
  for (int param : {34, 35, 36, 37}) {
    auto old = with_consensus_set(acknowledged, param, tos::pq::PQAlgorithmId::mldsa44);
    auto proposed = with_consensus_set(retired, param, tos::pq::PQAlgorithmId::mldsa44);
    auto status = block::valid_config_transition(old, proposed, &accounts);
    ASSERT_TRUE(status.is_error() &&
                status.message().str().find("has a disallowed consensus signature suite") != std::string::npos);
  }
  auto historical = with_consensus_set(retired, 32, tos::pq::PQAlgorithmId::mldsa44);
  expect_ok(block::valid_config_transition(acknowledged, historical, &accounts));
}

TEST(ConfigTransition, pq_cached_mixed_set_rechecks_new_policy) {
  const std::vector<std::optional<ConsensusSuite>> suites{ConsensusSuite::mldsa44, ConsensusSuite::mldsa87};
  auto mixed = with_consensus_set(consensus_config(3, 1, 2, true), 34, suites);
  auto proposed = with_consensus_set(consensus_config(1, 1, 2, true), 34, suites);
  expect_ok(block::valid_config_transition(mixed, mixed));
  auto accounts = elector_accounts(ConsensusSuite::mldsa44);
  auto status = block::valid_config_transition(mixed, proposed, &accounts);
  ASSERT_TRUE(status.is_error() && status.message() == "ConfigParam 34 has a disallowed consensus signature suite");
}

TEST(ConfigTransition, pq_cached_classical_set_requires_implicit_policy) {
  const std::vector<std::optional<ConsensusSuite>> classical{std::nullopt};
  auto legacy = with_consensus_set(consensus_config(0, 0, 0, false), 34, classical);
  auto proposed = with_consensus_set(consensus_config(1, 0, 0, false), 34, classical);
  expect_ok(block::valid_config_transition(legacy, legacy));
  auto status = block::valid_config_transition(legacy, proposed);
  ASSERT_TRUE(status.is_error() &&
              status.message() == "consensus signature policy requires post-quantum validator descriptors");
}

// Four distinct cached validator roots isolate the recurring transition cost.
TEST(ConfigTransition, PqUnchangedSetsBench) {
  if (!std::getenv("TOS_PQ_TRANSITION_BENCH")) {
    return;
  }
  constexpr unsigned repeats = 200'000;
  for (unsigned count : {21u, 400u}) {
    const std::vector<std::optional<ConsensusSuite>> suites(count, ConsensusSuite::mldsa87);
    auto cfg = consensus_config(3, 0, 0, false);
    for (int param : {34, 35, 36, 37}) {
      cfg = with_consensus_set(std::move(cfg), param, suites);
    }
    expect_ok(block::valid_config_transition(cfg, cfg));
    td::Timer timer;
    for (unsigned i = 0; i < repeats; ++i) {
      CHECK(block::valid_config_transition(cfg, cfg).is_ok());
    }
    LOG(ERROR) << "PQ transition, " << count << " validators per set: " << timer.elapsed() * 1e9 / repeats << " ns";
  }
}

TEST(AuthPolicy, mandatory_version_and_membership) {
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config({}, 15)).is_ok());
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config({}, 16)).is_error());
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config(auth_policy_cell())).is_ok());
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config(auth_policy_cell(), 16, false)).is_error());
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config(auth_policy_cell(), 15, false)).is_error());
  ASSERT_TRUE(block::validate_auth_policy_config(auth_config(auth_policy_cell(), 16, true, false)).is_error());
}

TEST(AuthPolicy, absorbing_retirement_and_sequence) {
  auto initial = auth_config(auth_policy_cell());
  auto retired = auth_config(auth_policy_cell(1, 2));
  expect_ok(block::valid_config_transition(initial, initial));
  expect_ok(block::valid_config_transition(initial, retired));
  ASSERT_TRUE(block::valid_config_transition(retired, auth_config(auth_policy_cell(2))).is_error());
  ASSERT_TRUE(block::valid_config_transition(retired, auth_config(auth_policy_cell(1, 2, 100))).is_error());
  ASSERT_TRUE(block::valid_config_transition(retired, auth_config(auth_policy_cell(0, 2))).is_error());
  ASSERT_TRUE(block::valid_config_transition(retired, auth_config({})).is_error());
  ASSERT_TRUE(block::valid_config_transition(retired, auth_config({}, 15)).is_error());
  ASSERT_TRUE(block::valid_config_transition(initial, auth_config(auth_policy_cell(1, 0, 0, 124))).is_error());
}

TEST(AuthPolicy, deadlines_cannot_disappear_or_move_later) {
  auto initial = auth_config(auth_policy_cell());
  auto scheduled = auth_config(auth_policy_cell(1, 0, 100));
  expect_ok(block::valid_config_transition(initial, scheduled));
  expect_ok(block::valid_config_transition(scheduled, auth_config(auth_policy_cell(2, 0, 100))));
  expect_ok(block::valid_config_transition(scheduled, auth_config(auth_policy_cell(2, 0, 99))));
  ASSERT_TRUE(block::valid_config_transition(scheduled, auth_config(auth_policy_cell(2, 0, 101))).is_error());
  ASSERT_TRUE(block::valid_config_transition(scheduled, auth_config(auth_policy_cell(2))).is_error());
  ASSERT_TRUE(block::valid_config_transition(scheduled, auth_config(auth_policy_cell(2, 2))).is_error());
}

TEST(AuthPolicy, strict_shape_and_initial_sequence) {
  ASSERT_TRUE(block::unpack_auth_policy(auth_policy_cell(0, 4)).is_error());
  ASSERT_TRUE(block::unpack_auth_policy(vm::CellBuilder{}.finalize()).is_error());
  auto legacy = auth_config({}, 15);
  expect_ok(block::valid_config_transition(legacy, auth_config(auth_policy_cell())));
  ASSERT_TRUE(block::valid_config_transition(legacy, auth_config(auth_policy_cell(1))).is_error());
  auto high = auth_config(auth_policy_cell(~td::uint64{0}, 2));
  ASSERT_TRUE(block::valid_config_transition(high, auth_config(auth_policy_cell(0, 2))).is_error());
}

TEST(AuthPolicy, schema_admits_the_frozen_record) {
  ASSERT_TRUE(block::gen::ConfigParam{48}.validate_ref(1024, auth_policy_cell()));
  ASSERT_TRUE(block::gen::ConfigParam{48}.validate_ref(1024, auth_policy_cell(1, 2, 123)));
  ASSERT_TRUE(!block::gen::ConfigParam{48}.validate_ref(1024, vm::CellBuilder{}.finalize()));
}

namespace {

// A complete configuration that valid_config_data accepts, and the address of its configuration contract.
vm::Dictionary full_configuration(td::Bits256& address) {
  auto path =
      std::filesystem::path(__FILE__).parent_path().parent_path() / "tosctl/src/executor/real_boc/default_config.boc";
  auto file = td::read_file(path.string());
  CHECK(file.is_ok());
  auto decoded = vm::std_boc_deserialize(file.move_as_ok());
  CHECK(decoded.is_ok());
  auto wrapper = vm::load_cell_slice(decoded.move_as_ok());
  CHECK(wrapper.fetch_bits_to(address));
  vm::Dictionary configuration{wrapper.fetch_ref(), 32};
  vm::CellBuilder addr;
  addr.store_bits(address.cbits(), 256);
  td::BitArray<32> zero_key;
  zero_key.store_ulong(0);
  CHECK(configuration.set_ref(zero_key, addr.finalize()));
  // The emulator fixture omits block-production fields; supply valid canonical
  // values so this test exercises full configuration admission, not omissions.
  vm::CellBuilder limits;
  CHECK(limits.store_long_bool(0x5d, 8));
  for (int i = 0; i < 3; ++i) {
    CHECK(limits.store_long_bool(0xc3, 8) && limits.store_long_bool(1, 32) && limits.store_long_bool(2, 32) &&
          limits.store_long_bool(3, 32));
  }
  auto block_limits = limits.finalize();
  CHECK(configuration.set_ref(td::BitArray<32>{22}, block_limits));
  CHECK(configuration.set_ref(td::BitArray<32>{23}, block_limits));
  vm::CellBuilder catchain;
  CHECK(catchain.store_long_bool(0xc1, 8));
  for (int i = 0; i < 4; ++i) {
    CHECK(catchain.store_long_bool(1, 32));
  }
  CHECK(configuration.set_ref(td::BitArray<32>{28}, catchain.finalize()));
  vm::CellBuilder validator;
  CHECK(validator.store_long_bool(0x53, 8) && validator.store_long_bool(0x8e81278a, 32));
  validator.store_zeroes(256);
  CHECK(validator.store_long_bool(1, 64));
  vm::Dictionary validators{16};
  td::BitArray<16> validator_index;
  validator_index.store_ulong(0);
  CHECK(validators.set(validator_index, vm::load_cell_slice_ref(validator.finalize())));
  vm::CellBuilder set;
  CHECK(set.store_long_bool(0x12, 8) && set.store_long_bool(1, 32) && set.store_long_bool(2, 32) &&
        set.store_long_bool(1, 16) && set.store_long_bool(1, 16) && set.store_long_bool(1, 64) &&
        set.store_long_bool(1, 1) && set.store_ref_bool(validators.get_root_cell()));
  CHECK(configuration.set_ref(td::BitArray<32>{34}, set.finalize()));
  return configuration;
}

}  // namespace

TEST(AuthPolicy, full_configuration_installation) {
  td::Bits256 address;
  auto configuration = full_configuration(address);
  ASSERT_TRUE(block::valid_config_data(configuration.get_root_cell(), address));
  auto candidate = auth_config(auth_policy_cell());
  vm::Dictionary additions{candidate, 32};
  for (int param : {8, 9, 10, 48}) {
    CHECK(configuration.set_ref(td::BitArray<32>{param}, additions.lookup_ref(td::BitArray<32>{param})));
  }
  ASSERT_TRUE(block::valid_config_data(configuration.get_root_cell(), address));
  CHECK(configuration.set_ref(td::BitArray<32>{48}, auth_policy_cell(0, 4)));
  ASSERT_TRUE(!block::valid_config_data(configuration.get_root_cell(), address));
}

TEST(AuthPolicy, trusted_state_admission_preserves_errors_and_retirement) {
  using tos::validator::validate_auth_policy_admission;
  auto initial = auth_config(auth_policy_cell());
  auto retired = auth_config(auth_policy_cell(1, 2));
  expect_ok(validate_auth_policy_admission(initial, td::Ref<vm::Cell>{}, false));
  expect_ok(validate_auth_policy_admission(retired, initial, true));
  expect_ok(validate_auth_policy_admission(retired, retired, true));
  ASSERT_TRUE(validate_auth_policy_admission(auth_config({}), td::Ref<vm::Cell>{}, false).is_error());
  ASSERT_TRUE(validate_auth_policy_admission(auth_config(auth_policy_cell(2)), retired, true).is_error());
  ASSERT_TRUE(validate_auth_policy_admission(initial, td::Ref<vm::Cell>{}, true).is_error());
  ASSERT_TRUE(
      validate_auth_policy_admission(td::Status::Error("candidate proof unavailable"), initial, true).is_error());
  ASSERT_TRUE(
      validate_auth_policy_admission(initial, td::Status::Error("previous proof unavailable"), true).is_error());
}

namespace {

// gas_flat_pfx#d1 any number of times, then gas_prices#dd or gas_prices_ext#de
td::Ref<vm::Cell> make_gas_prices(unsigned prefixes, bool extended) {
  vm::CellBuilder cb;
  for (unsigned i = 1; i <= prefixes; i++) {
    cb.store_long(0xd1, 8).store_long(100 * i, 64).store_long(200 * i, 64);
  }
  cb.store_long(extended ? 0xde : 0xdd, 8).store_long(65536, 64).store_long(1000000, 64);
  if (extended) {
    cb.store_long(70000000, 64);
  }
  // credit, block limit, freeze and delete limits
  return cb.store_long(10000, 64).store_long(2500000, 64).store_long(3, 64).store_long(4, 64).finalize();
}

struct GasPricesVerdict {
  bool scheme;         // the check that admits a configuration
  bool config_reader;  // Config::do_get_gas_limits_prices
  bool phase_reader;   // ComputePhaseConfig::parse_GasLimitsPrices
};

GasPricesVerdict read_gas_prices(const td::Ref<vm::Cell>& cell, unsigned param) {
  block::ComputePhaseConfig compute;
  td::RefInt256 freeze_due_limit, delete_due_limit;
  return {block::gen::ConfigParam{param}.validate_ref(1024, cell),
          block::Config::do_get_gas_limits_prices(vm::load_cell_slice(cell), static_cast<int>(param)).is_ok(),
          compute.parse_GasLimitsPrices(cell, freeze_due_limit, delete_due_limit)};
}

}  // namespace

// The configuration check admits every form of the gas prices that the scheme allows, so
// both readers must take each of them: masterchain prices that one refuses stop every block.
TEST(GasPrices, readers_take_every_admitted_form) {
  for (unsigned param : {20u, 21u}) {
    // Four prefixes are the most that a cell holds with either form.
    for (unsigned prefixes : {0u, 1u, 2u, 3u, 4u}) {
      for (bool extended : {false, true}) {
        auto cell = make_gas_prices(prefixes, extended);
        ASSERT_TRUE(block::gen::ConfigParam{param}.validate_ref(1024, cell));
        auto result = block::Config::do_get_gas_limits_prices(vm::load_cell_slice(cell), param);
        if (result.is_error()) {
          LOG(FATAL) << "prefixes=" << prefixes << " extended=" << extended << ": " << result.error();
        }
        auto prices = result.move_as_ok();
        ASSERT_EQ(100u * prefixes, prices.flat_gas_limit);
        ASSERT_EQ(200u * prefixes, prices.flat_gas_price);
        ASSERT_EQ(65536u, prices.gas_price);
        ASSERT_EQ(1000000u, prices.gas_limit);
        ASSERT_EQ(extended ? 70000000u : 1000000u, prices.special_gas_limit);
        ASSERT_EQ(10000u, prices.gas_credit);
        ASSERT_EQ(3u, prices.freeze_due_limit);
        ASSERT_EQ(4u, prices.delete_due_limit);

        block::ComputePhaseConfig compute;
        td::RefInt256 freeze_due_limit, delete_due_limit;
        ASSERT_TRUE(compute.parse_GasLimitsPrices(cell, freeze_due_limit, delete_due_limit));
        ASSERT_EQ(prices.flat_gas_limit, compute.flat_gas_limit);
        ASSERT_EQ(prices.flat_gas_price, compute.flat_gas_price);
        ASSERT_EQ(prices.gas_price, compute.gas_price);
        ASSERT_EQ(prices.gas_limit, compute.gas_limit);
        ASSERT_EQ(prices.special_gas_limit, compute.special_gas_limit);
        ASSERT_EQ(prices.gas_credit, compute.gas_credit);
        ASSERT_EQ(3, freeze_due_limit->to_long());
        ASSERT_EQ(4, delete_due_limit->to_long());
      }
    }
  }
}

// A configuration with any of these is refused. Each differs in one place from a form that the test
// above has both readers take.
TEST(GasPrices, malformed_forms_are_refused) {
  auto refused = [](vm::CellBuilder& cb, const std::string& what) {
    auto cell = cb.finalize();
    for (unsigned param : {20u, 21u}) {
      auto verdict = read_gas_prices(cell, param);
      if (verdict.scheme || verdict.config_reader || verdict.phase_reader) {
        LOG(FATAL) << what << " in parameter " << param << ": scheme=" << verdict.scheme
                   << " config_reader=" << verdict.config_reader << " phase_reader=" << verdict.phase_reader;
      }
    }
  };
  for (unsigned prefixes : {0u, 1u, 2u, 3u, 4u}) {
    const unsigned prefix_bits = prefixes * (8 + 64 + 64);
    for (bool extended : {false, true}) {
      const auto whole = vm::load_cell_slice(make_gas_prices(prefixes, extended));
      const std::string form = PSTRING() << prefixes << " prefixes, extended=" << extended;
      // Garbage after the prefixes: the right length under a tag that the scheme does not have.
      for (int tag : {0x00, 0xdc, 0xdf, 0xff}) {
        auto prefix = whole, body = whole;
        vm::CellBuilder cb;
        ASSERT_TRUE(prefix.only_first(prefix_bits) && body.advance(prefix_bits + 8));
        ASSERT_TRUE(cb.append_cellslice_bool(prefix) && cb.store_long_bool(tag, 8) && cb.append_cellslice_bool(body));
        refused(cb, PSTRING() << form << ", tag " << tag);
      }
      // Cut in the last field, after the tag, and right after the prefixes.
      for (unsigned bits : {whole.size() - 1, whole.size() - 64, prefix_bits + 8, prefix_bits}) {
        auto part = whole;
        vm::CellBuilder cb;
        ASSERT_TRUE(part.only_first(bits) && cb.append_cellslice_bool(part));
        refused(cb, PSTRING() << form << ", only " << bits << " bits");
      }
    }
  }
}

// The scheme and the reader of the compute phase refuse data after the gas prices; the reader of
// the configuration ignores it. The two never disagree on a chain, because the scheme check keeps
// such a parameter out of every configuration.
TEST(GasPrices, trailing_data_is_not_admitted) {
  for (unsigned param : {20u, 21u}) {
    for (unsigned prefixes : {0u, 1u, 2u, 3u, 4u}) {
      for (bool extended : {false, true}) {
        const auto whole = vm::load_cell_slice(make_gas_prices(prefixes, extended));
        for (unsigned bits : {0u, 1u, 8u}) {
          for (unsigned refs : {0u, 1u}) {
            vm::CellBuilder cb;
            ASSERT_TRUE(cb.append_cellslice_bool(whole) && cb.store_zeroes_bool(bits));
            if (refs) {
              cb.store_ref(vm::CellBuilder().finalize());
            }
            const auto verdict = read_gas_prices(cb.finalize(), param);
            const bool exact = bits == 0 && refs == 0;
            ASSERT_EQ(exact, verdict.scheme);
            ASSERT_EQ(exact, verdict.phase_reader);
            ASSERT_TRUE(verdict.config_reader);
          }
        }
      }
    }
  }
}

namespace {

// val_registry_config_v1#01 contract_address:bits256
td::Ref<vm::Cell> registry_value(int fill, int tag = 1, int address_bits = 256, int refs = 0) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(tag, 8));
  for (int i = 0; i < address_bits; i++) {
    CHECK(cb.store_long_bool(fill, 1));
  }
  for (int i = 0; i < refs; i++) {
    CHECK(cb.store_ref_bool(vm::CellBuilder{}.finalize()));
  }
  return cb.finalize();
}

// Every value differs in one place from an accepted one. The last two are special cells: a library cell,
// which has exactly the size of the value, and a pruned branch that stands for an accepted value.
std::vector<std::pair<std::string, td::Ref<vm::Cell>>> malformed_registry_values() {
  vm::CellBuilder library;
  CHECK(library.store_long_bool(2, 8) && library.store_bits_bool(registry_value(1)->get_hash().bits(), 256));
  return {{"one bit more", registry_value(1, 1, 257)},
          {"one bit less", registry_value(1, 1, 255)},
          {"no address", registry_value(1, 1, 0)},
          {"empty cell", vm::CellBuilder{}.finalize()},
          {"a reference", registry_value(1, 1, 256, 1)},
          {"tag 0", registry_value(1, 0)},
          {"tag 2", registry_value(1, 2)},
          {"library cell", library.finalize(true)},
          {"pruned branch", vm::CellBuilder::do_create_pruned_branch(registry_value(1), 1)}};
}

td::Ref<vm::Cell> with_registry(vm::Dictionary configuration, td::Ref<vm::Cell> value) {
  if (value.not_null()) {
    CHECK(configuration.set_ref(td::BitArray<32>{46}, std::move(value)));
  }
  return configuration.get_root_cell();
}

}  // namespace

// The collator and the validator refuse a whole block when either check fails.
TEST(ValidatorRegistry, address_can_be_absent_added_changed_and_removed) {
  td::Bits256 address;
  auto configuration = full_configuration(address);
  auto absent = with_registry(configuration, {});
  auto zero = with_registry(configuration, registry_value(0));
  auto set = with_registry(configuration, registry_value(1));
  for (const auto& root : {absent, zero, set}) {
    ASSERT_TRUE(block::valid_config_data(root, address));
  }
  expect_ok(block::valid_config_transition(absent, set));
  expect_ok(block::valid_config_transition(set, zero));
  expect_ok(block::valid_config_transition(set, absent));
}

TEST(ValidatorRegistry, malformed_values_are_refused) {
  td::Bits256 address;
  auto configuration = full_configuration(address);
  for (const auto& [what, value] : malformed_registry_values()) {
    if (block::gen::ConfigParam{46}.validate_ref(1024, value) ||
        block::valid_config_data(with_registry(configuration, value), address)) {
      LOG(FATAL) << "accepted: " << what;
    }
  }
}

TEST(ValidatorRegistry, reader_returns_the_address_or_nothing_or_an_error) {
  td::Bits256 address;
  auto configuration = full_configuration(address);
  auto read = [&](td::Ref<vm::Cell> value) {
    auto config = block::Config::unpack_config(with_registry(configuration, std::move(value)), address);
    CHECK(config.is_ok());
    return config.ok()->get_validator_registry_address();
  };
  for (const auto& value : {td::Ref<vm::Cell>{}, registry_value(0)}) {
    auto unset = read(value);
    ASSERT_TRUE(unset.is_ok());
    ASSERT_TRUE(!unset.ok());
  }
  auto set = read(registry_value(1));
  ASSERT_TRUE(set.is_ok());
  ASSERT_TRUE(bool(set.ok()));
  ASSERT_EQ(td::Bits256::ones(), set.ok().value());
  for (const auto& [what, value] : malformed_registry_values()) {
    if (read(value).is_ok()) {
      LOG(FATAL) << "read: " << what;
    }
  }
}
