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

// A validator group must only be created when this build fully understands the
// workchain's consensus configuration. Anything else -- the parameter absent,
// the cell malformed, the per-workchain entry missing, reserved flag bits set,
// or a protocol version newer than this build supports -- has to fail closed:
// running a group anyway would either select a different consensus
// implementation (splitting the network between binary versions) or abort in
// the bridge's version check.
//
// These tests drive real ConfigParam 30 cells through the real parser
// (block::Config::get_new_consensus_config) into the admission predicate that
// ValidatorManagerImpl uses for both validator and observer groups, so they
// cover the whole decision path. The unsupported-version case uses a struct
// because the two-bit on-chain field cannot encode a version above 3.

#include <initializer_list>
#include <utility>

#include "block/mc-config.h"
#include "td/utils/tests.h"
#include "tos/tos-types.h"
#include "vm/cells.h"
#include "vm/dict.h"

namespace {

// simplex_config_v2#22 flags:(## 5) protocol_version:(## 2) use_quic:Bool
//   slots_per_leader_window:(## 32) noncritical_params:(HashmapE 8 uint32)
td::Ref<vm::Cell> make_simplex_v2(unsigned flags, unsigned protocol_version) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x22, 8));
  CHECK(cb.store_long_bool(flags, 5));
  CHECK(cb.store_long_bool(protocol_version, 2));
  CHECK(cb.store_long_bool(0, 1));   // use_quic
  CHECK(cb.store_long_bool(4, 32));  // slots_per_leader_window (>= 1)
  CHECK(cb.store_long_bool(0, 1));   // empty HashmapE
  return cb.finalize();
}

// A v2 entry as the canonical genesis template writes it: protocol 2, QUIC on,
// the given leader window and noncritical parameters (key -> uint32 value).
td::Ref<vm::Cell> make_genesis_simplex_v2(td::uint32 slots_per_leader_window,
                                          std::initializer_list<std::pair<unsigned, td::uint32>> noncritical) {
  vm::Dictionary params{8};
  for (const auto& [key, value] : noncritical) {
    td::BitArray<8> key_bits;
    key_bits.store_ulong(key);
    vm::CellBuilder value_builder;
    CHECK(value_builder.store_long_bool(value, 32));
    CHECK(params.set_builder(key_bits, value_builder));
  }
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x22, 8));
  CHECK(cb.store_long_bool(0, 5));  // flags
  CHECK(cb.store_long_bool(2, 2));  // protocol_version
  CHECK(cb.store_long_bool(1, 1));  // use_quic
  CHECK(cb.store_long_bool(slots_per_leader_window, 32));
  CHECK(cb.store_maybe_ref(params.get_root_cell()));
  return cb.finalize();
}

td::Bits256 bits256_from_hex(td::Slice hex) {
  td::Bits256 out;
  CHECK(out.from_hex(hex) == 256);
  return out;
}

// simplex_config#21 flags:(## 7) use_quic:Bool target_rate_ms:uint32
//   slots_per_leader_window:(## 32) first_block_timeout_ms:uint32
//   max_leader_window_desync:uint32
td::Ref<vm::Cell> make_simplex_v1(unsigned flags) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x21, 8));
  CHECK(cb.store_long_bool(flags, 7));
  CHECK(cb.store_long_bool(0, 1));      // use_quic
  CHECK(cb.store_long_bool(400, 32));   // target_rate_ms
  CHECK(cb.store_long_bool(4, 32));     // slots_per_leader_window (>= 1)
  CHECK(cb.store_long_bool(2000, 32));  // first_block_timeout_ms
  CHECK(cb.store_long_bool(250, 32));   // max_leader_window_desync
  return cb.finalize();
}

// new_consensus_config_all#10 mc:(Maybe ^NewConsensusConfig)
//   shard:(Maybe ^NewConsensusConfig)
td::Ref<vm::Cell> make_param30(td::Ref<vm::Cell> mc, td::Ref<vm::Cell> shard) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x10, 8));
  if (mc.not_null()) {
    CHECK(cb.store_long_bool(1, 1) && cb.store_ref_bool(std::move(mc)));
  } else {
    CHECK(cb.store_long_bool(0, 1));
  }
  if (shard.not_null()) {
    CHECK(cb.store_long_bool(1, 1) && cb.store_ref_bool(std::move(shard)));
  } else {
    CHECK(cb.store_long_bool(0, 1));
  }
  return cb.finalize();
}

// A configuration dictionary holding only ConfigParam 30 (when given) plus a
// filler so the root is never null. ConfigParam 29 is deliberately absent:
// get_consensus_config() falls back to defaults, which is what a node without
// an explicit consensus config sees.
std::unique_ptr<block::Config> make_config(td::Ref<vm::Cell> param30) {
  vm::Dictionary cfg{32};
  if (param30.not_null()) {
    td::BitArray<32> key;
    key.store_ulong(30);
    CHECK(cfg.set_ref(key.cbits(), 32, std::move(param30)));
  }
  td::BitArray<32> param0;
  param0.store_ulong(0);
  vm::CellBuilder addr;
  addr.store_zeroes(256);
  CHECK(cfg.set_ref(param0.cbits(), 32, addr.finalize()));
  auto r_config = block::Config::unpack_config(cfg.get_root_cell());
  CHECK(r_config.is_ok());
  return r_config.move_as_ok();
}

bool admissible(const std::unique_ptr<block::Config>& config, tos::WorkchainId wc) {
  return tos::consensus_group_admissible(config->get_new_consensus_config(wc));
}

}  // namespace

TEST(ConsensusConfigAdmission, supported_version_is_admissible) {
  // The baseline: a well-formed v2 entry at the highest version this build
  // supports must be accepted for both the masterchain and a basechain.
  auto config = make_config(make_param30(make_simplex_v2(0, tos::NewConsensusConfig::MAX_SUPPORTED_PROTOCOL_VERSION),
                                         make_simplex_v2(0, tos::NewConsensusConfig::MAX_SUPPORTED_PROTOCOL_VERSION)));
  ASSERT_TRUE(admissible(config, tos::masterchainId));
  ASSERT_TRUE(admissible(config, tos::basechainId));
}

TEST(ConsensusConfigAdmission, legacy_v1_entry_is_admissible) {
  auto config = make_config(make_param30(make_simplex_v1(0), make_simplex_v1(0)));
  ASSERT_TRUE(admissible(config, tos::masterchainId));
  ASSERT_TRUE(admissible(config, tos::basechainId));
}

TEST(ConsensusConfigAdmission, selection_keeps_the_exact_parsed_cell_hash) {
  auto mc_cell = make_simplex_v2(0, 2);
  auto shard_cell = make_simplex_v1(0);
  td::Bits256 mc_hash{mc_cell->get_hash().bits()};
  td::Bits256 shard_hash{shard_cell->get_hash().bits()};
  auto config = make_config(make_param30(std::move(mc_cell), std::move(shard_cell)));

  auto mc = config->get_selected_new_consensus_config(tos::masterchainId);
  auto shard = config->get_selected_new_consensus_config(tos::basechainId);
  ASSERT_TRUE(static_cast<bool>(mc));
  ASSERT_TRUE(static_cast<bool>(shard));
  ASSERT_EQ(mc.value().cell_hash, mc_hash);
  ASSERT_EQ(shard.value().cell_hash, shard_hash);
  ASSERT_EQ(mc.value().config.protocol_version, 2u);
  ASSERT_EQ(shard.value().config.protocol_version, 0u);
}

TEST(ConsensusConfigAdmission, protocol_three_cell_is_admissible_and_has_distinct_identity) {
  auto version2 = make_simplex_v2(0, 2);
  auto version3 = make_simplex_v2(0, 3);
  const td::Bits256 version2_hash{version2->get_hash().bits()};
  const td::Bits256 version3_hash{version3->get_hash().bits()};
  ASSERT_TRUE(version2_hash != version3_hash);
  auto config = make_config(make_param30(version3, version3));
  for (const auto wc : {tos::masterchainId, tos::basechainId}) {
    ASSERT_TRUE(admissible(config, wc));
    auto selected = config->get_selected_new_consensus_config(wc);
    ASSERT_TRUE(static_cast<bool>(selected));
    ASSERT_EQ(selected.value().config.protocol_version, 3u);
    ASSERT_EQ(selected.value().cell_hash, version3_hash);
    ASSERT_TRUE(selected.value().cell_hash != version2_hash);
  }
}

TEST(ConsensusConfigAdmission, canonical_genesis_entries_are_admissible) {
  // The masterchain and shard entries of crypto/smartcont/gen-zerostate.fif.
  // The shard entry runs protocol 2 with 16-slot leader windows and a 64-window
  // desync bound; this build must accept it and read every field as written.
  // The cell hashes are the ones test/validator/consensus/simplex2-genesis-config.fif
  // pins against the template's own Fift encoding.
  auto mc_cell = make_genesis_simplex_v2(4, {{0, 400}, {1, 700}, {10, 250}, {13, 300}});
  auto shard_cell = make_genesis_simplex_v2(16, {{0, 400}, {1, 700}, {10, 64}, {13, 300}});
  ASSERT_EQ(td::Bits256{mc_cell->get_hash().bits()},
            bits256_from_hex("131A33C486174558385E855E497FCD8039019F82E43BE9DB953087FFF6C03457"));
  ASSERT_EQ(td::Bits256{shard_cell->get_hash().bits()},
            bits256_from_hex("8C97884D0AD8EA682D704782C056F846C33D57777FC01AD90C0F24E2B90E0B09"));

  auto config = make_config(make_param30(std::move(mc_cell), std::move(shard_cell)));
  ASSERT_TRUE(admissible(config, tos::masterchainId));
  ASSERT_TRUE(admissible(config, tos::basechainId));

  auto mc = config->get_new_consensus_config(tos::masterchainId);
  auto shard = config->get_new_consensus_config(tos::basechainId);
  ASSERT_TRUE(static_cast<bool>(mc));
  ASSERT_TRUE(static_cast<bool>(shard));
  for (const auto* entry : {&mc.value(), &shard.value()}) {
    ASSERT_EQ(entry->protocol_version, 2u);
    ASSERT_EQ(entry->noncritical_params.target_rate.count(), 400);
    ASSERT_EQ(entry->noncritical_params.first_block_timeout.count(), 700);
    ASSERT_EQ(entry->noncritical_params.min_block_interval.count(), 300);
  }
  ASSERT_EQ(mc.value().slots_per_leader_window, 4u);
  ASSERT_EQ(mc.value().noncritical_params.max_leader_window_desync, 250u);
  ASSERT_EQ(shard.value().slots_per_leader_window, 16u);
  ASSERT_EQ(shard.value().noncritical_params.max_leader_window_desync, 64u);
}

TEST(ConsensusConfigAdmission, missing_parameter_fails_closed) {
  // The case that used to fall back to the abandoned consensus stack.
  auto config = make_config({});
  ASSERT_TRUE(!admissible(config, tos::masterchainId));
  ASSERT_TRUE(!admissible(config, tos::basechainId));
}

TEST(ConsensusConfigAdmission, missing_workchain_entry_fails_closed) {
  // Present parameter, but the side this node validates is `nothing`.
  auto only_shard = make_config(make_param30({}, make_simplex_v2(0, 2)));
  ASSERT_TRUE(!admissible(only_shard, tos::masterchainId));
  ASSERT_TRUE(admissible(only_shard, tos::basechainId));

  auto only_mc = make_config(make_param30(make_simplex_v2(0, 2), {}));
  ASSERT_TRUE(admissible(only_mc, tos::masterchainId));
  ASSERT_TRUE(!admissible(only_mc, tos::basechainId));
}

TEST(ConsensusConfigAdmission, twostep_sign_overlay_id_gate_turns_on_at_protocol_3) {
  // The overlay-id-bound two-step signing form turns on exactly at protocol
  // version 3, read here through the real ConfigParam 30 parser. Versions 0-2
  // keep the legacy form; version 3 (the 2-bit field maximum) binds the overlay
  // id. This reads the gate independently of the admission predicate.
  for (unsigned v = 0; v <= 2; ++v) {
    auto config = make_config(make_param30(make_simplex_v2(0, v), make_simplex_v2(0, v)));
    auto parsed = config->get_new_consensus_config(tos::masterchainId);
    ASSERT_TRUE(static_cast<bool>(parsed));
    ASSERT_EQ(parsed.value().protocol_version, v);
    ASSERT_TRUE(!parsed.value().twostep_sign_overlay_id());
  }
  auto config = make_config(make_param30(make_simplex_v2(0, 3), make_simplex_v2(0, 3)));
  auto parsed = config->get_new_consensus_config(tos::masterchainId);
  ASSERT_TRUE(static_cast<bool>(parsed));
  ASSERT_EQ(parsed.value().protocol_version, 3u);
  ASSERT_TRUE(parsed.value().twostep_sign_overlay_id());
}

TEST(ConsensusConfigAdmission, newer_protocol_version_fails_closed) {
  // Version 4 cannot be encoded in the two-bit field. Check the admission
  // boundary directly so a future in-memory configuration still fails closed.
  const tos::NewConsensusConfig future{.protocol_version = 4};
  ASSERT_TRUE(!future.protocol_version_supported());
  ASSERT_TRUE(!tos::consensus_group_admissible(td::optional<tos::NewConsensusConfig>{future}));
}

TEST(ConsensusConfigAdmission, reserved_flag_bits_fail_closed) {
  // Reserved bits carry no meaning in any supported implementation, so a
  // configuration that sets them is one this build cannot claim to run.
  for (unsigned bit = 0; bit < 5; ++bit) {
    auto config = make_config(make_param30(make_simplex_v2(1u << bit, 2), make_simplex_v2(1u << bit, 2)));
    ASSERT_TRUE(!admissible(config, tos::masterchainId));
    ASSERT_TRUE(!admissible(config, tos::basechainId));
  }
  for (unsigned bit = 0; bit < 7; ++bit) {
    auto config = make_config(make_param30(make_simplex_v1(1u << bit), make_simplex_v1(1u << bit)));
    ASSERT_TRUE(!admissible(config, tos::masterchainId));
    ASSERT_TRUE(!admissible(config, tos::basechainId));
  }
}

TEST(ConsensusConfigAdmission, malformed_parameter_fails_closed) {
  // An unknown constructor tag: the parameter is present but unparseable.
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0xff, 8));
  cb.store_zeroes(64);
  auto config = make_config(cb.finalize());
  ASSERT_TRUE(!admissible(config, tos::masterchainId));
  ASSERT_TRUE(!admissible(config, tos::basechainId));
}

TEST(ConsensusConfigAdmission, unknown_inner_constructor_fails_closed) {
  // Well-formed outer wrapper, unparseable per-workchain entry.
  vm::CellBuilder inner;
  CHECK(inner.store_long_bool(0x2f, 8));
  inner.store_zeroes(64);
  auto entry = inner.finalize();
  auto config = make_config(make_param30(entry, entry));
  ASSERT_TRUE(!admissible(config, tos::masterchainId));
  ASSERT_TRUE(!admissible(config, tos::basechainId));
}
