/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Masterchain states and block headers built cell by cell for tests, and the two lite-server
// answers a node would give for them.
//
// The states are assembled with the cell builder directly, not with the schema packers, so a
// reader under test is not checked against its own encoder. The answers are produced along
// the same access path the lite server takes: the configuration answer unpacks the state the
// way the configuration query does and then visits the requested parameters; the statistics
// answer walks the dictionary with the same lookup, start key and equality rule.
#pragma once

#include <string>
#include <vector>

#include "td/utils/Status.h"
#include "tos/tos-types.h"
#include "vm/cells.h"
#include "vm/cells/CellBuilder.h"

#include "creator-stats-proof.h"

namespace ro_synth {

enum class StatsKind {
  // flags.0 clear, no statistics field
  NotRecorded,
  // block_create_stats#17 with a plain dictionary
  Ordinary,
  // block_create_stats_ext#34 with an augmented dictionary
  Augmented,
  // flags.0 set, followed by a constructor tag no schema defines
  UnknownTag,
};

// How the masterchain extension cell is laid out around its auxiliary cell.
enum class ExtensionLayout {
  // A global balance with no other currencies: the auxiliary cell is the last reference.
  Plain,
  // A global balance with a non-empty dictionary of other currencies, which adds a reference
  // after the auxiliary cell. Legal.
  OtherCurrencies,
  // No auxiliary cell at all. Not a legal state.
  AuxiliaryMissing,
  // A reference after the global balance that no schema field accounts for. Not a legal state.
  TrailingReference,
};

struct StateSpec {
  td::uint32 seqno{1000};
  td::uint32 gen_utime{1798000000};
  StatsKind stats{StatsKind::Ordinary};
  std::vector<ro_verify::KeyedRow> rows;
  // An already built plain dictionary, used for StatsKind::Ordinary when `rows` is empty. It
  // lets several states share most of a large dictionary, as consecutive blocks do.
  td::Ref<vm::Cell> ordinary_dict_root;
  // Members of ConfigParam 34 and 35. An empty list leaves the parameter out.
  std::vector<ro_verify::ValidatorMember> cp34;
  std::vector<ro_verify::ValidatorMember> cp35;
  // When non-zero, the member count the header of ConfigParam 34 declares in place of the real
  // one: a set whose header and list disagree.
  td::uint32 cp34_declared_total{0};
  // Seeds the deterministic public keys of the members.
  td::uint64 key_seed{1};
  ExtensionLayout extension{ExtensionLayout::Plain};
};

struct ChainPoint {
  td::Ref<vm::Cell> state_root;
  td::Ref<vm::Cell> block_root;
  tos::BlockIdExt id;
};

// Builds the state and a block header whose state update commits to it.
td::Result<ChainPoint> build_chain_point(const StateSpec& spec);

// Header proof for the state root, as the lite server builds it.
td::Result<std::string> serve_state_root_proof(const ChainPoint& point);

// liteServer.getValidatorStats for the point's block.
td::Result<ro_verify::StatsReply> serve_validator_stats(const ChainPoint& point, int mode, int limit,
                                                        const td::Bits256& start_after);

// liteServer.getConfigParams for the point's block, state mode only.
td::Result<ro_verify::ConfigReply> serve_config_params(const ChainPoint& point, std::vector<int> params);

// A statistics row whose eight numbers are all distinct and derived from `n`.
ro_verify::CreatorRow sample_row(td::uint64 n);

// Serializes one statistics row, for callers that build a dictionary themselves.
bool store_creator_row(vm::CellBuilder& cb, const ro_verify::CreatorRow& row);

// A 256-bit key from a hex string of up to 64 digits, right-padded with zeros.
td::Bits256 key_from_hex(td::Slice hex_prefix);

}  // namespace ro_synth
