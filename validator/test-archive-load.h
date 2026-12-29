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
#include <string>
#include <vector>

#include "full-node-fast-sync-overlays.hpp"

// Compiled only with TOS_ARCHIVE_LOAD_CLIENT, for a test: a member of the internal overlays that
// asks one validator for archives and blocks at a given rate and throws the answers away.
namespace tos::validator::fullnode {

// Beside each internal overlay runs one of these, if TOS_TEST_ARCHIVE_LOAD names a file. The file
// is read again every second, and nothing is asked while it does not exist. Its lines:
//
//   target <identity, hexadecimal>    the validator to ask
//   archive <masterchain seqno>       an archive to ask for; may be repeated
//   block <block id>                  a block to ask for; may be repeated; used by its own shard
//   masterchain <n>                   slices of masterchain archives a second
//   shard <n>                         slices of shard archives a second
//   blocks <n>                        blocks of this shard a second
//   store <directory>                 instead of all that: download each archive once, whole, with the
//                                     code of the node, and keep it there
//
// What was asked and answered so far is written every second to <file>.<shard>.log.
class ArchiveLoad final : public td::actor::Actor {
 public:
  ArchiveLoad(td::actor::ActorId<FullNodeFastSyncOverlay> overlay_actor, adnl::AdnlNodeIdShort local_id,
              ShardIdFull shard, overlay::OverlayIdShort overlay_id, td::actor::ActorId<overlay::Overlays> overlays,
              td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<ValidatorManagerInterface> validator_manager)
      : overlay_actor_(overlay_actor)
      , local_id_(local_id)
      , shard_(shard)
      , overlay_id_(overlay_id)
      , overlays_(overlays)
      , adnl_(adnl)
      , validator_manager_(validator_manager) {
  }

  // Nothing if the variable is not set.
  static void run(td::actor::ActorId<FullNodeFastSyncOverlay> overlay_actor, adnl::AdnlNodeIdShort local_id,
                  ShardIdFull shard, overlay::OverlayIdShort overlay_id, td::actor::ActorId<overlay::Overlays> overlays,
                  td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<ValidatorManagerInterface> validator_manager);

  void start_up() override;
  void alarm() override;

 private:
  static constexpr double kTick = 0.05;
  static constexpr double kTimeout = 5.0;
  static constexpr size_t kMaxPending = 400;
  static constexpr td::int32 kSliceSize = 1 << 21;

  struct Orders {
    adnl::AdnlNodeIdShort target = adnl::AdnlNodeIdShort::zero();
    std::vector<BlockSeqno> archives;
    std::vector<BlockIdExt> blocks;
    double archive_rate = 0;
    double block_rate = 0;
    std::string store;
  };
  struct Counts {
    td::uint64 asked = 0;
    td::uint64 answered = 0;
    td::uint64 empty = 0;
    td::uint64 failed = 0;
    td::uint64 bytes = 0;
    std::string to_json() const;
  };

  td::Result<Orders> read_orders() const;
  void once_a_second();
  void write_counts();
  void ask_for_archive();
  void got_archive_id(BlockSeqno seqno, td::Result<td::BufferSlice> answer);
  void got_slice(td::Result<td::BufferSlice> answer);
  void ask_for_block();
  void got_block(td::Result<td::BufferSlice> answer);
  void store_next();
  void stored(BlockSeqno seqno, td::Result<std::string> file);
  void overlay_gone();
  template <typename Done>
  void ask(td::BufferSlice query, Done done);

  td::actor::ActorId<FullNodeFastSyncOverlay> overlay_actor_;
  adnl::AdnlNodeIdShort local_id_;
  ShardIdFull shard_;
  overlay::OverlayIdShort overlay_id_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;

  std::string file_;
  std::optional<Orders> orders_;
  td::Timestamp next_second_;
  td::Timestamp last_tick_;
  double archives_due_ = 0;
  double blocks_due_ = 0;
  size_t next_archive_ = 0;
  size_t next_block_ = 0;
  size_t pending_ = 0;
  // The numbers of the archives at the target; nothing while the question is open.
  std::map<BlockSeqno, std::optional<td::uint64>> archive_ids_;
  Counts slices_;
  Counts blocks_;

  bool storing_ = false;
  td::Timestamp store_at_ = td::Timestamp::now();
  size_t next_to_store_ = 0;
  td::uint64 failed_to_store_ = 0;
};

}  // namespace tos::validator::fullnode
