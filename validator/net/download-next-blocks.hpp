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

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <optional>

#include "adnl/adnl-ext-client.h"
#include "overlay/overlays.h"
#include "tos/tos-types.h"
#include "validator/validator.h"

namespace tos {

namespace validator {

namespace fullnode {

// Rejects a nextBlocksFull response that exceeds max_blocks (a peer could
// otherwise pack many small DataFull entries into one response within the
// byte-size cap, amplifying TL-deserialization/allocation cost) or that
// contains an empty block placeholder mixed in with real ones.
td::Status validate_next_blocks_full(const std::vector<tl_object_ptr<tos_api::tosNode_DataFull>>& blocks,
                                     td::uint32 max_blocks);

// How the peer replied to the next-blocks query itself, before any block in the
// reply was checked. A peer that does not know a query sends no reply at all, so
// `none` is the only sign of an unsupported query and also the sign of a lost one.
enum class NextBlocksReply {
  none,       // no reply arrived: a timeout or a transport error
  answered,   // a reply in the format of the query that was sent
  malformed,  // a reply that does not parse as the format of the query
};

class DownloadNextBlocks : public td::actor::Actor {
 public:
  // `reply`, when set, learns how the peer replied once a query has been sent; it
  // is left unset when the next block was found locally or no peer was available.
  DownloadNextBlocks(adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay_id, BlockHandle handle,
                     adnl::AdnlNodeIdShort download_from, td::uint32 priority, bool allow_many,
                     td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                     td::actor::ActorId<overlay::Overlays> overlays, td::actor::ActorId<adnl::AdnlExtClient> client,
                     td::Promise<BlockHandle> promise, td::Promise<NextBlocksReply> reply = {}
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
                     ,
                     std::optional<bool> internal_for_test = {}
#endif
  );

  void start_up() override;
  td::actor::Task<> run();
  td::actor::Task<> process_block(tl_object_ptr<tos_api::tosNode_DataFull> obj);

 private:
  // Settles `reply_` once; later calls do nothing.
  void report_reply(NextBlocksReply reply);

  adnl::AdnlNodeIdShort local_id_;
  overlay::OverlayIdShort overlay_id_;
  BlockHandle handle_;
  BlockIdExt start_prev_id_;

  adnl::AdnlNodeIdShort download_from_ = adnl::AdnlNodeIdShort::zero();

  td::uint32 priority_;

  bool allow_many_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;
  td::Promise<BlockHandle> promise_;
  td::Promise<NextBlocksReply> reply_;

  bool success_ = false;
  bool success_local_ = false;

#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
  // Whether it downloads from inside. Not known: nothing is noted about it.
  std::optional<bool> internal_for_test_;
#endif

  static constexpr td::uint32 MAX_BLOCKS = 10;
  static constexpr size_t MAX_SIZE_MANY = (1 << 20) + 128;
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
