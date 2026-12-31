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

#include <functional>
#include <optional>

#include "adnl/adnl-ext-client.h"
#include "overlay/overlays.h"
#include "td/utils/port/FileFd.h"
#include "tos/tos-types.h"
#include "validator/validator.h"

#include "archive-parallel.h"

namespace tos {

namespace validator {

namespace fullnode {

class DownloadArchiveSlice : public td::actor::Actor {
 public:
  struct Source {
    adnl::AdnlNodeIdShort id;
    std::shared_ptr<void> lease;
    std::optional<td::uint64> archive{};
  };
  struct Plan {
    std::vector<Source> sources;
    bool speculative = false;
    std::function<void(adnl::AdnlNodeIdShort, bool)> feedback;
    std::function<void(adnl::AdnlNodeIdShort)> record_probe;
  };

  DownloadArchiveSlice(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                       adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay_id,
                       adnl::AdnlNodeIdShort download_from, td::Timestamp timeout,
                       td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                       td::actor::ActorId<overlay::Overlays> overlays, td::actor::ActorId<adnl::Adnl> adnl,
                       td::actor::ActorId<adnl::AdnlExtClient> client, td::Promise<std::string> promise,
                       std::function<void()> on_missing, Plan plan);

  void abort_query(td::Status reason);
  void alarm() override;
  void finish_query();

  void start_up() override;
  void got_node_to_download(adnl::AdnlNodeIdShort node);
  void got_archive_info(td::BufferSlice data);
  void get_archive_slice();
  void got_archive_slice(td::BufferSlice data);

  static constexpr td::uint32 slice_size() {
    return 1 << 21;
  }

 private:
  void probe_sources();
  void source_info(size_t i, td::Result<td::BufferSlice> data);
  void slice_failed(td::Status reason);
  void retry_slice(td::Status reason);
  Plan plan_;
  size_t pending_ = 0;
  unsigned slice_retries_ = 0;
  BlockSeqno masterchain_seqno_;
  ShardIdFull shard_prefix_;
  ArchiveDownloadDir tmp_dir_;
  std::string tmp_name_;
  td::FileFd fd_;
  adnl::AdnlNodeIdShort local_id_;
  overlay::OverlayIdShort overlay_id_;
  td::uint64 offset_ = 0;
  td::uint64 archive_id_;

  adnl::AdnlNodeIdShort download_from_ = adnl::AdnlNodeIdShort::zero();

  td::Timestamp timeout_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;
  td::Promise<std::string> promise_;
  std::function<void()> on_missing_;

  td::uint64 prev_logged_sum_ = 0;
  td::Timer prev_logged_timer_;
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
