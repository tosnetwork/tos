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
*/
#pragma once
#include <map>

#include "interfaces/validator-manager.h"
#include "quic/quic-sender.h"
#include "validator/shard-block-confirmations.h"
#include "validator/shard-block-subscription.h"

namespace tos::validator {

class ShardBlockVerifier : public td::actor::Actor {
 public:
  ShardBlockVerifier(adnl::AdnlNodeIdShort local_id, td::Ref<MasterchainState> last_masterchain_state,
                     td::Ref<ValidatorManagerOptions> opts, td::actor::ActorId<ValidatorManager> manager,
                     td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<quic::QuicSender> quic)
      : local_id_(local_id)
      , last_masterchain_state_(last_masterchain_state)
      , opts_(std::move(opts))
      , manager_(std::move(manager))
      , adnl_(std::move(adnl))
      , quic_(std::move(quic))
      , confirmations_([this](const BlockIdExt& block_id) { return registered_seqno(block_id); }) {
  }

  void start_up() override;
  void tear_down() override;
  void update_masterchain_state(td::Ref<MasterchainState> state);
  void wait_shard_blocks(std::vector<BlockIdExt> blocks, td::Promise<td::Unit> promise);

  void update_options(td::Ref<ValidatorManagerOptions> opts) {
    if (config_ != opts->get_shard_block_verifier_config()) {
      update_config(opts->get_shard_block_verifier_config());
    }
    opts_ = std::move(opts);
  }

  void alarm() override;

 private:
  adnl::AdnlNodeIdShort local_id_;
  td::Ref<MasterchainState> last_masterchain_state_;
  td::Ref<ValidatorManagerOptions> opts_;
  td::actor::ActorId<ValidatorManager> manager_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<quic::QuicSender> quic_;

  td::Ref<ShardBlockVerifierConfig> config_;
  std::set<adnl::AdnlNodeIdShort> all_trusted_nodes_;

  td::Timestamp send_subscribe_at_ = td::Timestamp::never();

  ShardBlockConfirmations confirmations_;
  // Recovery of dropped confirmations, per (trusted node, shard) subscription.
  using SubscriptionKey = ShardBlockVerifierSubscriptions::Key;
  ShardBlockVerifierSubscriptions subscriptions_;

  void update_config(td::Ref<ShardBlockVerifierConfig> new_config);
  void process_message(adnl::AdnlNodeIdShort src, td::BufferSlice data);

  std::optional<BlockSeqno> registered_seqno(const BlockIdExt& block_id) const;
  void collect_resend_requests();
  void subscription_answered(SubscriptionKey key, td::Result<td::BufferSlice> R);
};

}  // namespace tos::validator
