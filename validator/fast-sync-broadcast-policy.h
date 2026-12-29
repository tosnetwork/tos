#pragma once

#include <algorithm>

#include "overlay/overlays.h"

namespace tos::validator::fullnode {

inline void set_fast_sync_broadcast_policy(overlay::OverlayOptions &options, bool receive_broadcasts) {
  using Flags = overlay::OverlayMemberFlags;
  // Validators originate Plumtree traffic but still receive ordinary external
  // messages, including fixed-neighbour FEC. Unmonitored clients stay opted out.
  options.default_permanent_members_flags_ = Flags::DoNotReceivePlumtreeBroadcasts;
  options.local_overlay_member_flags_ = options.is_original_sender_
                                            ? Flags::DoNotReceivePlumtreeBroadcasts
                                            : (receive_broadcasts ? 0u : Flags::DoNotReceiveBroadcasts);
}

// The largest broadcast that a member who is no validator may send: a user
// message of the size the chain allows, with room for what is around it.
inline td::uint32 fast_sync_user_broadcast_limit(td::uint32 max_user_message_size) {
  constexpr td::uint64 kEnvelope = 1024;
  return static_cast<td::uint32>(
      std::min<td::uint64>(td::uint64{max_user_message_size} + kEnvelope, overlay::Overlays::max_fec_broadcast_size()));
}

// Validators send anything, without a check by the application. Every other
// sender may send broadcasts of the size of a user message, small or in parts,
// and the application checks each before it is delivered or passed on. There is
// no Trusted flag here: it would leave that check out.
inline overlay::OverlayPrivacyRules fast_sync_privacy_rules(const std::vector<adnl::AdnlNodeIdShort> &validators,
                                                            td::uint32 max_user_message_size) {
  std::map<PublicKeyHash, td::uint32> authorized_keys;
  for (const auto &id : validators) {
    authorized_keys[id.pubkey_hash()] = overlay::Overlays::max_fec_broadcast_size();
  }
  return overlay::OverlayPrivacyRules{fast_sync_user_broadcast_limit(max_user_message_size),
                                      overlay::CertificateFlags::AllowFec, std::move(authorized_keys)};
}

}  // namespace tos::validator::fullnode
