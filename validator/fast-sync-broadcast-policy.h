#pragma once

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

}  // namespace tos::validator::fullnode
