#include <limits>
#include <optional>
#include <set>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "adnl/adnl.h"
#include "fec/fec.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "keys/keys.hpp"
#include "overlay/broadcast-fec.hpp"
#include "overlay/broadcast-plumtree.hpp"
#include "overlay/overlay-node-version.h"
#include "overlay/overlay.hpp"
#include "td/actor/actor.h"
#include "td/utils/crypto.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"
#include "validator/fast-sync-broadcast-policy.h"

namespace tos::overlay {

class OverlayImplPeerCleanupTest {
 public:
  static void add_deletable_peer_with_plumtree_state(OverlayImpl &overlay, adnl::AdnlNodeIdShort peer_id) {
    CHECK(!overlay.peer_list_.peers_.exists(peer_id));
    overlay.peer_list_.peers_.insert(peer_id, OverlayPeer{OverlayNode{peer_id, overlay.overlay_id_, 0}});
    overlay.broadcasts_plumtree_.add_peer_state_for_test(peer_id);
  }

  static void add_permanent_peer(OverlayImpl &overlay, adnl::AdnlNodeIdShort id) {
    OverlayPeer peer{OverlayNode{id, overlay.overlay_id_, overlay.opts_.default_permanent_members_flags_}};
    peer.set_permanent(true);
    overlay.peer_list_.peers_.insert(id, std::move(peer));
    overlay.update_neighbours(0, false);
  }

  static void admit(OverlayImpl &overlay, OverlayNode node, std::optional<td::uint32> ipv4 = 1) {
    overlay.add_peer(std::move(node), true, false, ipv4);
  }
  static size_t admitted_at(const OverlayImpl &overlay, td::uint32 ipv4) {
    auto it = overlay.peer_list_.admitted_per_ipv4_.find(ipv4);
    return it == overlay.peer_list_.admitted_per_ipv4_.end() ? 0 : it->second;
  }
  static size_t counted_addresses(const OverlayImpl &overlay) {
    return overlay.peer_list_.admitted_per_ipv4_.size();
  }
  static td::uint32 local_flags(const OverlayImpl &overlay) {
    return overlay.peer_list_.local_member_flags_;
  }
  static bool has_peer(const OverlayImpl &overlay, adnl::AdnlNodeIdShort peer_id) {
    return overlay.peer_list_.peers_.exists(peer_id);
  }

  static bool has_plumtree_peer_state(const OverlayImpl &overlay, adnl::AdnlNodeIdShort peer_id) {
    return overlay.broadcasts_plumtree_.has_peer_state_for_test(peer_id);
  }

  static BroadcastsFec &fec(OverlayImpl &overlay) {
    return overlay.broadcasts_fec_;
  }

  // Everything an overlay keeps about members and senders.
  struct Kept {
    size_t peers, limiters, listed, pending;
    td::uint32 max_peers;
    bool operator==(const Kept &) const = default;
  };
  static Kept kept(const OverlayImpl &overlay) {
    const auto &list = overlay.peer_list_;
    return {list.peers_.size(), overlay.authorized_key_limiters_.size(), overlay.authorized_semiprivate_nodes_.size(),
            list.pending_peers_.size(), overlay.opts_.max_peers_};
  }
  static std::vector<adnl::AdnlNodeIdShort> neighbours(const OverlayImpl &overlay) {
    return overlay.peer_list_.neighbours_;
  }

  static void add_eager_peer(OverlayImpl &overlay, adnl::AdnlNodeIdShort peer_id, td::uint32 flags) {
    overlay.peer_list_.peers_.insert(peer_id, OverlayPeer{OverlayNode{peer_id, overlay.overlay_id_, flags}});
    overlay.broadcasts_plumtree_.add_peer_state_for_test(peer_id);
  }
  static bool stays_eager_after_inactivity(OverlayImpl &overlay, adnl::AdnlNodeIdShort peer_id, double seconds) {
    return overlay.broadcasts_plumtree_.prune_inactive_eager_for_test(&overlay, peer_id, seconds);
  }
};

}  // namespace tos::overlay

TEST(Overlay, PlumtreePeerCleanup) {
  tos::overlay::BroadcastsPlumtree plumtree;
  td::Bits256 peer_bits;
  peer_bits.as_slice().fill('p');
  auto peer = tos::adnl::AdnlNodeIdShort{peer_bits};

  plumtree.add_peer_state_for_test(peer);
  ASSERT_TRUE(plumtree.has_peer_state_for_test(peer));
  plumtree.remove_peer_state_for_test(peer);
  ASSERT_TRUE(!plumtree.has_peer_state_for_test(peer));
}

// A peer that refuses only Plumtree broadcasts is never sent anything over Plumtree, so the
// sent-without-activity count never prunes it. The inactivity check must use the same predicate as
// the send paths, or such a peer keeps its eager slot forever.
TEST(Overlay, InactiveEagerPeerThatRefusesPlumtreeIsPruned) {
  using Access = tos::overlay::OverlayImplPeerCleanupTest;
  using tos::overlay::OverlayMemberFlags;
  td::Bits256 local_bits;
  local_bits.as_slice().fill('l');
  tos::overlay::OverlayOptions options;
  options.max_neighbours_ = 0;
  options.enable_plumtree_broadcast_ = false;
  // Not public: a public overlay also requires a fresh node version, which these bare peers lack.
  tos::overlay::OverlayImpl overlay({}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort{local_bits},
                                    tos::overlay::OverlayIdFull{td::BufferSlice{"eager-prune-test"}},
                                    tos::overlay::OverlayType::FixedMemberList, {},
                                    std::make_unique<tos::overlay::Overlays::Callback>(),
                                    tos::overlay::OverlayPrivacyRules{}, "eager-prune-test", std::move(options));
  td::Bits256 refusing_bits;
  refusing_bits.as_slice().fill('r');
  auto refusing = tos::adnl::AdnlNodeIdShort{refusing_bits};
  td::Bits256 receiving_bits;
  receiving_bits.as_slice().fill('v');
  auto receiving = tos::adnl::AdnlNodeIdShort{receiving_bits};
  Access::add_eager_peer(overlay, refusing, OverlayMemberFlags::DoNotReceivePlumtreeBroadcasts);
  Access::add_eager_peer(overlay, receiving, 0);

  // Recently active: both stay.
  ASSERT_TRUE(Access::stays_eager_after_inactivity(overlay, refusing, 1.0));
  ASSERT_TRUE(Access::stays_eager_after_inactivity(overlay, receiving, 1.0));
  // Past the inactivity window: the receiving peer, never sent to, stays; the refusing one goes.
  ASSERT_TRUE(Access::stays_eager_after_inactivity(overlay, receiving, 60.0));
  ASSERT_TRUE(!Access::stays_eager_after_inactivity(overlay, refusing, 60.0));
}

TEST(Overlay, DelPeerCleansPlumtreeState) {
  td::Bits256 local_bits;
  local_bits.as_slice().fill('l');
  auto local_id = tos::adnl::AdnlNodeIdShort{local_bits};

  td::Bits256 peer_bits;
  peer_bits.as_slice().fill('p');
  auto peer_id = tos::adnl::AdnlNodeIdShort{peer_bits};

  tos::overlay::OverlayOptions options;
  options.max_neighbours_ = 0;
  options.enable_plumtree_broadcast_ = false;
  tos::overlay::OverlayImpl overlay(
      {}, {}, {}, {}, {}, local_id, tos::overlay::OverlayIdFull{td::BufferSlice{"peer-cleanup-test"}},
      tos::overlay::OverlayType::Public, {}, std::make_unique<tos::overlay::Overlays::Callback>(),
      tos::overlay::OverlayPrivacyRules{}, "peer-cleanup-test", std::move(options));

  tos::overlay::OverlayImplPeerCleanupTest::add_deletable_peer_with_plumtree_state(overlay, peer_id);
  ASSERT_TRUE(tos::overlay::OverlayImplPeerCleanupTest::has_peer(overlay, peer_id));
  ASSERT_TRUE(tos::overlay::OverlayImplPeerCleanupTest::has_plumtree_peer_state(overlay, peer_id));

  overlay.forget_peer(peer_id);
  ASSERT_TRUE(!tos::overlay::OverlayImplPeerCleanupTest::has_peer(overlay, peer_id));
  ASSERT_TRUE(!tos::overlay::OverlayImplPeerCleanupTest::has_plumtree_peer_state(overlay, peer_id));
}

namespace {
using tos::overlay::OverlayMemberFlags;
using tos::overlay::OverlayNode;

OverlayNode signed_overlay_node(const tos::PrivateKey &key, tos::overlay::OverlayIdShort overlay, td::uint32 flags,
                                td::int32 version) {
  OverlayNode node{tos::adnl::AdnlNodeIdFull{key.compute_public_key()}, overlay, flags, version, td::Slice{}};
  node.update_signature(key.create_decryptor().move_as_ok()->sign(node.to_sign().as_slice()).move_as_ok().as_slice());
  return node;
}
}  // namespace

TEST(Overlay, SignedReceivePolicy) {
  auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  tos::overlay::OverlayIdShort overlay{td::Bits256::ones()};
  for (td::uint32 flags : {0u, 1u, 2u, 3u}) {
    auto node = signed_overlay_node(key, overlay, flags, 100);
    node.check_signature().ensure();
    auto wire = tos::serialize_tl_object(node.tl(), true);
    auto parsed =
        OverlayNode::create(tos::fetch_tl_object<tos::tos_api::overlay_node>(wire.as_slice(), true).move_as_ok())
            .move_as_ok();
    ASSERT_EQ(parsed.flags(), flags);
    parsed.check_signature().ensure();
    auto tampered = node.tl();
    tampered->flags_ ^= 2;
    auto bad = OverlayNode::create(tampered).move_as_ok();
    bad.check_signature().ensure_error();
    auto db =
        tos::create_tl_object<tos::tos_api::overlay_db_nodes>(tos::create_tl_object<tos::tos_api::overlay_nodes>());
    db->nodes_->nodes_.push_back(node.tl());
    auto recovered =
        tos::fetch_tl_object<tos::tos_api::overlay_db_nodes>(tos::serialize_tl_object(db, true), true).move_as_ok();
    auto stored = OverlayNode::create(recovered->nodes_->nodes_[0]).move_as_ok();
    ASSERT_EQ(stored.flags(), flags);
    stored.check_signature().ensure();
  }
  auto unknown = signed_overlay_node(key, overlay, 4, 100).tl();
  ASSERT_TRUE(OverlayNode::create(unknown).is_error());
  unknown->flags_ = -1;
  ASSERT_TRUE(OverlayNode::create(unknown).is_error());
  unknown->flags_ = 0;
  unknown->certificate_ = nullptr;
  ASSERT_TRUE(OverlayNode::create(unknown).is_error());
}

TEST(Overlay, ReceivePolicyChangesNeedNewerSignedDescription) {
  auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  tos::overlay::OverlayIdShort overlay{td::Bits256::ones()};
  auto node = signed_overlay_node(key, overlay, 0, 100);
  node.update(signed_overlay_node(key, overlay, 2, 101));
  ASSERT_EQ(node.flags(), 2u);
  node.check_signature().ensure();
  node.update(signed_overlay_node(key, overlay, 0, 101));
  ASSERT_EQ(node.flags(), 2u);
  node.update(signed_overlay_node(key, overlay, 0, 99));
  ASSERT_EQ(node.flags(), 2u);
  node.update(signed_overlay_node(key, overlay, 0, 102));
  ASSERT_EQ(node.flags(), 0u);
  node.check_signature().ensure();
}

TEST(Overlay, PublicPeersPerAddress) {
  using namespace tos::overlay;
  using Access = OverlayImplPeerCleanupTest;
  constexpr size_t limit = 10;
  constexpr td::uint32 first = 1, second = 2;
  td::Bits256 local_bits;
  local_bits.as_slice().fill('l');
  OverlayIdFull full{td::BufferSlice{"per-address-test"}};
  auto short_id = full.compute_short_id();
  OverlayOptions options;
  options.max_peers_ = 100;
  options.enable_plumtree_broadcast_ = false;
  OverlayImpl overlay({}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort{local_bits}, std::move(full), OverlayType::Public,
                      {}, std::make_unique<Overlays::Callback>(), OverlayPrivacyRules{}, "per-address-test",
                      std::move(options));
  auto now = static_cast<td::int32>(td::Clocks::system());
  std::vector<tos::PrivateKey> keys;
  auto id = [&](size_t i) { return tos::adnl::AdnlNodeIdShort{keys[i].compute_short_id()}; };
  auto admit_new = [&](std::optional<td::uint32> ipv4) {
    keys.emplace_back(tos::privkeys::Ed25519::random());
    Access::admit(overlay, signed_overlay_node(keys.back(), short_id, 0, now), ipv4);
    return Access::has_peer(overlay, id(keys.size() - 1));
  };

  for (size_t i = 0; i < limit; ++i) {
    ASSERT_TRUE(admit_new(first));
  }
  ASSERT_TRUE(!admit_new(first));
  ASSERT_EQ(Access::admitted_at(overlay, first), limit);
  // Another address has a budget of its own, and a peer without an address is not admitted at all.
  ASSERT_TRUE(admit_new(second));
  ASSERT_TRUE(!admit_new(std::nullopt));
  ASSERT_EQ(Access::counted_addresses(overlay), 2u);

  // A newer description of an admitted peer is neither refused nor counted again.
  Access::admit(overlay, signed_overlay_node(keys[0], short_id, 2, now + 1), first);
  ASSERT_TRUE(Access::has_peer(overlay, id(0)));
  ASSERT_EQ(Access::admitted_at(overlay, first), limit);

  // A removed peer gives its place back, once.
  overlay.forget_peer(id(0));
  overlay.forget_peer(id(0));
  ASSERT_EQ(Access::admitted_at(overlay, first), limit - 1);
  ASSERT_TRUE(admit_new(first));
  ASSERT_TRUE(!admit_new(first));

  for (size_t i = 0; i < keys.size(); ++i) {
    overlay.forget_peer(id(i));
  }
  ASSERT_EQ(Access::counted_addresses(overlay), 0u);
}

TEST(Overlay, FastSyncExternalMessageNeighbours) {
  using namespace tos::overlay;
  using tos::validator::fullnode::set_fast_sync_broadcast_policy;
  td::Bits256 local_bits, peer_bits;
  local_bits.as_slice().fill('l');
  peer_bits.as_slice().fill('p');
  tos::adnl::AdnlNodeIdShort peer{peer_bits};
  OverlayOptions opts;
  opts.enable_plumtree_broadcast_ = true;
  opts.is_original_sender_ = true;
  set_fast_sync_broadcast_policy(opts, false);
  OverlayImpl overlay({}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort{local_bits},
                      OverlayIdFull{td::BufferSlice{"fast-sync-policy"}}, OverlayType::Semiprivate, {},
                      std::make_unique<Overlays::Callback>(), OverlayPrivacyRules{}, "fast-sync-policy",
                      std::move(opts));
  OverlayImplPeerCleanupTest::add_permanent_peer(overlay, peer);
  // Both simple and fixed-neighbour FEC broadcasts draw from the ordinary list.
  const auto neighbours = overlay.get_neighbours(5);
  ASSERT_EQ(neighbours.size(), 1u);
  ASSERT_TRUE(neighbours.front() == peer);
  ASSERT_TRUE(!overlay.peer_receives_plumtree_broadcasts(peer));
  auto local = OverlayImplPeerCleanupTest::local_flags(overlay);
  ASSERT_TRUE(OverlayMemberFlags::receives_regular(local));
  ASSERT_TRUE(!OverlayMemberFlags::receives_plumtree(local));

  OverlayOptions observer;
  set_fast_sync_broadcast_policy(observer, true);
  ASSERT_EQ(observer.local_overlay_member_flags_, 0u);
  set_fast_sync_broadcast_policy(observer, false);
  ASSERT_TRUE(!OverlayMemberFlags::receives_regular(observer.local_overlay_member_flags_));
}

// An overlay that stays while its members change keeps nothing of those who are gone: half of the validators and
// one of two relays are others each time.
TEST(Overlay, ChangesOfMembersLeaveNothingBehind) {
  using namespace tos;
  using namespace tos::overlay;
  using Access = OverlayImplPeerCleanupTest;
  constexpr int kMembers = 20;
  const auto directory = td::mkdtemp(td::get_temporary_dir(), "overlay-members").move_as_ok();
  td::actor::Scheduler scheduler({0}, true);
  td::actor::ActorOwn<keyring::Keyring> keyring;
  td::actor::ActorOwn<adnl::Adnl> adnl;
  std::unique_ptr<OverlayImpl> overlay;

  OverlayIdFull full{td::BufferSlice{"changing-members-test"}};
  const auto short_id = full.compute_short_id();
  const auto members_from = [](int first) {
    std::vector<adnl::AdnlNodeIdShort> result;
    for (int i = first; i < first + kMembers; i++) {
      auto id = td::Bits256::zero();
      id.as_slice()[0] = static_cast<char>(i >> 8);
      id.as_slice()[1] = static_cast<char>(i);
      id.as_slice()[2] = 1;
      result.emplace_back(id);
    }
    return result;
  };
  const auto rules_of = [](const std::vector<adnl::AdnlNodeIdShort> &members) {
    return validator::fullnode::fast_sync_privacy_rules(members, 65535);
  };
  // Everybody there sends something, and the relays describe themselves.
  const auto use = [&](const std::vector<adnl::AdnlNodeIdShort> &members, const std::vector<PrivateKey> &relays) {
    for (const auto &id : members) {
      overlay->get_broadcasts_limiter(id.pubkey_hash(), nullptr);
    }
    for (const auto &relay : relays) {
      Access::admit(*overlay, signed_overlay_node(relay, short_id, 0, static_cast<td::int32>(td::Clocks::system())));
    }
  };
  const auto id_of = [](const PrivateKey &key) { return adnl::AdnlNodeIdShort{key.compute_short_id()}; };

  scheduler.run_in_context([&] {
    keyring = keyring::Keyring::create(directory);
    adnl = adnl::Adnl::create(directory, keyring.get());
    // The transport protects the members for an identity that it knows.
    const adnl::AdnlNodeIdFull own{PrivateKey{privkeys::Ed25519::random()}.compute_public_key()};
    td::actor::send_closure(adnl, &adnl::Adnl::add_id, own, adnl::AdnlAddressList{}, td::uint8{0});
    OverlayOptions options;
    options.enable_plumtree_broadcast_ = false;
    auto members = members_from(0);
    std::vector<PrivateKey> relays{PrivateKey{privkeys::Ed25519::random()}, PrivateKey{privkeys::Ed25519::random()}};
    overlay = std::make_unique<OverlayImpl>(
        td::actor::ActorId<keyring::Keyring>{}, adnl.get(), td::actor::ActorId<adnl::AdnlSenderEx>{},
        td::actor::ActorId<OverlayManager>{}, td::actor::ActorId<dht::Dht>{}, own.compute_short_id(), std::move(full),
        OverlayType::Semiprivate, members, std::make_unique<Overlays::Callback>(), rules_of(members),
        "changing-members-test", std::move(options));
    overlay->update_semiprivate_authorized_nodes({id_of(relays[0]), id_of(relays[1])}, {});
    use(members, relays);
    const auto at_first = Access::kept(*overlay);
    ASSERT_EQ(static_cast<size_t>(kMembers + 2), at_first.peers);
    ASSERT_EQ(static_cast<size_t>(kMembers), at_first.limiters);

    for (int change = 1; change <= 200; change++) {
      members = members_from(change * kMembers / 2);
      overlay->update_root_member_list(members, rules_of(members));
      const auto removed = id_of(relays[0]);
      relays.erase(relays.begin());
      relays.emplace_back(privkeys::Ed25519::random());
      overlay->update_semiprivate_authorized_nodes({id_of(relays[1])}, {removed});
      ASSERT_TRUE(!Access::has_peer(*overlay, removed));
      ASSERT_TRUE(Access::has_peer(*overlay, id_of(relays[0])));
      use(members, relays);
      ASSERT_TRUE(Access::kept(*overlay) == at_first);
      for (const auto &id : Access::neighbours(*overlay)) {
        ASSERT_TRUE(Access::has_peer(*overlay, id));
      }
    }
    // One that is a member as a validator is not removed with the list.
    overlay->update_semiprivate_authorized_nodes({members[0]}, {});
    overlay->update_semiprivate_authorized_nodes({}, {members[0]});
    ASSERT_TRUE(Access::has_peer(*overlay, members[0]));
    ASSERT_TRUE(Access::kept(*overlay) == at_first);
    overlay.reset();
    adnl.reset();
    keyring.reset();
  });
  for (int i = 0; i < 64; i++) {
    scheduler.run(0);
  }
  scheduler.stop();
  td::rmrf(directory).ensure();
}

// What a node says of itself does not make it a member, with the certificate of older nodes or without. The
// certificate of one that is in the list is dropped.
TEST(Overlay, ADescriptionWithACertificateAdmitsNobody) {
  using namespace tos::overlay;
  using Access = OverlayImplPeerCleanupTest;
  const auto issuer = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  const auto listed = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  const auto removed = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  const auto id_of = [](const tos::PrivateKey &key) { return tos::adnl::AdnlNodeIdShort{key.compute_short_id()}; };
  OverlayIdFull full{td::BufferSlice{"old-certificate-test"}};
  const auto short_id = full.compute_short_id();
  OverlayOptions options;
  options.enable_plumtree_broadcast_ = false;
  options.authorized_semiprivate_nodes_ = {id_of(listed), id_of(removed)};
  OverlayImpl overlay({}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort{td::Bits256::ones()}, std::move(full),
                      OverlayType::Semiprivate, {}, std::make_unique<Overlays::Callback>(), OverlayPrivacyRules{},
                      "old-certificate-test", std::move(options));
  // The issuer is a validator.
  Access::add_permanent_peer(overlay, id_of(issuer));
  const auto now = static_cast<td::int32>(td::Clocks::system());
  const auto describe = [&](const tos::PrivateKey &key, td::int32 version) {
    auto node = signed_overlay_node(key, short_id, 0, version).tl();
    const auto expire_at = now + 3600;
    auto signature = issuer.create_decryptor().move_as_ok()->sign(
        tos::create_serialize_tl_object<tos::tos_api::overlay_memberCertificateId>(id_of(key).tl(), 0, 0, expire_at)
            .as_slice());
    node->certificate_ = tos::create_tl_object<tos::tos_api::overlay_memberCertificate>(
        issuer.compute_public_key().tl(), 0, 0, expire_at, signature.move_as_ok());
    return OverlayNode::create(node).move_as_ok();
  };
  Access::admit(overlay, describe(listed, now - 1));
  Access::admit(overlay, describe(removed, now - 1));
  ASSERT_TRUE(Access::has_peer(overlay, id_of(listed)));
  ASSERT_TRUE(Access::has_peer(overlay, id_of(removed)));
  overlay.update_semiprivate_authorized_nodes({}, {id_of(removed)});
  Access::admit(overlay, describe(listed, now));
  Access::admit(overlay, describe(removed, now));
  Access::admit(overlay, signed_overlay_node(removed, short_id, 0, now));
  ASSERT_TRUE(Access::has_peer(overlay, id_of(listed)));
  ASSERT_TRUE(!Access::has_peer(overlay, id_of(removed)));
  ASSERT_EQ(tos::tos_api::overlay_emptyMemberCertificate::ID, describe(listed, now).tl()->certificate_->get_id());
}

TEST(Overlay, PlumtreePolicyPreservesOrdinaryBroadcasts) {
  ASSERT_TRUE(OverlayMemberFlags::receives_regular(0));
  ASSERT_TRUE(OverlayMemberFlags::receives_plumtree(0));
  ASSERT_TRUE(OverlayMemberFlags::receives_regular(2));
  ASSERT_TRUE(!OverlayMemberFlags::receives_plumtree(2));
  for (auto flags : {1u, 3u, 4u, 0xffffffffu}) {
    ASSERT_TRUE(!OverlayMemberFlags::receives_regular(flags));
    ASSERT_TRUE(!OverlayMemberFlags::receives_plumtree(flags));
  }
  ASSERT_EQ(OverlayMemberFlags::public_flags(0, true, true), 2u);
  ASSERT_EQ(OverlayMemberFlags::public_flags(0, false, false), 2u);
  ASSERT_EQ(OverlayMemberFlags::public_flags(0, true, false), 0u);
  ASSERT_EQ(OverlayMemberFlags::public_flags(1, true, true), 3u);
}

TEST(Overlay, PublicPeerPolicyAdmission) {
  using Access = tos::overlay::OverlayImplPeerCleanupTest;
  auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto id = tos::adnl::AdnlNodeIdFull{key.compute_public_key()}.compute_short_id();
  tos::overlay::OverlayOptions options;
  options.max_neighbours_ = 0;
  options.enable_plumtree_broadcast_ = false;
  tos::overlay::OverlayIdFull full{td::BufferSlice{"public-policy-test"}};
  auto short_id = full.compute_short_id();
  tos::overlay::OverlayImpl overlay({}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort::zero(), std::move(full),
                                    tos::overlay::OverlayType::Public, {},
                                    std::make_unique<tos::overlay::Overlays::Callback>(),
                                    tos::overlay::OverlayPrivacyRules{}, "public-policy-test", std::move(options));
  ASSERT_EQ(Access::local_flags(overlay), 2u);
  ASSERT_TRUE(!overlay.peer_receives_plumtree_broadcasts(id));
  auto now = static_cast<td::int32>(td::Clocks::system());
  auto good = signed_overlay_node(key, short_id, 2, now);
  auto tampered = good.tl();
  tampered->flags_ = 0;
  Access::admit(overlay, OverlayNode::create(tampered).move_as_ok());
  ASSERT_TRUE(!Access::has_peer(overlay, id));
  Access::admit(overlay, std::move(good));
  ASSERT_TRUE(Access::has_peer(overlay, id));
  ASSERT_TRUE(overlay.peer_receives_broadcasts(id));
  ASSERT_TRUE(!overlay.peer_receives_plumtree_broadcasts(id));
  Access::admit(overlay, signed_overlay_node(key, short_id, 0, now + 1));
  ASSERT_TRUE(overlay.peer_receives_plumtree_broadcasts(id));
  Access::admit(overlay, signed_overlay_node(key, short_id, 2, now));
  ASSERT_TRUE(overlay.peer_receives_plumtree_broadcasts(id));
  Access::admit(overlay, signed_overlay_node(key, short_id, 2, now + 2));
  ASSERT_TRUE(!overlay.peer_receives_plumtree_broadcasts(id));
}

TEST(Overlay, LegacyNodeLayoutIsNotAProtocolFallback) {
  auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto node = signed_overlay_node(key, tos::overlay::OverlayIdShort{td::Bits256::ones()}, 0, 100);
  auto canonical = tos::serialize_tl_object(node.tl(), true);
  // Old boxed node: public key + overlay + version + signature, no flags/certificate.
  td::BufferSlice old(canonical.size() - 8);
  old.as_slice().substr(0, 72).copy_from(canonical.as_slice().substr(0, 72));
  old.as_slice().substr(72).copy_from(canonical.as_slice().substr(76, canonical.size() - 80));
  const unsigned char constructor[] = {0x83, 0x8a, 0x6b, 0xb8};
  old.as_slice().substr(0, 4).copy_from(td::Slice{constructor, 4});
  ASSERT_TRUE(tos::fetch_tl_object<tos::tos_api::overlay_node>(old.as_slice(), true).is_error());
  // The nodes constructor itself did not change: bare children must still be refused.
  auto vector = tos::create_tl_object<tos::tos_api::overlay_nodes>();
  vector->nodes_.push_back(node.tl());
  auto encoded = tos::serialize_tl_object(vector, true);
  td::BufferSlice old_vector(encoded.size() - 8);
  old_vector.as_slice().substr(0, 8).copy_from(encoded.as_slice().substr(0, 8));
  old_vector.as_slice().substr(8).copy_from(old.as_slice().substr(4));
  ASSERT_TRUE(tos::fetch_tl_object<tos::tos_api::overlay_nodes>(old_vector.as_slice(), true).is_error());
}

TEST(Overlay, DescriptorFreshnessBoundaries) {
  constexpr std::int64_t now = 1800000000;
  for (std::int32_t version : {1800000000 - 600, 1800000000, 1800000000 + 60}) {
    ASSERT_TRUE(tos::overlay::overlay_node_version_is_fresh(version, now));
  }
  for (std::int32_t version : {std::numeric_limits<std::int32_t>::min(), -1, 1800000000 - 601, 1800000000 + 61,
                               std::numeric_limits<std::int32_t>::max()}) {
    ASSERT_TRUE(!tos::overlay::overlay_node_version_is_fresh(version, now));
  }
  // Arithmetic still works at the signed wire timestamp's upper boundary.
  constexpr auto upper = std::numeric_limits<std::int32_t>::max();
  ASSERT_TRUE(tos::overlay::overlay_node_version_is_fresh(upper, upper));
  ASSERT_TRUE(!tos::overlay::overlay_node_version_is_fresh(upper - 601, upper));
}

TEST(Overlay, QuicAdmission) {
  using namespace tos;
  auto reply = [](int major, int minor) {
    return create_serialize_tl_object<tos_api::tosNode_capabilities>(major, minor, 0);
  };
  ASSERT_TRUE(!overlay::accept_peer_probe(td::BufferSlice("bad"), true));
  ASSERT_TRUE(!overlay::accept_peer_probe(reply(3, 1), true));
  ASSERT_TRUE(!overlay::accept_peer_probe(reply(3, -1), true));
  ASSERT_TRUE(!overlay::accept_peer_probe(create_serialize_tl_object<tos_api::overlay_pong>(), true));
  ASSERT_TRUE(overlay::accept_peer_probe(reply(3, 2), true));
  ASSERT_TRUE(overlay::accept_peer_probe(reply(3, 3), true));
  ASSERT_TRUE(overlay::accept_peer_probe(create_serialize_tl_object<tos_api::overlay_pong>(), false));
}

// A broadcast that does not decode to its data hash is over: the parts that follow are refused with
// the same error, and nothing is decoded again.
TEST(Overlay, FecWithAWrongDataHashEnds) {
  td::Bits256 local_bits;
  local_bits.as_slice().fill('l');
  tos::overlay::OverlayOptions options;
  options.max_neighbours_ = 0;
  options.enable_plumtree_broadcast_ = false;
  tos::overlay::OverlayImpl overlay(
      {}, {}, {}, {}, {}, tos::adnl::AdnlNodeIdShort{local_bits},
      tos::overlay::OverlayIdFull{td::BufferSlice{"fec-wrong-hash-test"}}, tos::overlay::OverlayType::Public, {},
      std::make_unique<tos::overlay::Overlays::Callback>(),
      tos::overlay::OverlayPrivacyRules{
          1 << 20, tos::overlay::CertificateFlags::AllowFec | tos::overlay::CertificateFlags::Trusted, {}},
      "fec-wrong-hash-test", std::move(options));
  auto &fec = tos::overlay::OverlayImplPeerCleanupTest::fec(overlay);

  auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto source = key.compute_public_key();
  auto signer = key.create_decryptor().move_as_ok();
  td::BufferSlice data(std::string(4096, 'x'));
  auto data_hash = td::sha256_bits256(td::Slice("other data"));
  auto data_size = static_cast<td::int32>(data.size());
  tos::fec::FecType fec_type = td::fec::RaptorQEncoder::Parameters{data.size(), 768, 0};
  auto encoder = fec_type.create_encoder(data.clone()).move_as_ok();
  encoder->prepare_more_symbols();
  auto date = static_cast<td::int32>(td::Clocks::system());
  auto broadcast_hash = tos::get_tl_object_sha_bits256(tos::create_tl_object<tos::tos_api::overlay_broadcastFec_id>(
      source.compute_short_id().tl(), tos::get_tl_object_sha_bits256(fec_type.tl()), data_hash, data_size, 0));
  td::Bits256 peer_bits;
  peer_bits.as_slice().fill('p');
  auto peer = tos::adnl::AdnlNodeIdShort{peer_bits};

  auto send_part = [&](td::int32 seqno) {
    auto symbol = encoder->gen_symbol(static_cast<td::uint32>(seqno));
    auto part_hash = tos::get_tl_object_sha_bits256(tos::create_tl_object<tos::tos_api::overlay_broadcastFec_partId>(
        broadcast_hash, td::sha256_bits256(symbol.data.as_slice()), seqno));
    auto signature = signer
                         ->sign(tos::serialize_tl_object(
                             tos::create_tl_object<tos::tos_api::overlay_broadcast_toSign>(part_hash, date), true))
                         .move_as_ok();
    return fec.process_broadcast(&overlay, peer,
                                 tos::create_tl_object<tos::tos_api::overlay_broadcastFec>(
                                     source.tl(), tos::overlay::Certificate::empty_tl(), data_hash, data_size, 0,
                                     std::move(symbol.data), seqno, fec_type.tl(), date, std::move(signature)));
  };
  auto send_short_part = [&](td::int32 seqno) {
    return fec.process_broadcast(&overlay, peer,
                                 tos::create_tl_object<tos::tos_api::overlay_broadcastFecShort>(
                                     source.tl(), tos::overlay::Certificate::empty_tl(), broadcast_hash,
                                     td::Bits256::zero(), seqno, td::BufferSlice()));
  };

  const auto bound = static_cast<td::int32>(fec_type.symbols_count() * 2 + 4);
  td::int32 seqno = 0;
  while (seqno < bound && send_part(seqno).is_ok()) {
    seqno++;
  }
  ASSERT_TRUE(seqno < bound);
  // The part that completed it was the first to fail. Asking again shows the kept error, also for a
  // short part, which an unfinished broadcast would answer otherwise.
  ASSERT_EQ(send_short_part(0).message(), td::Slice("bad hash"));
  for (seqno++; seqno < bound; seqno++) {
    ASSERT_EQ(send_part(seqno).message(), td::Slice("bad hash"));
    // A part that is not taken in is no duplicate the next time either.
    ASSERT_EQ(send_part(seqno).message(), td::Slice("bad hash"));
  }
}
