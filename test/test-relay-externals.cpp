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

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    In addition, as a special exception, the copyright holders give permission
    to link the code of portions of this program with the OpenSSL library.
    You must obey the GNU General Public License in all respects for all
    of the code used other than OpenSSL. If you modify file(s) with this
    exception, you may extend this exception to your version of the file(s),
    but you are not obligated to do so. If you do not wish to do so, delete this
    exception statement from your version. If you delete this exception statement
    from all source files in the program, then also delete it here.

    Copyright 2026 TOS Blockchain Teams
*/

// User messages in the internal overlays. Each node here is a production full
// node with its production actor for the masterchain's internal overlay. All
// share one production overlay manager, and what an overlay sends is handed to
// the receiver in memory. Only the check of a message, which needs a chain, is
// a stand-in: it notes the message and answers as the test wants.

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-sender-ex.h"
#include "adnl/adnl-test-loopback-implementation.h"
#include "adnl/adnl.h"
#include "common/errorlog.h"
#include "dht/dht.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "overlay/overlay-manager.h"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/ThreadSafeCounter.h"
#include "td/utils/Time.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/port/sleep.h"
#include "td/utils/tests.h"
#include "test/plumtree/scheduler.h"
#include "test/plumtree/transport.h"
#include "test/plumtree/util.h"
#include "tl-utils/tl-utils.hpp"
#include "validator/external-message-dedup.h"
#include "validator/fabric.h"
#include "validator/fast-sync-broadcast-policy.h"
#include "validator/full-node-fast-sync-overlays.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/manager.hpp"

namespace tos::validator::fullnode {
// Puts an internal overlay into a full node without a masterchain state.
struct FastSyncSelectionTest {
  static void install(FullNodeImpl &node, adnl::AdnlNodeIdShort local_id,
                      td::actor::ActorOwn<FullNodeFastSyncOverlay> actor, std::vector<adnl::AdnlNodeIdShort> validators,
                      std::set<adnl::AdnlNodeIdShort> relays) {
    node.fast_sync_overlays_.relays_ = std::move(relays);
    auto &own = node.fast_sync_overlays_.id_to_overlays_[local_id];
    own.is_validator_ = std::binary_search(validators.begin(), validators.end(), local_id);
    own.overlays_[ShardIdFull{masterchainId}] = std::move(actor);
    node.fast_sync_overlays_.current_validators_adnl_ = std::move(validators);
  }
  static void set_relays(FullNodeImpl &node, std::set<adnl::AdnlNodeIdShort> relays) {
    node.fast_sync_overlays_.set_relays(std::move(relays), 1);
  }
  static std::size_t checking(const FullNodeImpl &node) {
    return node.external_messages_.checking_count();
  }
  static std::size_t members_noted(const FullNodeImpl &node) {
    return node.relays_seen_at_.size();
  }
  // As a network that has a validator registry.
  static void allow_leaving(FullNodeImpl &node) {
    node.has_validator_registry_ = true;
  }
  static td::actor::ActorId<FullNodeFastSyncOverlay> overlay(FullNodeImpl &node) {
    return node.fast_sync_overlays_.choose_overlay(ShardIdFull{masterchainId}, false).first;
  }
};
}  // namespace tos::validator::fullnode

namespace {

using namespace tos;
using namespace tos::overlay;
using namespace tos::overlay::plumtree_sim;
using namespace tos::validator;
using namespace tos::validator::fullnode;

using Refusal = ExternalMessageStats::Refusal;
using Sender = ExternalMessageDedup::Sender;
using Admission = ExternalMessageDedup::Answer;

constexpr td::uint32 kMaxUserMessage = 65535;

td::Bits256 bits(td::uint64 value) {
  td::Bits256 result;
  result.set_zero();
  for (int i = 0; i < 8; i++) {
    result.as_slice()[i] = static_cast<char>(value >> (8 * i));
  }
  return result;
}
PublicKeyHash key(td::uint64 value) {
  return PublicKeyHash{bits(value)};
}

const td::Bits256 kZeroStateFileHash = bits(0xa002);

class EmptyDht final : public dht::Dht {
 public:
  adnl::AdnlNodeIdShort get_id() const override {
    return adnl::AdnlNodeIdShort::zero();
  }
  void set_value(dht::DhtValue, td::Promise<td::Unit> result) override {
    result.set_error(td::Status::Error("no DHT in this test"));
  }
  void get_value(dht::DhtKey, td::Promise<dht::DhtValue> result) override {
    result.set_error(td::Status::Error("no DHT in this test"));
  }
  void get_value_many(dht::DhtKey, std::function<void(dht::DhtValue)>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void register_reverse_connection(adnl::AdnlNodeIdFull, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("no DHT in this test"));
  }
  void request_reverse_ping(adnl::AdnlNode, adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("no DHT in this test"));
  }
  void dump(td::StringBuilder &) const override {
  }
};

enum NodeIndex : std::size_t { kValidator, kOtherValidator, kRelay, kSecondRelay, kNodes };

// Hands every message to its receiver at once, unless the test holds it back.
class Wire final : public SimulatedSender {
 public:
  using Filter = std::function<bool(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::Slice)>;
  using SimulatedSender::SimulatedSender;

  void send_message(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data) override {
    if (!passes || passes(src, dst, data.as_slice())) {
      td::actor::send_closure(manager, &OverlayManager::receive_message, src, dst, std::move(data));
    }
  }

  // How members get to know each other's certificates.
  void send_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp, td::BufferSlice data) override {
    if (!pings && name == "ping_member") {
      promise.set_error(td::Status::Error("no pings in this test"));
      return;
    }
    td::actor::send_closure(manager, &OverlayManager::receive_query, src, dst, std::move(data), std::move(promise));
  }
  void send_query_ex(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                     td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data,
                     td::uint64) override {
    send_query(src, dst, std::move(name), std::move(promise), timeout, std::move(data));
  }

  td::actor::ActorId<OverlayManager> manager;
  Filter passes;
  // Members ping each other of their own accord, and a ping is a query like any
  // other. Without them only the test asks.
  bool pings = true;
};

// The production validator manager with its start-up suppressed and the check
// of user messages answered by the test.
class CheckingManager final : public ValidatorManagerImpl {
 public:
  enum class Mode { Pass, Fail, Hold };

  CheckingManager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }
  void install_callback(std::unique_ptr<Callback>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  td::actor::Task<> new_external_message_broadcast(td::BufferSlice data, int,
                                                   td::optional<PublicKeyHash> source) override {
    checked.emplace_back(data.as_slice().str(), source ? source.value() : PublicKeyHash::zero());
    if (mode == Mode::Fail) {
      co_return td::Status::Error("the test refuses it");
    }
    if (mode == Mode::Hold) {
      auto [task, promise] = td::actor::StartedTask<>::make_bridge();
      held.push_back(std::move(promise));
      co_return co_await std::move(task);
    }
    co_return td::Unit{};
  }
  void get_block_handle(BlockIdExt id, bool, td::Promise<BlockHandle> promise) override {
    asked_for.emplace_back(id, std::move(promise));
  }

  std::vector<std::pair<BlockIdExt, td::Promise<BlockHandle>>> asked_for;
  Mode mode = Mode::Pass;
  std::vector<std::pair<std::string, PublicKeyHash>> checked;
  std::vector<td::Promise<td::Unit>> held;
};
using Mode = CheckingManager::Mode;

class Fixture {
 public:
  explicit Fixture(FullNodeOptions relay_options = relay_defaults(), td::uint32 receiver_limit = kMaxUserMessage,
                   td::int32 certificate_lifetime = 3600, bool pings = true, bool introduced = true)
      : directory_(td::mkdtemp(td::get_temporary_dir(), "relay-externals").move_as_ok())
      , network_(std::make_shared<SimNetwork>())
      , scheduler_({0}, true)
      , certificate_lifetime_(certificate_lifetime)
      , receiver_limit_(receiver_limit) {
    for (std::size_t i = 0; i < kNodes; ++i) {
      keys_.push_back(make_key(PSTRING() << "relay-externals-node-" << i));
      ids_.emplace_back(keys_.back().compute_public_key().compute_short_id());
    }
    // By default the validators approve of the first relay only.
    listed_ = {ids_[kRelay]};
    scheduler_.run_in_context([&] {
      errorlog::ErrorLog::create(directory_);
      keyring_ = keyring::Keyring::create(directory_);
      net_ = td::actor::create_actor<adnl::TestLoopbackNetworkManager>("net");
      adnl_ = adnl::Adnl::create(directory_, keyring_.get());
      wire_ = td::actor::create_actor<Wire>("wire", network_);
      td::actor::send_closure(adnl_, &adnl::Adnl::register_network_manager, net_.get());
      for (const auto &own : keys_) {
        td::actor::send_closure(keyring_, &keyring::Keyring::add_key, own, true, [](td::Result<>) {});
        td::actor::send_closure(adnl_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{own.compute_public_key()},
                                adnl::TestLoopbackNetworkManager::generate_dummy_addr_list(), td::uint8{0});
      }
      dht_ = td::actor::create_actor<EmptyDht>("dht");
      manager_ =
          td::actor::create_actor<OverlayManager>("overlays", "", keyring_.get(), adnl_.get(), wire_.get(), dht_.get());
      wire_.get_actor_unsafe().manager = manager_.get();
      wire_.get_actor_unsafe().pings = pings;
    });
    settle();
    for (std::size_t i = 0; i < kNodes; ++i) {
      const bool validator = i <= kOtherValidator;
      FullNodeOptions options = validator ? FullNodeOptions{} : relay_options;
      const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(1), kZeroStateFileHash};
      scheduler_.run_in_context([&] {
        checkers_.push_back(
            td::actor::create_actor<CheckingManager>("validator manager", zero, PSTRING() << directory_ << "/db" << i));
        nodes_.push_back(td::actor::create_actor<FullNodeImpl>(
            "full node", ids_[i], kZeroStateFileHash, options, keyring_.get(), adnl_.get(), dht_.get(), manager_.get(),
            checkers_.back().get(), td::actor::ActorId<adnl::AdnlExtClient>{}, directory_,
            [](td::Result<td::Unit> result) { result.ensure(); }));
      });
      settle();
      scheduler_.run_in_context([&] { install_overlay(i); });
      settle();
    }
    if (introduced) {
      introduce();
    }
  }

  ~Fixture() {
    // What still waits for an answer gets it before it goes: the checks that a
    // test holds are dropped first.
    scheduler_.run_in_context([&] { checkers_.clear(); });
    drain_scheduler(scheduler_);
    scheduler_.run_in_context([&] {
      nodes_.clear();
      manager_.reset();
      dht_.reset();
      wire_.reset();
      adnl_.reset();
      net_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ensure();
  }

  // Two-step broadcasts are on, as in a network with the current consensus.
  void install_overlay(std::size_t i) {
    const bool validator = i <= kOtherValidator;
    auto actor = td::actor::create_actor<FullNodeFastSyncOverlay>(
        "internal", ids_[i], ShardIdFull{masterchainId}, kZeroStateFileHash, validator_keys(), validators(), listed_,
        validator ? OverlayMemberCertificate{} : certificate(i), !validator, true, false, 1.0, keyring_.get(),
        adnl_.get(), manager_.get(), checkers_[i].get(), nodes_[i].get(), validator ? receiver_limit_ : kMaxUserMessage,
        overlay_numbers_[i] = ++last_overlay_,
        make_full_node_rate_limiter(full_node_rate_limits(1.0, k_default_ratelimit_global, k_default_ratelimit_heavy,
                                                          k_default_ratelimit_medium)),
        std::make_shared<RefusalAnswerBudget>(), std::set<adnl::AdnlNodeIdShort>{},
        ArchiveBudget<adnl::AdnlNodeIdShort>{}, std::make_shared<std::atomic<size_t>>(0));
    FastSyncSelectionTest::install(nodes_[i].get_actor_unsafe(), ids_[i], std::move(actor), validators(), listed_);
  }
  // As after a restart: whatever the overlay knew is gone.
  void replace_overlay(std::size_t node) {
    scheduler_.run_in_context([&] { install_overlay(node); });
    settle();
  }
  // The node gets a new overlay actor, and a client's message at the same moment.
  void submit_to_new_overlay(std::size_t node, td::Slice message) {
    scheduler_.run_in_context([&] {
      install_overlay(node);
      td::actor::send_closure(FastSyncSelectionTest::overlay(nodes_.at(node).get_actor_unsafe()),
                              &FullNodeFastSyncOverlay::send_external_message, td::BufferSlice(message));
    });
    settle();
    introduce();
  }

  static FullNodeOptions relay_defaults() {
    FullNodeOptions options;
    options.public_rebroadcast_enabled_ = true;
    return options;
  }
  // These are the relays in the registry from now on, for the nodes that have heard of it.
  void list(const std::set<std::size_t> &relays,
            const std::vector<std::size_t> &at = {kValidator, kOtherValidator, kRelay, kSecondRelay}) {
    listed_.clear();
    for (auto relay : relays) {
      listed_.insert(ids_.at(relay));
    }
    scheduler_.run_in_context([&] {
      for (auto node : at) {
        FastSyncSelectionTest::set_relays(nodes_.at(node).get_actor_unsafe(), listed_);
      }
    });
    settle();
  }

  PublicKeyHash source(std::size_t node) const {
    return ids_.at(node).pubkey_hash();
  }
  CheckingManager &checker(std::size_t node) {
    return checkers_.at(node).get_actor_unsafe();
  }
  std::size_t times_checked(std::size_t node, td::Slice message) {
    const auto &all = checker(node).checked;
    return std::count_if(all.begin(), all.end(), [&](const auto &entry) { return td::Slice(entry.first) == message; });
  }
  td::uint64 refused(std::size_t node, Refusal reason) {
    return nodes_.at(node).get_actor_unsafe().external_message_stats().refused_for(reason);
  }
  td::uint64 not_admitted(std::size_t node) {
    return nodes_.at(node).get_actor_unsafe().external_message_stats().not_admitted;
  }
  td::uint64 from_relays(std::size_t node) {
    return nodes_.at(node).get_actor_unsafe().external_message_stats().from_relays;
  }

  // The full node sends what a client gave it.
  void submit(std::size_t node, td::Slice message) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(nodes_.at(node), &FullNodeImpl::send_ext_message, AccountIdPrefixFull{masterchainId, 0},
                              td::BufferSlice(message));
    });
    settle();
  }
  bool leave_public_overlays(std::size_t node) {
    bool left = false;
    scheduler_.run_in_context([&] {
      FastSyncSelectionTest::allow_leaving(nodes_.at(node).get_actor_unsafe());
      td::actor::send_closure(
          nodes_.at(node), &FullNodeImpl::leave_public_overlays,
          td::PromiseCreator::lambda([&left](td::Result<td::Unit> result) { left = result.is_ok(); }));
    });
    settle();
    return left;
  }
  // The overlay actor of that node sends it, without the full node.
  void send_internal(std::size_t node, td::Slice message) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(FastSyncSelectionTest::overlay(nodes_.at(node).get_actor_unsafe()),
                              &FullNodeFastSyncOverlay::send_external_message, td::BufferSlice(message));
    });
    settle();
  }

  std::map<PublicKeyHash, std::optional<double>> relay_status(std::size_t node) {
    return nodes_.at(node).get_actor_unsafe().relay_status();
  }
  // Messages that a validator has taken places for.
  std::size_t checking(std::size_t node) {
    return FastSyncSelectionTest::checking(nodes_.at(node).get_actor_unsafe());
  }
  // A question that the validator can answer when the test gives it the block. Empty until then.
  std::shared_ptr<std::optional<bool>> ask_for_block(std::size_t from, std::size_t to) {
    auto answer = std::make_shared<std::optional<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          manager_, &OverlayManager::send_query, ids_.at(to), ids_.at(from), overlay_name().compute_short_id(), "block",
          [answer](td::Result<td::BufferSlice> R) { *answer = R.is_ok(); }, td::Timestamp::in(10.0),
          create_serialize_tl_object<tos_api::tosNode_prepareBlock>(
              create_tl_block_id(BlockIdExt{masterchainId, shardIdAll, 1, bits(1), bits(1)})),
          adnl::Adnl::get_mtu());
    });
    settle();
    return answer;
  }
  void answer_asked(std::size_t node) {
    scheduler_.run_in_context([&] {
      for (auto &[id, promise] : std::exchange(checker(node).asked_for, {})) {
        promise.set_value(create_empty_block_handle(id));
      }
    });
    settle();
  }
  std::size_t members_noted(std::size_t node) {
    return FastSyncSelectionTest::members_noted(nodes_.at(node).get_actor_unsafe());
  }
  // What each member asks validators every second or so.
  void ask_capabilities(std::size_t from, std::size_t to) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          manager_, &OverlayManager::send_query, ids_.at(to), ids_.at(from), overlay_name().compute_short_id(),
          "capabilities", [](td::Result<td::BufferSlice>) {}, td::Timestamp::in(1.0),
          create_serialize_tl_object<tos_api::tosNode_getCapabilities>(), adnl::Adnl::get_mtu());
    });
    settle();
  }

  // A relay that sends whatever it likes: its overlay has rules and a check of
  // its own that let everything through.
  void make_rude(std::size_t node) {
    class LetAll final : public Overlays::Callback {
      void check_broadcast(PublicKeyHash, OverlayIdShort, td::BufferSlice, td::Promise<td::Unit> promise) override {
        promise.set_value(td::Unit());
      }
      void precheck_broadcast(PublicKeyHash, OverlayIdShort, td::Bits256, td::BufferSlice, bool,
                              td::Promise<> promise) override {
        promise.set_value(td::Unit());
      }
    };
    const auto name = overlay_name();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::delete_overlay, ids_[node], name.compute_short_id());
      OverlayOptions options;
      options.probe_node_capabilities_ = false;
      options.send_twostep_broadcast_ = true;
      options.max_slaves_in_semiprivate_overlay_ = FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS;
      td::actor::send_closure(manager_, &OverlayManager::create_semiprivate_overlay, ids_[node], name.clone(),
                              validators(), validator_keys(), certificate(node), std::make_unique<LetAll>(),
                              OverlayPrivacyRules{Overlays::max_fec_broadcast_size(), CertificateFlags::AllowFec, {}},
                              "rude", options);
    });
    settle();
    introduce();
  }
  enum class Way { Simple, Fec, TwoStep };
  void send_rude(std::size_t node, Way way, td::BufferSlice data) {
    const auto overlay = overlay_name().compute_short_id();
    scheduler_.run_in_context([&] {
      if (way == Way::Simple) {
        td::actor::send_closure(manager_, &OverlayManager::send_broadcast_ex, ids_[node], overlay, source(node), 0,
                                std::move(data));
      } else {
        td::actor::send_closure(manager_, &OverlayManager::send_broadcast_fec_ex, ids_[node], overlay, source(node),
                                way == Way::Fec ? Overlays::BroadcastFlagNoTwostep() : 0, std::move(data));
      }
    });
    settle();
  }
  static td::BufferSlice wrap(td::Slice message) {
    return create_serialize_tl_object<tos_api::tosNode_externalMessageBroadcast>(
        create_tl_object<tos_api::tosNode_externalMessage>(td::BufferSlice(message)));
  }

  void set_receiver_limit(std::size_t node, td::uint32 limit) {
    new_set(node, validators(), limit);
    introduce();
  }
  // As a key block brings it. Nobody has told the node anything since.
  void new_set(std::size_t node, std::vector<adnl::AdnlNodeIdShort> members, td::uint32 limit = kMaxUserMessage) {
    std::sort(members.begin(), members.end());
    std::vector<PublicKeyHash> roots;
    for (const auto &id : members) {
      roots.push_back(id.pubkey_hash());
    }
    scheduler_.run_in_context([&] {
      td::actor::send_closure(FastSyncSelectionTest::overlay(nodes_.at(node).get_actor_unsafe()),
                              &FullNodeFastSyncOverlay::set_validators, std::move(roots), std::move(members), limit);
    });
    settle();
  }

  // A message with this certificate reaches the node from `src`.
  void receive_with(std::size_t node, adnl::AdnlNodeIdShort src, const OverlayMemberCertificate &certificate) {
    auto extra = create_tl_object<tos_api::overlay_messageExtra>();
    extra->flags_ = 1;
    extra->certificate_ = certificate.tl();
    auto data = create_serialize_tl_object_suffix<tos_api::overlay_messageWithExtra>(
        td::Slice("no broadcast"), overlay_name().compute_short_id().tl(), std::move(extra));
    receive(node, src, std::move(data));
  }
  void receive(std::size_t node, adnl::AdnlNodeIdShort src, td::BufferSlice data) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::receive_message, src, ids_.at(node), std::move(data));
    });
    settle();
  }
  OverlayMemberCertificate sign_certificate(std::size_t issuer, adnl::AdnlNodeIdShort member, td::int32 slot,
                                            td::int32 lifetime) const {
    const auto expire_at = static_cast<td::int32>(td::Clocks::system()) + lifetime;
    const auto issued_by = keys_.at(issuer).compute_public_key();
    OverlayMemberCertificate unsigned_one{issued_by, 0, slot, expire_at, td::BufferSlice()};
    auto signature =
        keys_.at(issuer).create_decryptor().move_as_ok()->sign(unsigned_one.to_sign_data(member).as_slice());
    return OverlayMemberCertificate{issued_by, 0, slot, expire_at, signature.move_as_ok()};
  }

  void give_certificate(std::size_t node, OverlayMemberCertificate certificate) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(FastSyncSelectionTest::overlay(nodes_.at(node).get_actor_unsafe()),
                              &FullNodeFastSyncOverlay::set_member_certificate, std::move(certificate));
    });
    settle();
  }

  // The certificates on the wire, or nothing where none is attached: of one message of the relay's internal
  // overlay before the owner with this number gives it a certificate, and of one directly after.
  std::vector<std::optional<std::string>> certificates_around_update(const OverlayMemberCertificate &next,
                                                                     td::uint64 owner) {
    const auto id = overlay_name().compute_short_id();
    const td::Slice mark{"no broadcast"};
    std::vector<std::optional<std::string>> seen;
    set_filter([&](auto src, auto, td::Slice data) {
      if (src == ids_[kRelay] && data.size() >= mark.size() && data.substr(data.size() - mark.size()) == mark) {
        auto with_extra = fetch_tl_prefix<tos_api::overlay_messageWithExtra>(data, true);
        if (with_extra.is_ok() && with_extra.ok()->extra_->certificate_) {
          seen.push_back(serialize_tl_object(with_extra.ok()->extra_->certificate_, true).as_slice().str());
        } else {
          seen.push_back(std::nullopt);
        }
      }
      return false;
    });
    const auto send = [&] {
      td::actor::send_closure(manager_, &OverlayManager::send_message, ids_[kValidator], ids_[kRelay], id,
                              td::BufferSlice(mark));
    };
    scheduler_.run_in_context([&] {
      send();
      td::actor::send_closure(manager_, &OverlayManager::update_member_certificate, ids_[kRelay], id, next, owner);
      send();
    });
    settle();
    set_filter({});
    return seen;
  }
  static std::string wire_form(const OverlayMemberCertificate &certificate) {
    return serialize_tl_object(certificate.tl(), true).as_slice().str();
  }

  // What the first relay puts on the wire for a message in another overlay.
  enum class Kind { Public, Custom, Certificated, CertificatedAttaching };
  std::string sent_in(Kind kind, td::Slice payload) {
    const OverlayIdFull name{td::BufferSlice(PSLICE() << "other overlay " << static_cast<int>(kind))};
    const auto id = name.compute_short_id();
    std::string seen;
    set_filter([&](auto src, auto, td::Slice data) {
      if (src == ids_[kRelay] && data.size() > 36 && data.substr(4, 32) == td::as_slice(id.bits256_value())) {
        seen = data.str();
      }
      return false;
    });
    OverlayPrivacyRules rules{Overlays::max_fec_broadcast_size(), CertificateFlags::AllowFec, {}};
    OverlayOptions options;
    options.attach_member_certificate_ = kind == Kind::CertificatedAttaching;
    scheduler_.run_in_context([&] {
      auto callback = std::make_unique<Overlays::Callback>();
      switch (kind) {
        case Kind::Public:
          td::actor::send_closure(manager_, &OverlayManager::create_public_overlay_ex, ids_[kRelay], name.clone(),
                                  std::move(callback), rules, "other", options);
          td::actor::send_closure(
              manager_, &OverlayManager::update_certificate, ids_[kRelay], id, source(kRelay),
              std::make_shared<Certificate>(source(kValidator), static_cast<td::int32>(td::Clocks::system()) + 3600,
                                            1u << 20, CertificateFlags::AllowFec, td::BufferSlice(64)));
          break;
        case Kind::Custom:
          td::actor::send_closure(manager_, &OverlayManager::create_private_overlay_ex, ids_[kRelay], name.clone(),
                                  ids_, std::move(callback), rules, "other", options);
          break;
        case Kind::Certificated:
        case Kind::CertificatedAttaching:
          td::actor::send_closure(manager_, &OverlayManager::create_semiprivate_overlay, ids_[kRelay], name.clone(),
                                  validators(), validator_keys(), certificate(kRelay), std::move(callback), rules,
                                  "other", options);
          break;
      }
      td::actor::send_closure(manager_, &OverlayManager::send_message, ids_[kValidator], ids_[kRelay], id,
                              td::BufferSlice(payload));
    });
    settle();
    set_filter({});
    return seen;
  }

  void hold_back(std::size_t from, std::size_t to) {
    held_back_.insert({ids_.at(from), ids_.at(to)});
    set_filter([this](auto src, auto dst, td::Slice) { return !held_back_.contains({src, dst}); });
  }
  void set_filter(Wire::Filter filter) {
    wire_.get_actor_unsafe().passes = std::move(filter);
  }

  void settle() {
    pump_scheduler(scheduler_, 512);
  }
  // The members ask each other every second or so, and show their certificates.
  void introduce() {
    for (int i = 0; i < 10; i++) {
      jump(1.1);
    }
  }
  void jump(double seconds) {
    td::Time::jump_in_future(td::Time::now() + seconds);
    settle();
  }
  // Alarms that are due and a message, begun but for `steps` turns only.
  void leave_work(std::size_t steps) {
    td::Time::jump_in_future(td::Time::now() + 2);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::send_broadcast_ex, ids_[kRelay],
                              overlay_name().compute_short_id(), source(kRelay), 0, wrap("left"));
    });
    pump_scheduler(scheduler_, steps);
  }
  // A message of more than one packet goes out in parts, a few every 10 ms.
  bool wait(const std::function<bool()> &done, double seconds = 20.0) {
    const auto end = td::Clocks::monotonic() + seconds;
    while (!done()) {
      if (td::Clocks::monotonic() > end) {
        return false;
      }
      td::usleep_for(1000);
      settle();
    }
    return true;
  }
  void run_for(double seconds) {
    wait([] { return false; }, seconds);
  }
  void answer_held(std::size_t node, bool pass) {
    scheduler_.run_in_context([&] {
      for (auto &promise : checker(node).held) {
        if (pass) {
          promise.set_value(td::Unit());
        } else {
          promise.set_error(td::Status::Error("the test refuses it"));
        }
      }
      checker(node).held.clear();
    });
    settle();
  }
  void drop_held(std::size_t node) {
    scheduler_.run_in_context([&] { checker(node).held.clear(); });
    settle();
  }
  void stop_checker(std::size_t node) {
    scheduler_.run_in_context([&] { checkers_.at(node).reset(); });
    settle();
  }

  td::uint64 overlay_number(std::size_t node) const {
    return overlay_numbers_.at(node);
  }
  adnl::AdnlNodeIdShort id(std::size_t node) const {
    return ids_.at(node);
  }
  std::vector<adnl::AdnlNodeIdShort> validators() const {
    std::vector<adnl::AdnlNodeIdShort> result{ids_[kValidator], ids_[kOtherValidator]};
    std::sort(result.begin(), result.end());
    return result;
  }

 private:
  static OverlayIdFull overlay_name() {
    const auto hash = create_hash_tl_object<tos_api::tosNode_fastSyncOverlayId>(
        kZeroStateFileHash, create_tl_shard_id(ShardIdFull{masterchainId}));
    return OverlayIdFull{td::BufferSlice(as_slice(hash))};
  }
  std::vector<PublicKeyHash> validator_keys() const {
    return {source(kValidator), source(kOtherValidator)};
  }
  // Signed by the first validator, as an operator gives it to a relay.
  OverlayMemberCertificate certificate(std::size_t node) const {
    return sign_certificate(kValidator, ids_[node], static_cast<td::int32>(node - kRelay), certificate_lifetime_);
  }

  std::string directory_;
  std::shared_ptr<SimNetwork> network_;
  td::actor::Scheduler scheduler_;
  td::int32 certificate_lifetime_;
  td::uint32 receiver_limit_;
  td::uint64 last_overlay_ = 0;
  std::map<std::size_t, td::uint64> overlay_numbers_;
  std::vector<PrivateKey> keys_;
  std::vector<adnl::AdnlNodeIdShort> ids_;
  std::set<adnl::AdnlNodeIdShort> listed_;
  std::set<std::pair<adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort>> held_back_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::TestLoopbackNetworkManager> net_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<Wire> wire_;
  td::actor::ActorOwn<dht::Dht> dht_;
  td::actor::ActorOwn<OverlayManager> manager_;
  std::vector<td::actor::ActorOwn<CheckingManager>> checkers_;
  std::vector<td::actor::ActorOwn<FullNodeImpl>> nodes_;
};

std::string message(char fill, std::size_t size) {
  return std::string(size, fill);
}
td::Promise<td::Unit> ignored() {
  return [](td::Result<td::Unit>) {};
}
// The number of a part of a larger message, or nothing for anything else.
std::optional<td::int32> part_number(td::Slice data) {
  if (fetch_tl_prefix<tos_api::overlay_messageWithExtra>(data, true).is_error() &&
      fetch_tl_prefix<tos_api::overlay_message>(data, true).is_error()) {
    return std::nullopt;
  }
  auto part = fetch_tl_object<tos_api::overlay_broadcastFec>(data, true);
  if (part.is_error()) {
    return std::nullopt;
  }
  return part.ok()->seqno_;
}

}  // namespace

// The fixture can end while the nodes still have work, at any step of it, and
// while checks have no answer.
TEST(RelayExternals, EndsWithWorkLeft) {
  for (std::size_t steps = 0; steps < 12; steps++) {
    Fixture f;
    f.checker(kValidator).mode = Mode::Hold;
    f.send_internal(kRelay, "held");
    f.leave_work(steps);
  }
}

// What fits in one packet goes in one; more goes in parts, up to the size the
// chain allows with 1024 bytes for what is around it, and no further. The
// limit is the receiver's and changes with the chain's configuration.
TEST(RelayExternals, SizeBoundaries) {
  // Of a message of more than 253 bytes: constructors, length and padding.
  const std::size_t envelope = Fixture::wrap(message('x', 1000)).size() - 1000;
  // The size on the wire is a multiple of four.
  const std::size_t largest = (kMaxUserMessage + 1024) & ~std::size_t{3};
  Fixture f;
  for (std::size_t whole : {std::size_t{4096}, std::size_t{4100}, largest}) {
    const auto sent = message(static_cast<char>('a' + whole % 7), whole - envelope);
    ASSERT_EQ(whole, Fixture::wrap(sent).size());
    f.send_internal(kRelay, sent);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, sent) == 1; }));
  }

  // The relays' own limit is above that of these receivers.
  Fixture small{Fixture::relay_defaults(), 8192};
  const auto fits = message('f', 8192 + 1024 - envelope);
  const auto too_large = message('t', 8192 + 1028 - envelope);
  small.send_internal(kRelay, fits);
  ASSERT_TRUE(small.wait([&] { return small.times_checked(kValidator, fits) == 1; }));
  small.send_internal(kRelay, too_large);
  small.run_for(0.3);
  ASSERT_EQ(0u, small.times_checked(kValidator, too_large));
  small.set_receiver_limit(kValidator, 8196);
  small.send_internal(kSecondRelay, too_large);
  ASSERT_TRUE(small.wait([&] { return small.times_checked(kValidator, too_large) == 1; }));
  ASSERT_EQ(0u, small.times_checked(kOtherValidator, too_large));
}

// Whatever a sender who is no validator sends, the overlay asks first. A
// message that fails the check goes nowhere, and one that passes is passed on
// to those who did not get it, small or large.
TEST(RelayExternals, ClientsAreNeverTrusted) {
  const std::vector<adnl::AdnlNodeIdShort> validators{adnl::AdnlNodeIdShort{bits(1)}};
  auto rules = fast_sync_privacy_rules(validators, kMaxUserMessage);
  // A node without this change has these.
  OverlayPrivacyRules before{0, 0, {{key(1), Overlays::max_fec_broadcast_size()}}};
  for (td::uint32 size : {1u, 4096u, 4097u, kMaxUserMessage + 1024}) {
    for (bool fec : {false, true}) {
      ASSERT_TRUE(rules.check_rules(key(2), size, fec, false) == BroadcastCheckResult::NeedCheck);
      ASSERT_TRUE(rules.check_rules(key(2), size, fec, true) == BroadcastCheckResult::Forbidden);
      ASSERT_TRUE(rules.check_rules(key(1), size, fec, false) == BroadcastCheckResult::Allowed);
      ASSERT_TRUE(before.check_rules(key(2), size, fec, false) == BroadcastCheckResult::Forbidden);
    }
  }
  ASSERT_TRUE(rules.check_rules(key(2), kMaxUserMessage + 1025, true, false) == BroadcastCheckResult::Forbidden);
  ASSERT_EQ(Overlays::max_fec_broadcast_size(), fast_sync_user_broadcast_limit(~0u));

  for (std::size_t size : {std::size_t{100}, std::size_t{20000}}) {
    Fixture f;
    f.hold_back(kRelay, kOtherValidator);
    f.hold_back(kRelay, kSecondRelay);
    f.checker(kValidator).mode = Mode::Fail;
    const auto bad = message('b', size);
    f.send_internal(kRelay, bad);
    ASSERT_TRUE(f.wait([&] { return f.refused(kValidator, Refusal::CheckFailed) == 1; }));
    f.run_for(0.3);
    ASSERT_EQ(1u, f.times_checked(kValidator, bad));
    ASSERT_EQ(0u, f.times_checked(kOtherValidator, bad));

    f.checker(kValidator).mode = Mode::Pass;
    const auto good = message('g', size);
    f.send_internal(kRelay, good);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, good) == 1; }));
    // Handed to the pool once, by the check, under the name of the relay.
    f.run_for(0.2);
    ASSERT_EQ(1u, f.times_checked(kValidator, good));
    ASSERT_TRUE(f.checker(kValidator).checked.back().second == f.source(kRelay));
    ASSERT_TRUE(f.checker(kOtherValidator).checked.back().second == f.source(kRelay));
    ASSERT_EQ(2u, f.from_relays(kValidator));
    ASSERT_EQ(0u, f.refused(kValidator, Refusal::Duplicate));
  }
}

// A relay cannot send anything but user messages, nor these in the way blocks
// are sent.
TEST(RelayExternals, OnlyExternalMessages) {
  Fixture f;
  f.make_rude(kRelay);
  f.hold_back(kRelay, kOtherValidator);
  auto other = [](std::size_t size) {
    return create_serialize_tl_object<tos_api::tosNode_ihrMessageBroadcast>(
        create_tl_object<tos_api::tosNode_ihrMessage>(td::BufferSlice(message('i', size))));
  };
  f.send_rude(kRelay, Fixture::Way::Simple, other(100));
  ASSERT_TRUE(f.wait([&] { return f.refused(kValidator, Refusal::NotUserMessage) == 1; }));
  f.send_rude(kRelay, Fixture::Way::Fec, other(9000));
  ASSERT_TRUE(f.wait([&] { return f.refused(kValidator, Refusal::NotUserMessage) == 2; }));
  f.send_rude(kRelay, Fixture::Way::Simple, td::BufferSlice("not TL"));
  ASSERT_TRUE(f.wait([&] { return f.refused(kValidator, Refusal::NotUserMessage) == 3; }));
  ASSERT_TRUE(f.checker(kValidator).checked.empty());
  ASSERT_EQ(0u, f.refused(kOtherValidator, Refusal::NotUserMessage));

  const auto sent = message('u', 9000);
  f.send_rude(kRelay, Fixture::Way::TwoStep, Fixture::wrap(sent));
  f.run_for(0.3);
  ASSERT_EQ(0u, f.times_checked(kValidator, sent));
  f.send_rude(kRelay, Fixture::Way::Fec, Fixture::wrap(sent));
  ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
}

// One message by two relays and a validator is checked once, while it is being
// checked and after it has passed.
TEST(RelayExternals, DedupIsByContent) {
  Fixture f;
  f.hold_back(kRelay, kOtherValidator);
  f.hold_back(kSecondRelay, kOtherValidator);
  f.checker(kValidator).mode = Mode::Hold;
  const auto sent = message('d', 200);
  f.send_internal(kRelay, sent);
  ASSERT_EQ(1u, f.times_checked(kValidator, sent));
  f.send_internal(kSecondRelay, sent);
  ASSERT_EQ(1u, f.times_checked(kValidator, sent));
  ASSERT_EQ(1u, f.refused(kValidator, Refusal::Duplicate));
  f.answer_held(kValidator, true);
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, sent));
  f.checker(kValidator).mode = Mode::Pass;
  f.send_internal(kOtherValidator, sent);
  ASSERT_EQ(1u, f.times_checked(kValidator, sent));
  ASSERT_EQ(2u, f.refused(kValidator, Refusal::Duplicate));
  f.send_internal(kRelay, message('e', 200));
  ASSERT_EQ(1u, f.times_checked(kValidator, message('e', 200)));
}

// The same message is checked again if it comes from another relay after a
// check that failed.
TEST(RelayExternals, FailureLeavesNoRecord) {
  Fixture f;
  f.hold_back(kRelay, kOtherValidator);
  f.hold_back(kSecondRelay, kOtherValidator);
  f.checker(kValidator).mode = Mode::Fail;
  const auto sent = message('r', 200);
  f.send_internal(kRelay, sent);
  ASSERT_EQ(1u, f.refused(kValidator, Refusal::CheckFailed));
  f.checker(kValidator).mode = Mode::Pass;
  f.send_internal(kSecondRelay, sent);
  ASSERT_EQ(2u, f.times_checked(kValidator, sent));
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, sent));
  ASSERT_EQ(0u, f.refused(kValidator, Refusal::Duplicate));
}

// Each message is remembered for its own 60 seconds, and never more than the
// limit of them.
TEST(RelayExternals, EntriesExpireOneByOne) {
  ExternalMessageDedup dedup;
  auto pass = [&](td::uint64 content, double now) {
    auto promise = ignored();
    auto [answer, token] = dedup.begin(bits(content), Sender::Other, key(1), now, promise);
    ASSERT_TRUE(answer == Admission::Check);
    ASSERT_TRUE(static_cast<bool>(dedup.finish(token, true, now)));
  };
  pass(1, 100);
  pass(2, 159);
  ASSERT_TRUE(dedup.has_passed(bits(1), 159.9));
  ASSERT_TRUE(!dedup.has_passed(bits(1), 161));
  ASSERT_TRUE(dedup.has_passed(bits(2), 161));
  auto promise = ignored();
  ASSERT_TRUE(dedup.begin(bits(2), Sender::ApprovedRelay, key(2), 161, promise).first == Admission::Duplicate);
  ASSERT_TRUE(!dedup.has_passed(bits(2), 219));
  ASSERT_EQ(0u, dedup.passed_count());

  for (td::uint64 i = 0; i < ExternalMessageDedup::max_passed() + 10; i++) {
    pass(1000 + i, 300);
  }
  ASSERT_EQ(ExternalMessageDedup::max_passed(), dedup.passed_count());
  ASSERT_TRUE(!dedup.has_passed(bits(1009), 300));
  ASSERT_TRUE(dedup.has_passed(bits(1010), 300));
}

// Checks that give no answer use up the places of their sender only, and keep
// them for as long as it takes: there are never more checks than places.
TEST(RelayExternals, StuckChecksDoNotBlockRelays) {
  ExternalMessageDedup dedup;
  td::uint64 content = 0;
  auto fill = [&](Sender sender, td::uint64 source, std::size_t places) {
    for (std::size_t i = 0; i <= places; i++) {
      auto promise = ignored();
      // The senders without places of their own share theirs.
      const auto from = sender == Sender::Other ? key(source + i) : key(source);
      const auto answer = dedup.begin(bits(++content), sender, from, 10, promise).first;
      ASSERT_TRUE(answer == (i < places ? Admission::Check : Admission::NoPlace));
      ASSERT_TRUE(static_cast<bool>(promise) == (i == places));
    }
  };
  fill(Sender::Other, 1000, 512);
  fill(Sender::ApprovedRelay, 1, 512);
  fill(Sender::ApprovedRelay, 2, 512);
  fill(Sender::Validator, 5000, 1024);
  ASSERT_EQ(2560u, dedup.checking_count());
  for (double now : {30.0, 1000.0, 1e6}) {
    for (auto [sender, source] : {std::pair{Sender::Other, 1000}, std::pair{Sender::ApprovedRelay, 1},
                                  std::pair{Sender::ApprovedRelay, 2}, std::pair{Sender::Validator, 5000}}) {
      auto promise = ignored();
      ASSERT_TRUE(dedup.begin(bits(++content), sender, key(source), now, promise).first == Admission::NoPlace);
    }
    ASSERT_EQ(2560u, dedup.checking_count());
  }

  Fixture f;
  f.hold_back(kRelay, kOtherValidator);
  f.hold_back(kSecondRelay, kOtherValidator);
  f.checker(kValidator).mode = Mode::Hold;
  for (int i = 0; i < 513; i++) {
    f.send_internal(kSecondRelay, PSTRING() << "stuck " << i);
  }
  ASSERT_EQ(512u, f.checker(kValidator).checked.size());
  ASSERT_EQ(1u, f.refused(kValidator, Refusal::NoPlace));
  f.checker(kValidator).mode = Mode::Pass;
  f.send_internal(kRelay, "of the approved relay");
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, "of the approved relay"));
  f.send_internal(kSecondRelay, "still no place");
  ASSERT_EQ(0u, f.times_checked(kValidator, "still no place"));

  // Rounds of new messages while the first ones stay unanswered.
  f.checker(kValidator).mode = Mode::Hold;
  for (int round = 0; round < 3; round++) {
    f.jump(100);
    const auto refused = f.refused(kValidator, Refusal::NoPlace);
    const auto checked = f.checker(kValidator).checked.size();
    for (int i = 0; i < 20; i++) {
      f.send_internal(kSecondRelay, PSTRING() << "round " << round << " message " << i);
    }
    ASSERT_EQ(refused + 20, f.refused(kValidator, Refusal::NoPlace));
    ASSERT_EQ(checked, f.checker(kValidator).checked.size());
    ASSERT_EQ(512u, f.checker(kValidator).held.size());
  }

  // Each kind of answer gives the places back.
  f.answer_held(kValidator, true);
  f.checker(kValidator).mode = Mode::Pass;
  f.send_internal(kSecondRelay, "a place again");
  ASSERT_EQ(1u, f.times_checked(kValidator, "a place again"));
}

// A promise that the manager drops without an answer gives the place back, and
// so does a manager that is gone.
TEST(RelayExternals, DroppedChecksGiveThePlaceBack) {
  Fixture f;
  f.hold_back(kSecondRelay, kOtherValidator);
  f.checker(kValidator).mode = Mode::Hold;
  for (int round = 0; round < 2; round++) {
    for (int i = 0; i < 513; i++) {
      f.send_internal(kSecondRelay, PSTRING() << "round " << round << " message " << i);
    }
    ASSERT_EQ(512u * (round + 1), f.checker(kValidator).checked.size());
    ASSERT_EQ(1u * (round + 1), f.refused(kValidator, Refusal::NoPlace));
    f.drop_held(kValidator);
    ASSERT_EQ(512u * (round + 1), f.refused(kValidator, Refusal::CheckFailed));
  }
  f.stop_checker(kValidator);
  for (int i = 0; i < 600; i++) {
    f.send_internal(kSecondRelay, PSTRING() << "nobody checks " << i);
  }
  ASSERT_EQ(1024u + 600u, f.refused(kValidator, Refusal::CheckFailed));
  ASSERT_EQ(2u, f.refused(kValidator, Refusal::NoPlace));
}

// A relay sends what its own clients gave it into the internal overlay. A node that is no relay does not.
TEST(RelayExternals, LocalMessageReachesFastSync) {
  for (std::size_t size : {std::size_t{100}, std::size_t{20000}}) {
    Fixture f;
    // Its own message was checked when the client gave it.
    f.checker(kRelay).mode = Mode::Fail;
    const auto own = message('o', size);
    f.submit(kRelay, own);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, own) == 1; }));
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, own) == 1; }));
    ASSERT_TRUE(f.checker(kValidator).checked.back().second == f.source(kRelay));
    ASSERT_EQ(0u, f.times_checked(kRelay, own));
  }
  {
    Fixture f{FullNodeOptions{}};
    f.submit(kRelay, "not a relay");
    ASSERT_EQ(0u, f.times_checked(kValidator, "not a relay"));
  }
  {
    auto options = Fixture::relay_defaults();
    options.config_.ext_messages_broadcast_disabled_ = true;
    Fixture f{options};
    f.submit(kRelay, "switched off");
    ASSERT_EQ(0u, f.times_checked(kValidator, "switched off"));
    // It takes none of others either.
    f.send_internal(kValidator, "of a validator");
    ASSERT_EQ(0u, f.times_checked(kRelay, "of a validator"));
    ASSERT_EQ(1u, f.refused(kRelay, Refusal::Disabled));
    ASSERT_EQ(1u, f.times_checked(kOtherValidator, "of a validator"));
  }
}

// An overlay actor needs a moment before it can send. What it is given until then is lost, so it is
// counted like a message without any overlay.
TEST(RelayExternals, AMessageForAnOverlayThatIsNotReadyIsCounted) {
  Fixture f;
  f.submit(kRelay, "before");
  ASSERT_EQ(1u, f.times_checked(kValidator, "before"));
  ASSERT_EQ(0u, f.refused(kRelay, Refusal::NoInternalOverlay));
  f.submit_to_new_overlay(kRelay, "too early");
  ASSERT_EQ(0u, f.times_checked(kValidator, "too early"));
  ASSERT_EQ(1u, f.refused(kRelay, Refusal::NoInternalOverlay));
  f.submit(kRelay, "after");
  ASSERT_EQ(1u, f.times_checked(kValidator, "after"));
  ASSERT_EQ(1u, f.refused(kRelay, Refusal::NoInternalOverlay));
}

// One peer has no more than 64 larger messages in progress, complete or not.
// Others are not held up by it, and a check that is done gives the place back.
TEST(RelayExternals, UncheckedPartsAreBounded) {
  Fixture f;
  f.make_rude(kSecondRelay);
  f.hold_back(kRelay, kOtherValidator);
  auto large = [](int i) {
    auto result = message('l', 5000);
    const auto name = PSTRING() << i << ' ';
    std::copy(name.begin(), name.end(), result.begin());
    return result;
  };
  f.checker(kValidator).mode = Mode::Fail;
  for (int i = 0; i < 80; i += 40) {
    for (int j = i; j < i + 40; j++) {
      f.send_rude(kSecondRelay, Fixture::Way::Fec, Fixture::wrap(large(j)));
    }
    ASSERT_TRUE(f.wait([&] { return f.checker(kValidator).checked.size() == static_cast<std::size_t>(i + 40); }));
  }
  f.checker(kValidator).mode = Mode::Pass;
  f.send_rude(kSecondRelay, Fixture::Way::Fec, Fixture::wrap(large(100)));
  ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, large(100)) == 1; }));

  // Now only the first part of each arrives.
  f.set_filter([](auto, auto, td::Slice data) { return part_number(data).value_or(0) == 0; });
  for (int i = 200; i < 264; i++) {
    f.send_rude(kSecondRelay, Fixture::Way::Fec, Fixture::wrap(large(i)));
  }
  f.run_for(0.5);
  f.set_filter({});
  f.send_rude(kSecondRelay, Fixture::Way::Fec, Fixture::wrap(large(300)));
  f.run_for(0.5);
  ASSERT_EQ(0u, f.times_checked(kValidator, large(300)));
  f.send_internal(kRelay, large(301));
  ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, large(301)) == 1; }));
}

// A validator notes when each relay in the registry last asked it something.
// Nobody else leaves a trace, and a relay that stops grows older.
TEST(Relays, OnlyListedMembersAreSeen) {
  Fixture f{Fixture::relay_defaults(), kMaxUserMessage, 3600, /*pings=*/false};
  const auto relay = f.source(kRelay);
  auto status = f.relay_status(kValidator);
  ASSERT_EQ(1u, status.size());
  ASSERT_TRUE(!status.at(relay).has_value());

  f.ask_capabilities(kRelay, kValidator);
  f.ask_capabilities(kSecondRelay, kValidator);
  f.ask_capabilities(kOtherValidator, kValidator);
  status = f.relay_status(kValidator);
  ASSERT_EQ(1u, status.size());
  ASSERT_EQ(1u, f.members_noted(kValidator));
  ASSERT_TRUE(status.at(relay).has_value());
  ASSERT_TRUE(*status.at(relay) < 1.0);
  // It has shown itself to one validator, not to the other.
  ASSERT_TRUE(!f.relay_status(kOtherValidator).at(relay).has_value());

  f.jump(30.0);
  ASSERT_TRUE(*f.relay_status(kValidator).at(relay) >= 30.0);
  f.ask_capabilities(kSecondRelay, kValidator);
  ASSERT_TRUE(*f.relay_status(kValidator).at(relay) >= 30.0);
  f.ask_capabilities(kRelay, kValidator);
  ASSERT_TRUE(*f.relay_status(kValidator).at(relay) < 1.0);
}

// The list alone makes a relay a member, at once and in both directions. What its certificate says does not
// matter; that of the others has expired here.
TEST(Relays, TheListAdmitsWithoutACertificate) {
  Fixture f{Fixture::relay_defaults(), kMaxUserMessage, -60};
  int round = 0;
  // The nodes hear of the change, but the relays do not, and go on.
  auto expect = [&](std::set<std::size_t> relays) {
    f.list(relays, {kValidator, kOtherValidator});
    for (auto relay : {kRelay, kSecondRelay}) {
      const bool listed = relays.contains(relay);
      const auto refused = f.not_admitted(kValidator);
      f.receive_with(kValidator, f.id(relay), OverlayMemberCertificate{});
      ASSERT_EQ(refused + (listed ? 0 : 1), f.not_admitted(kValidator));
      f.ask_capabilities(relay, kValidator);
      ASSERT_EQ(listed, f.relay_status(kValidator).contains(f.source(relay)));
      if (listed) {
        ASSERT_TRUE(f.relay_status(kValidator).at(f.source(relay)).has_value());
      }
    }
    f.introduce();
    const auto sent = PSTRING() << "of a validator, round " << ++round;
    f.send_internal(kValidator, sent);
    ASSERT_EQ(1u, f.times_checked(kOtherValidator, sent));
    for (auto relay : {kRelay, kSecondRelay}) {
      ASSERT_EQ(relays.contains(relay) ? 1u : 0u, f.times_checked(relay, sent));
    }
  };
  expect({kRelay});
  for (std::size_t size : {100, 20000}) {
    const auto sent = message('n', size);
    f.submit(kRelay, sent);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, sent) == 1; }));
  }
  // The list is there from the start of an overlay.
  f.replace_overlay(kValidator);
  f.hold_back(kOtherValidator, kValidator);
  f.submit(kRelay, "directly after a start");
  ASSERT_EQ(1u, f.times_checked(kValidator, "directly after a start"));
  f.set_filter({});
  expect({});
  expect({kSecondRelay});
  expect({kRelay, kSecondRelay});
}

// Removed from the list, it is still a member as the validator that it is.
TEST(Relays, AValidatorInTheListStaysWithoutIt) {
  Fixture f;
  f.list({kRelay, kOtherValidator});
  ASSERT_EQ(2u, f.relay_status(kValidator).size());
  f.send_internal(kOtherValidator, "as both");
  ASSERT_EQ(1u, f.times_checked(kValidator, "as both"));
  f.list({});
  ASSERT_TRUE(f.relay_status(kValidator).empty());
  f.send_internal(kOtherValidator, "as a validator");
  ASSERT_EQ(1u, f.times_checked(kValidator, "as a validator"));
  f.send_internal(kValidator, "to a validator");
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, "to a validator"));
  ASSERT_EQ(0u, f.not_admitted(kValidator));
}

// What a relay sent before it was removed is finished: a message that is being checked goes on to the others
// when it passes, and its place is taken until then. Nothing more is accepted from the relay.
TEST(RemovedRelay, ItsChecksAreFinished) {
  const std::vector<std::size_t> validators{kValidator, kOtherValidator};
  for (std::size_t size : {100, 20000}) {
    // The parts of a larger message are forgotten after a minute, and what the check says later changes nothing.
    // A small one is kept until its check is done.
    for (bool late : {false, true}) {
      Fixture f{Fixture::relay_defaults(), kMaxUserMessage, -60};
      f.hold_back(kRelay, kOtherValidator);
      f.hold_back(kRelay, kSecondRelay);
      f.checker(kValidator).mode = Mode::Hold;
      const auto sent = message('h', size);
      f.send_internal(kRelay, sent);
      ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
      f.list({}, validators);
      f.send_internal(kRelay, "after the removal");
      ASSERT_EQ(0u, f.times_checked(kValidator, "after the removal"));
      ASSERT_TRUE(f.not_admitted(kValidator) >= 1);
      if (late) {
        for (int i = 0; i < 70; i++) {
          f.jump(1.0);
        }
      }
      ASSERT_EQ(1u, f.checking(kValidator));
      f.answer_held(kValidator, true);
      ASSERT_EQ(0u, f.checking(kValidator));
      if (late && size > 4096) {
        f.run_for(0.3);
        ASSERT_EQ(0u, f.times_checked(kOtherValidator, sent));
      } else {
        ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, sent) == 1; }));
      }
      ASSERT_EQ(1u, f.times_checked(kValidator, sent));
    }
  }
}

// A relay that is removed and comes back has no more places than before.
TEST(RemovedRelay, ItsPlacesAreNotGivenTwice) {
  Fixture f{Fixture::relay_defaults(), kMaxUserMessage, -60};
  f.hold_back(kRelay, kOtherValidator);
  f.checker(kValidator).mode = Mode::Hold;
  for (int i = 0; i < 512; i++) {
    f.send_internal(kRelay, PSTRING() << "message " << i);
  }
  ASSERT_EQ(512u, f.checking(kValidator));
  f.list({}, {kValidator, kOtherValidator});
  ASSERT_EQ(512u, f.checking(kValidator));
  f.list({kRelay}, {kValidator, kOtherValidator});
  f.send_internal(kRelay, "one more");
  ASSERT_EQ(1u, f.refused(kValidator, Refusal::NoPlace));
  f.answer_held(kValidator, true);
  ASSERT_EQ(0u, f.checking(kValidator));
  f.send_internal(kRelay, "a place again");
  ASSERT_EQ(1u, f.times_checked(kValidator, "a place again"));
}

// The rest of a message in parts is refused like everything else from it.
TEST(RemovedRelay, TheRestOfItsPartsIsRefused) {
  for (bool removed : {false, true}) {
    Fixture f{Fixture::relay_defaults(), kMaxUserMessage, -60};
    std::vector<td::BufferSlice> rest;
    f.set_filter([&](auto src, auto dst, td::Slice data) {
      if (src != f.id(kRelay) || part_number(data).value_or(0) < 5) {
        return src != f.id(kRelay) || dst == f.id(kValidator);
      }
      if (dst == f.id(kValidator)) {
        rest.emplace_back(data);
      }
      return false;
    });
    const auto sent = message('p', 20000);
    f.send_internal(kRelay, sent);
    f.run_for(1.0);
    ASSERT_TRUE(rest.size() > 20);
    ASSERT_EQ(0u, f.times_checked(kValidator, sent));
    if (removed) {
      f.list({}, {kValidator, kOtherValidator});
    }
    const auto refused = f.not_admitted(kValidator);
    for (auto &part : rest) {
      f.receive(kValidator, f.id(kRelay), std::move(part));
    }
    ASSERT_EQ(removed ? 0u : 1u, f.times_checked(kValidator, sent));
    ASSERT_EQ(refused + (removed ? rest.size() : 0), f.not_admitted(kValidator));
  }
}

// It gets the answer to a question it has asked, and may not ask the next one.
TEST(RemovedRelay, OneAnswerIsFinished) {
  Fixture f{Fixture::relay_defaults(), kMaxUserMessage, -60};
  auto before = f.ask_for_block(kRelay, kValidator);
  ASSERT_TRUE(!*before);
  ASSERT_EQ(1u, f.checker(kValidator).asked_for.size());
  f.list({}, {kValidator, kOtherValidator});
  auto after = f.ask_for_block(kRelay, kValidator);
  ASSERT_EQ(1u, f.checker(kValidator).asked_for.size());
  ASSERT_TRUE(*after == false);
  f.answer_asked(kValidator);
  ASSERT_TRUE(*before == true);
}

// A validator that is no relay gives its clients' messages to the public
// overlay alone. Once it has left that, they go to the validators directly.
TEST(PublicOverlaySwitch, OwnClientsStillReachTheValidators) {
  Fixture f;
  f.submit(kValidator, "before");
  ASSERT_EQ(0u, f.times_checked(kOtherValidator, "before"));
  ASSERT_TRUE(f.leave_public_overlays(kValidator));
  f.submit(kValidator, "after");
  ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, "after") == 1; }));
}

// The next message of a relay after a new set of validators is accepted without
// a second try, small or large.
TEST(RelayExternals, ArrivesRightAfterANewSet) {
  Fixture f;
  f.submit(kRelay, "before");
  auto members = f.validators();
  int round = 0;
  for (const auto &sent : {message('s', 100), message('l', 20000)}) {
    members.push_back(adnl::AdnlNodeIdShort{bits(0xc0 + round++)});
    f.new_set(kValidator, members);
    f.new_set(kOtherValidator, members);
    f.submit(kRelay, sent);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kOtherValidator, sent) == 1; }));
  }
  for (auto node : {kValidator, kOtherValidator}) {
    ASSERT_EQ(1u, f.times_checked(node, "before"));
    ASSERT_EQ(0u, f.not_admitted(node));
  }
}

// The overlay stays when the set changes: a message that is being checked at
// that moment goes on to the others when it passes.
TEST(RelayExternals, ANewSetLosesNoWork) {
  Fixture f;
  f.hold_back(kRelay, kOtherValidator);
  f.hold_back(kRelay, kSecondRelay);
  f.checker(kValidator).mode = Mode::Hold;
  f.send_internal(kRelay, "being checked");
  ASSERT_EQ(1u, f.times_checked(kValidator, "being checked"));
  auto members = f.validators();
  members.push_back(adnl::AdnlNodeIdShort{bits(0xc0)});
  f.new_set(kValidator, members);
  ASSERT_EQ(0u, f.times_checked(kOtherValidator, "being checked"));
  f.answer_held(kValidator, true);
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, "being checked"));
}

// Who may send in the way blocks are sent follows the set, in the overlay that
// is there.
TEST(RelayExternals, ANewValidatorMaySendBlocks) {
  Fixture f;
  f.make_rude(kSecondRelay);
  const auto arrives = [&](td::Slice sent) {
    f.send_rude(kSecondRelay, Fixture::Way::TwoStep, Fixture::wrap(sent));
    return f.times_checked(kValidator, sent) == 1 && f.times_checked(kOtherValidator, sent) == 1;
  };
  ASSERT_TRUE(!arrives("before"));
  auto members = f.validators();
  members.push_back(f.id(kSecondRelay));
  for (auto node : {kValidator, kOtherValidator}) {
    f.new_set(node, members);
  }
  ASSERT_TRUE(arrives("as a validator"));
  for (auto node : {kValidator, kOtherValidator}) {
    f.new_set(node, f.validators());
  }
  ASSERT_TRUE(!arrives("after"));
}

// The same if a validator has just started, and for a relay that nobody has
// heard of.
TEST(RelayExternals, ArrivesRightAfterAStart) {
  Fixture f{Fixture::relay_defaults(), kMaxUserMessage, 3600, /*pings=*/true, /*introduced=*/false};
  f.submit(kRelay, "of a new relay");
  ASSERT_EQ(1u, f.times_checked(kValidator, "of a new relay"));
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, "of a new relay"));
  f.introduce();
  // Only the relay itself brings the message to the validator that starts.
  f.hold_back(kOtherValidator, kValidator);
  f.replace_overlay(kValidator);
  f.submit(kRelay, "after a restart");
  ASSERT_EQ(1u, f.times_checked(kValidator, "after a restart"));
  ASSERT_EQ(0u, f.not_admitted(kValidator));
}

// A certificate counts only if the set of now admits it. It does not matter
// that the set before did, and the refused message is counted.
TEST(RelayExternals, ANewSetAdmitsNobodyByOldKnowledge) {
  Fixture f;
  f.list({});
  f.submit(kRelay, "before");
  ASSERT_EQ(1u, f.times_checked(kValidator, "before"));
  // The issuer of the certificates leaves.
  const std::vector<adnl::AdnlNodeIdShort> members{f.id(kOtherValidator)};
  f.new_set(kValidator, members);
  f.new_set(kOtherValidator, members);
  f.submit(kRelay, "at once");
  f.introduce();
  f.submit(kRelay, "later");
  for (auto node : {kOtherValidator, kValidator}) {
    ASSERT_EQ(0u, f.times_checked(node, "at once"));
    ASSERT_EQ(0u, f.times_checked(node, "later"));
    ASSERT_TRUE(f.not_admitted(node) >= 2);
  }

  // Everybody else is a stranger of his own, so that no refusal is due to the one before.
  const auto stranger = [](int i) { return adnl::AdnlNodeIdShort{bits(0xe00 + i)}; };
  const auto refuses = [&](adnl::AdnlNodeIdShort src, const OverlayMemberCertificate &certificate) {
    const auto before = f.not_admitted(kValidator);
    f.receive_with(kValidator, src, certificate);
    return f.not_admitted(kValidator) == before + 1;
  };
  ASSERT_TRUE(!refuses(stranger(0), f.sign_certificate(kOtherValidator, stranger(0), 0, 3600)));
  ASSERT_TRUE(refuses(stranger(1), f.sign_certificate(kValidator, stranger(1), 1, 3600)));
  ASSERT_TRUE(refuses(stranger(2), f.sign_certificate(kOtherValidator, stranger(2), 1, -10)));
  ASSERT_TRUE(refuses(stranger(3), f.sign_certificate(kOtherValidator, stranger(3), -1, 3600)));
  ASSERT_TRUE(refuses(stranger(4),
                      f.sign_certificate(kOtherValidator, stranger(4), FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS, 3600)));
  // The certificate of another, and one that a relay has signed for itself.
  ASSERT_TRUE(refuses(stranger(5), f.sign_certificate(kOtherValidator, stranger(0), 1, 3600)));
  ASSERT_TRUE(refuses(stranger(6), f.sign_certificate(kRelay, stranger(6), 1, 3600)));
  ASSERT_TRUE(refuses(stranger(7), OverlayMemberCertificate{}));
}

// A certificate comes with every message, and its signature is checked once.
// A new one costs a check. A bad signature closes the door to its sender for
// five seconds. Only checks that succeed count towards the 60 in a minute that
// an issuer has, so failed ones of many senders have no common limit.
//
// The counter is one for all nodes of the test, and members show certificates
// of their own accord, in pings and in the lists of members they exchange. Time
// stands still but for the jump, so none of that falls between two readings.
TEST(RelayExternals, ChecksOfCertificatesAreBounded) {
  auto count = td::NamedPerfCounter::get_default().get_counter("check_signature_overlay_member_certificate").count;
  Fixture f;
  f.list({});
  td::Time::freeze();
  auto before = count.sum();
  // Not the one it has had so far.
  const auto known = f.sign_certificate(kValidator, f.id(kRelay), 0, 3700);
  for (int i = 0; i < 500; i++) {
    f.receive_with(kValidator, f.id(kRelay), known);
  }
  ASSERT_EQ(0u, f.not_admitted(kValidator));
  ASSERT_EQ(before + 1, count.sum());

  // After a bad signature not even a good certificate of that sender is looked at.
  const adnl::AdnlNodeIdShort stranger{bits(0xe00)};
  const auto good = f.sign_certificate(kValidator, stranger, 2, 3600);
  f.receive_with(kValidator, stranger, f.sign_certificate(kValidator, f.id(kSecondRelay), 2, 3600));
  f.receive_with(kValidator, stranger, good);
  ASSERT_EQ(2u, f.not_admitted(kValidator));
  f.jump(5.5);
  f.receive_with(kValidator, stranger, good);
  ASSERT_EQ(2u, f.not_admitted(kValidator));

  before = count.sum();
  for (int i = 0; i < 500; i++) {
    f.receive_with(kValidator, f.id(kRelay), f.sign_certificate(kValidator, f.id(kRelay), 0, 4000 + i));
  }
  ASSERT_TRUE(count.sum() - before <= 60);
  td::Time::unfreeze();
}

// Only a member of an internal overlay that is no validator adds its
// certificate. Everybody else's messages are what they were, byte for byte.
TEST(RelayExternals, OnlyInternalOverlaysCarryTheCertificate) {
  Fixture f;
  using Kind = Fixture::Kind;
  const td::Slice payload{"payload in a message"};
  const auto plain = [&](Kind kind) {
    const OverlayIdFull name{td::BufferSlice(PSLICE() << "other overlay " << static_cast<int>(kind))};
    return create_serialize_tl_object_suffix<tos_api::overlay_message>(payload, name.compute_short_id().tl())
        .as_slice()
        .str();
  };
  for (auto kind : {Kind::Public, Kind::Custom, Kind::Certificated}) {
    ASSERT_EQ(plain(kind), f.sent_in(kind, payload));
  }
  const auto with_certificate = f.sent_in(Kind::CertificatedAttaching, payload);
  ASSERT_TRUE(with_certificate.size() > plain(Kind::CertificatedAttaching).size());

  // A validator does not add one either, though it can have one.
  f.give_certificate(kValidator, f.sign_certificate(kOtherValidator, f.id(kValidator), 2, 3600));
  std::map<adnl::AdnlNodeIdShort, std::set<bool>> attached;
  f.set_filter([&](auto src, auto, td::Slice data) {
    attached[src].insert(fetch_tl_prefix<tos_api::overlay_messageWithExtra>(data, true).is_ok());
    return true;
  });
  f.submit(kRelay, "of a relay");
  f.send_internal(kValidator, "of a validator");
  ASSERT_EQ(1u, f.times_checked(kOtherValidator, "of a validator"));
  ASSERT_TRUE(attached.at(f.id(kRelay)) == std::set<bool>{true});
  ASSERT_TRUE(attached.at(f.id(kValidator)) == std::set<bool>{false});
}

// A message carries the certificate its sender has at that moment, and none
// once that one has expired.
TEST(RelayExternals, TheAttachedCertificateIsTheCurrentOne) {
  Fixture f;
  using Seen = std::vector<std::optional<std::string>>;
  const auto first = f.sign_certificate(kValidator, f.id(kRelay), 0, 1000);
  const auto second = f.sign_certificate(kOtherValidator, f.id(kRelay), 1, 2000);
  const auto expired = f.sign_certificate(kValidator, f.id(kRelay), 0, -10);
  f.give_certificate(kRelay, first);
  const auto owner = f.overlay_number(kRelay);
  ASSERT_TRUE(f.certificates_around_update(second, owner) ==
              (Seen{Fixture::wire_form(first), Fixture::wire_form(second)}));
  // That of an owner who has been replaced is not taken.
  ASSERT_TRUE(f.certificates_around_update(first, owner - 1) ==
              (Seen{Fixture::wire_form(second), Fixture::wire_form(second)}));
  ASSERT_TRUE(f.certificates_around_update(expired, owner) == (Seen{Fixture::wire_form(second), std::nullopt}));
  ASSERT_TRUE(f.certificates_around_update(first, owner) == (Seen{std::nullopt, Fixture::wire_form(first)}));
}

// A validator raises the size it takes from other validators only. The largest
// messages of a relay, with the certificate, have to pass without that. This
// measures the messages as handed to the transport, not the transport itself.
TEST(RelayExternals, TheCertificateFitsIntoTheLargestMessages) {
  const std::size_t envelope = Fixture::wrap(message('x', 1000)).size() - 1000;
  const std::size_t largest = (kMaxUserMessage + 1024) & ~std::size_t{3};
  Fixture f;
  std::size_t seen = 0;
  f.set_filter([&](auto src, auto, td::Slice data) {
    if (src == f.id(kRelay)) {
      seen = std::max(seen, data.size());
    }
    return true;
  });
  for (std::size_t whole : {std::size_t{Overlays::max_simple_broadcast_size()}, largest}) {
    seen = 0;
    const auto sent = message(static_cast<char>('a' + whole % 7), whole - envelope);
    f.submit(kRelay, sent);
    ASSERT_TRUE(f.wait([&] { return f.times_checked(kValidator, sent) == 1; }));
    LOG(INFO) << "a user message of " << sent.size() << " bytes takes at most " << seen << " bytes in one piece";
    ASSERT_TRUE(seen > 0);
    ASSERT_TRUE(seen <= adnl::AdnlSenderEx::kDefaultQuicPeerMtu);
  }
}
