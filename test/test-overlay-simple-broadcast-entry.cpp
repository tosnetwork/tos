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

// The overlay's dedicated entry for simple broadcasts.
//
// Three production overlay actors of one public overlay run over a simulated
// transport, with no sockets: S sends, R is the node under test, N is a third
// member. Broadcasts reach R either from S's own send or as frames built and
// signed here, so that every field of a frame can be chosen, including a
// signature that does not verify.
//
// What is pinned: which deliveries reach the dedicated entry and with which
// facts, which never do, and that what R forwards does not depend on whether
// its application handles the entry.

#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-test-loopback-implementation.h"
#include "adnl/adnl.h"
#include "common/errorlog.h"
#include "dht/dht.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "overlay/overlay-manager.h"
#include "overlay/overlay.hpp"
#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "td/utils/crypto.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "test/plumtree/scheduler.h"
#include "test/plumtree/transport.h"
#include "test/plumtree/util.h"
#include "tl-utils/tl-utils.hpp"

namespace {
using namespace tos;
using namespace tos::overlay;
using namespace tos::overlay::plumtree_sim;

constexpr std::size_t kSender = 0;
constexpr std::size_t kRelay = 1;
constexpr std::size_t kThird = 2;
constexpr std::size_t kNodes = 3;

// A public overlay looks its peers up in the DHT; this one knows none.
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

struct Delivery {
  bool dedicated = false;
  PublicKeyHash source;
  std::string payload;
  // Set only for a delivery to the dedicated entry.
  PublicKey key;
  std::size_t signature_size = 0;
  td::uint32 flags = 0;
  td::uint32 date = 0;
};

struct NodeLog {
  std::vector<Delivery> deliveries;
  std::size_t checks = 0;

  std::size_t dedicated() const {
    return static_cast<std::size_t>(
        std::count_if(deliveries.begin(), deliveries.end(), [](const Delivery &d) { return d.dedicated; }));
  }
  std::size_t generic() const {
    return deliveries.size() - dedicated();
  }
};

// An application that knows nothing of the dedicated entry: the callbacks an
// overlay user had before it existed.
class LegacyCallback : public Overlays::Callback {
 public:
  LegacyCallback(NodeLog &log, bool accept_checks) : log_(log), accept_checks_(accept_checks) {
  }
  void receive_broadcast_with_extra(PublicKeyHash src, OverlayIdShort, td::BufferSlice data, td::BufferSlice) override {
    Delivery delivery;
    delivery.source = src;
    delivery.payload = data.as_slice().str();
    log_.deliveries.push_back(std::move(delivery));
  }
  void check_broadcast(PublicKeyHash, OverlayIdShort, td::BufferSlice, td::Promise<td::Unit> promise) override {
    ++log_.checks;
    if (accept_checks_) {
      promise.set_value(td::Unit());
    } else {
      promise.set_error(td::Status::Error("refused by the application"));
    }
  }

 protected:
  NodeLog &log_;
  bool accept_checks_;
};

// An application that takes the dedicated entry and lets nothing through it
// to the generic callback.
class EntryCallback final : public LegacyCallback {
 public:
  using LegacyCallback::LegacyCallback;
  void receive_simple_broadcast(SimpleBroadcastInfo info, OverlayIdShort, td::BufferSlice data) override {
    Delivery delivery;
    delivery.dedicated = true;
    delivery.source = info.source.compute_short_id();
    delivery.payload = data.as_slice().str();
    delivery.key = info.source;
    delivery.signature_size = info.signature_size;
    delivery.flags = info.flags;
    delivery.date = info.date;
    log_.deliveries.push_back(std::move(delivery));
  }
};

// An application that never answers the overlay's question for its part of
// the statistics.
class SilentStatsCallback final : public Overlays::Callback {
 public:
  explicit SilentStatsCallback(std::shared_ptr<std::vector<td::Promise<std::string>>> owed) : owed_(std::move(owed)) {
  }
  void receive_broadcast_with_extra(PublicKeyHash, OverlayIdShort, td::BufferSlice, td::BufferSlice) override {
  }
  void get_stats_extra(td::Promise<std::string> promise) override {
    owed_->push_back(std::move(promise));
  }

 private:
  std::shared_ptr<std::vector<td::Promise<std::string>>> owed_;
};

struct Options {
  // Whether R's application takes the dedicated entry.
  bool relay_takes_entry = true;
  // What every application answers when the overlay asks it to check a
  // broadcast of a source the rules do not authorize.
  bool accept_checks = false;
  // The size a source the rules do not authorize may send. The public shard
  // overlays allow any size and leave the decision to the application; zero
  // forbids such a source outright.
  td::uint32 max_unauthorized_size = Overlays::max_fec_broadcast_size();
};

// One frame a node handed to the transport.
struct Sent {
  std::size_t from = 0;
  adnl::AdnlNodeIdShort to;
  std::string bytes;
  bool operator<(const Sent &other) const {
    return std::tie(from, to, bytes) < std::tie(other.from, other.to, other.bytes);
  }
  bool operator==(const Sent &other) const {
    return from == other.from && to == other.to && bytes == other.bytes;
  }
};

class Fixture {
 public:
  explicit Fixture(Options options = {})
      : directory_(td::mkdtemp(td::get_temporary_dir(), "simple-broadcast-entry").move_as_ok())
      , network_(std::make_shared<SimNetwork>())
      , logs_(kNodes)
      , scheduler_({0}, true)
      , validator_(make_key("simple-entry-validator"))
      , outsider_(make_key("simple-entry-outsider"))
      , open_(pubkeys::Unenc{td::Slice("simple-entry-unsigned-source")}) {
    network_->base_time = td::Time::now();
    network_->geo_alpha_ms = 1;
    network_->geo_beta_ms_per_km = 0;
    network_->jitter = 0;
    network_->geo_by_node.resize(kNodes);
    network_->sent_bytes_by_node.resize(kNodes);
    network_->received_bytes_by_node.resize(kNodes);
    network_->tx_free_at_by_node.resize(kNodes);
    network_->rx_free_at_by_node.resize(kNodes);
    for (std::size_t i = 0; i < kNodes; ++i) {
      keys_.push_back(make_key(PSTRING() << "simple-entry-node-" << i));
      ids_.emplace_back(keys_.back().compute_public_key().compute_short_id());
      network_->node_by_adnl[ids_.back()] = i;
    }
    full_ = create_serialize_tl_object<tos_api::pub_overlay>(td::BufferSlice("simple-broadcast-entry-test"));
    overlay_id_ = OverlayIdFull{full_.clone()}.compute_short_id();

    // The rules of a public shard overlay: the validators' transport keys are
    // authorized, any other source is for the application to check.
    const OverlayPrivacyRules rules{options.max_unauthorized_size, CertificateFlags::AllowFec,
                                    std::map<PublicKeyHash, td::uint32>{
                                        {validator_.compute_short_id(), Overlays::max_fec_broadcast_size()},
                                        {open_.compute_short_id(), Overlays::max_fec_broadcast_size()},
                                    }};

    scheduler_.run_in_context([&] {
      errorlog::ErrorLog::create(directory_);
      keyring_ = keyring::Keyring::create(directory_);
      net_ = td::actor::create_actor<adnl::TestLoopbackNetworkManager>("entry net");
      adnl_ = adnl::Adnl::create(directory_, keyring_.get());
      sender_ = td::actor::create_actor<SimulatedSender>("entry sender", network_);
      td::actor::send_closure(adnl_, &adnl::Adnl::register_network_manager, net_.get());
      auto address = adnl::TestLoopbackNetworkManager::generate_dummy_addr_list();
      for (std::size_t i = 0; i < kNodes; ++i) {
        td::actor::send_closure(keyring_, &keyring::Keyring::add_key, keys_[i], true, [](td::Result<>) {});
        td::actor::send_closure(adnl_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{keys_[i].compute_public_key()},
                                address, td::uint8{0});
      }
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, validator_, true, [](td::Result<>) {});
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, outsider_, true, [](td::Result<>) {});
      dht_ = td::actor::create_actor<EmptyDht>("entry dht");
      manager_ = td::actor::create_actor<OverlayManager>("entry overlays", directory_, keyring_.get(), adnl_.get(),
                                                         sender_.get(), dht_.get());
      for (std::size_t i = 0; i < kNodes; ++i) {
        OverlayOptions overlay_options;
        overlay_options.announce_self_ = false;
        // A new peer is probed before it is admitted; these peers answer the
        // overlay's own ping.
        overlay_options.probe_node_capabilities_ = false;
        std::unique_ptr<Overlays::Callback> callback;
        if (i == kRelay && !options.relay_takes_entry) {
          callback = std::make_unique<LegacyCallback>(logs_[i], options.accept_checks);
        } else {
          callback = std::make_unique<EntryCallback>(logs_[i], options.accept_checks);
        }
        auto actor = td::actor::create_actor<OverlayImpl>(
            "entry overlay", keyring_.get(), adnl_.get(), sender_.get(), manager_.get(), dht_.get(), ids_[i],
            OverlayIdFull{full_.clone()}, OverlayType::Public, std::vector<adnl::AdnlNodeIdShort>{},
            std::move(callback), rules, "simple-broadcast-entry-test", overlay_options);
        actors_.push_back(actor.get());
        td::actor::send_closure(manager_, &OverlayManager::register_overlay, ids_[i], overlay_id_, std::move(actor),
                                td::uint64{0});
      }
    });
    pump_scheduler(scheduler_, 128);

    // Every node learns the other two, as from its peer database, and takes
    // them as neighbours.
    scheduler_.run_in_context([&] {
      for (std::size_t i = 0; i < kNodes; ++i) {
        std::vector<tl_object_ptr<tos_api::overlay_node>> others;
        for (std::size_t j = 0; j < kNodes; ++j) {
          if (j != i) {
            others.push_back(signed_node(j));
          }
        }
        td::actor::send_closure(actors_[i], &OverlayImpl::receive_nodes_from_db,
                                create_tl_object<tos_api::overlay_nodes>(std::move(others)));
        td::actor::send_closure(actors_[i], &OverlayImpl::update_neighbours, 0, false);
      }
    });
    pump();
    scheduler_.run_in_context([&] {
      // One scheduler thread, so the actors can be read between its turns.
      for (std::size_t i = 0; i < kNodes; ++i) {
        CHECK(actors_[i].get_actor_unsafe().get_neighbours().size() == kNodes - 1);
      }
    });
    sent_.clear();
  }

  ~Fixture() {
    // A ban for a bad signature may still wait for its end. With its overlay
    // gone, the scheduler would have nowhere to take it up.
    drain_scheduler(scheduler_);
    // The network keeps a query that nobody has answered yet, and with it its
    // overlay, longer than the scheduler lives. So it gives them up first.
    while (!network_->events.empty()) {
      scheduler_.run_in_context([&] { auto dropped = std::exchange(network_->events, {}); });
      drain_scheduler(scheduler_);
    }
    scheduler_.run_in_context([&] {
      owed_->clear();
      manager_.reset();
      dht_.reset();
      sender_.reset();
      adnl_.reset();
      net_.reset();
      keyring_.reset();
    });
    pump_scheduler(scheduler_, 128);
    scheduler_.stop();
    td::rmrf(directory_).ensure();
  }

  const PrivateKey &validator() const {
    return validator_;
  }
  const PrivateKey &outsider() const {
    return outsider_;
  }
  const PublicKey &open_source() const {
    return open_;
  }
  const NodeLog &log(std::size_t node) const {
    return logs_.at(node);
  }
  adnl::AdnlNodeIdShort id(std::size_t node) const {
    return ids_.at(node);
  }

  // A simple broadcast frame as a peer puts it on the wire.
  td::BufferSlice frame(const PublicKey &source, td::Slice payload, td::uint32 flags, td::uint32 date,
                        td::BufferSlice signature) const {
    auto broadcast = create_serialize_tl_object<tos_api::overlay_broadcast>(
        source.tl(), Certificate::empty_tl(), flags, td::BufferSlice(payload), date, std::move(signature));
    return create_serialize_tl_object_suffix<tos_api::overlay_message>(broadcast.as_slice(), overlay_id_.tl());
  }
  // The signature a holder of `key` puts on that broadcast.
  static td::BufferSlice sign(const PrivateKey &key, td::Slice payload, td::uint32 flags, td::uint32 date) {
    const auto source = key.compute_public_key().compute_short_id();
    auto id = get_tl_object_sha_bits256(create_tl_object<tos_api::overlay_broadcast_id>(
        (flags & Overlays::BroadcastFlagAnySender()) ? PublicKeyHash::zero().tl() : source.tl(),
        td::sha256_bits256(payload), flags));
    auto to_sign = create_serialize_tl_object<tos_api::overlay_broadcast_toSign>(id, date);
    return key.create_decryptor().move_as_ok()->sign(to_sign.as_slice()).move_as_ok();
  }
  td::BufferSlice signed_frame(const PrivateKey &key, td::Slice payload, td::uint32 flags, td::uint32 date) const {
    return frame(key.compute_public_key(), payload, flags, date, sign(key, payload, flags, date));
  }

  // Hands a frame to a node as received from one of its peers.
  void inject(std::size_t to, std::size_t from, td::BufferSlice data) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::receive_message, ids_.at(from), ids_.at(to), std::move(data));
    });
    pump();
  }
  void send_simple(std::size_t node, const PrivateKey &as, td::Slice payload, td::uint32 flags = 0) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::send_broadcast_ex, ids_.at(node), overlay_id_,
                              as.compute_public_key().compute_short_id(), flags, td::BufferSlice(payload));
    });
    pump();
  }
  void send_fec(std::size_t node, const PrivateKey &as, td::Slice payload) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &OverlayManager::send_broadcast_fec_ex, ids_.at(node), overlay_id_,
                              as.compute_public_key().compute_short_id(), 0, td::BufferSlice(payload));
    });
    pump();
  }

  // Another overlay of a node, whose application never answers when the
  // overlay asks it for its part of the statistics. The overlay itself is a
  // production one, run by the same production manager.
  OverlayIdShort add_overlay_with_silent_application(std::size_t node) {
    auto full =
        create_serialize_tl_object<tos_api::pub_overlay>(td::BufferSlice("an overlay that owes its statistics"));
    const auto id = OverlayIdFull{full.clone()}.compute_short_id();
    scheduler_.run_in_context([&] {
      OverlayOptions overlay_options;
      overlay_options.announce_self_ = false;
      overlay_options.probe_node_capabilities_ = false;
      auto actor = td::actor::create_actor<OverlayImpl>(
          "silent overlay", keyring_.get(), adnl_.get(), sender_.get(), manager_.get(), dht_.get(), ids_.at(node),
          OverlayIdFull{std::move(full)}, OverlayType::Public, std::vector<adnl::AdnlNodeIdShort>{},
          std::make_unique<SilentStatsCallback>(owed_), OverlayPrivacyRules{}, "simple-broadcast-entry-test",
          overlay_options);
      td::actor::send_closure(manager_, &OverlayManager::register_overlay, ids_.at(node), id, std::move(actor),
                              td::uint64{0});
    });
    pump_scheduler(scheduler_, 128);
    return id;
  }
  // How many questions for statistics the silent application has been asked
  // and still owes.
  std::size_t statistics_owed() const {
    return owed_->size();
  }
  // Asks the manager for the statistics of every overlay and says whether
  // an answer came.
  bool statistics_answered() {
    auto answered = std::make_shared<bool>(false);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          manager_, &OverlayManager::get_stats,
          td::PromiseCreator::lambda([answered](td::Result<tl_object_ptr<tos_api::engine_validator_overlaysStats>> R) {
            *answered = R.is_ok();
          }));
    });
    pump_scheduler(scheduler_, 256);
    return *answered;
  }
  // Asks the manager for one overlay's neighbour count. Empty if no answer
  // came.
  std::optional<td::Result<td::uint32>> neighbours_count(adnl::AdnlNodeIdShort local, OverlayIdShort overlay) {
    auto answer = std::make_shared<std::optional<td::Result<td::uint32>>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          manager_, &OverlayManager::get_overlay_neighbours_count, local, overlay,
          td::PromiseCreator::lambda([answer](td::Result<td::uint32> R) { answer->emplace(std::move(R)); }));
    });
    pump_scheduler(scheduler_, 256);
    return std::move(*answer);
  }
  OverlayIdShort overlay_id() const {
    return overlay_id_;
  }

  // The simple broadcast frames a node handed to the transport, in order
  // of destination and bytes.
  std::vector<Sent> simple_frames_from(std::size_t node) const {
    std::vector<Sent> result;
    for (const auto &sent : sent_) {
      if (sent.from == node) {
        result.push_back(sent);
      }
    }
    std::sort(result.begin(), result.end());
    return result;
  }

 private:
  tl_object_ptr<tos_api::overlay_node> signed_node(std::size_t index) const {
    OverlayNode node{adnl::AdnlNodeIdFull{keys_[index].compute_public_key()}, overlay_id_, 0,
                     static_cast<td::int32>(td::Clocks::system()), td::Slice{}};
    node.update_signature(
        keys_[index].create_decryptor().move_as_ok()->sign(node.to_sign().as_slice()).move_as_ok().as_slice());
    return node.tl();
  }

  void pump() {
    // A fixed budget of scheduler turns and simulated time, which also lets
    // asynchronous signing finish; an empty transport alone is not the end.
    for (std::size_t step = 0; step < 96; ++step) {
      pump_scheduler(scheduler_, 8);
      td::Time::jump_in_future(td::Time::now() + 0.005);
      auto events = network_->pop_due_events(network_->now_s());
      scheduler_.run_in_context([&] {
        for (auto &event : events) {
          // The nodes probe and exchange peers among themselves by query.
          if (event.kind == SimEventKind::Query) {
            td::actor::send_closure(manager_, &OverlayManager::receive_query, event.src, event.dst,
                                    std::move(event.data), std::move(event.promise));
            continue;
          }
          if (event.kind == SimEventKind::Response) {
            event.promise.set_value(std::move(event.data));
            continue;
          }
          td::Slice data = event.data.as_slice();
          if (fetch_tl_prefix<tos_api::overlay_message>(data, true).is_ok()) {
            auto broadcast = fetch_tl_object<tos_api::overlay_Broadcast>(data, true);
            if (broadcast.is_ok() && broadcast.ok()->get_id() == tos_api::overlay_broadcast::ID) {
              sent_.push_back(Sent{network_->node_by_adnl.at(event.src), event.dst, event.data.as_slice().str()});
            }
          }
          td::actor::send_closure(manager_, &OverlayManager::receive_message, event.src, event.dst,
                                  std::move(event.data));
        }
      });
    }
    pump_scheduler(scheduler_, 128);
  }

  std::string directory_;
  std::shared_ptr<SimNetwork> network_;
  std::vector<NodeLog> logs_;
  td::actor::Scheduler scheduler_;
  PrivateKey validator_;
  PrivateKey outsider_;
  PublicKey open_;
  std::vector<PrivateKey> keys_;
  std::vector<adnl::AdnlNodeIdShort> ids_;
  td::BufferSlice full_;
  OverlayIdShort overlay_id_;
  std::vector<Sent> sent_;
  std::shared_ptr<std::vector<td::Promise<std::string>>> owed_ =
      std::make_shared<std::vector<td::Promise<std::string>>>();
  std::vector<td::actor::ActorId<OverlayImpl>> actors_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::TestLoopbackNetworkManager> net_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<SimulatedSender> sender_;
  td::actor::ActorOwn<dht::Dht> dht_;
  td::actor::ActorOwn<OverlayManager> manager_;
};

td::uint32 now() {
  return static_cast<td::uint32>(td::Clocks::system());
}

const td::Slice kPayload = "a simple broadcast the application has never heard of";

}  // namespace

// A simple broadcast of an authorized key reaches the dedicated entry once,
// with the key the signature was verified with, the signature's length, the
// flags and the date of the frame; nothing reaches the generic callback.
TEST(SimpleBroadcastEntry, AuthorizedKeyReachesTheEntryWithItsFacts) {
  Fixture f;
  const auto date = now();
  f.inject(kRelay, kSender, f.signed_frame(f.validator(), kPayload, 0, date));
  const auto &log = f.log(kRelay);
  ASSERT_EQ(1u, log.deliveries.size());
  const auto &delivery = log.deliveries[0];
  ASSERT_TRUE(delivery.dedicated);
  ASSERT_TRUE(delivery.key == f.validator().compute_public_key());
  ASSERT_TRUE(delivery.key.is_ed25519());
  ASSERT_TRUE(delivery.source == f.validator().compute_public_key().compute_short_id());
  ASSERT_EQ(64u, delivery.signature_size);
  ASSERT_EQ(0u, delivery.flags);
  ASSERT_EQ(date, delivery.date);
  ASSERT_EQ(kPayload.str(), delivery.payload);
  // The authorized key needs no application check.
  ASSERT_EQ(0u, log.checks);

  // The flags of the frame are the flags reported: a nonzero value is signed
  // for and is not hidden from the application.
  const td::uint32 flags = Overlays::BroadcastFlagNoTwostep();
  f.inject(kRelay, kSender, f.signed_frame(f.validator(), "another payload", flags, date));
  ASSERT_EQ(2u, log.deliveries.size());
  ASSERT_TRUE(log.deliveries[1].dedicated);
  ASSERT_EQ(flags, log.deliveries[1].flags);
}

// The negative the entry rests on: a broadcast whose signature does not
// verify reaches neither the entry nor the generic callback, and is not
// forwarded. The same frame with its true signature, from another peer, is
// delivered, so it was the signature that kept the first one out.
TEST(SimpleBroadcastEntry, BadSignatureNeverReachesTheEntry) {
  Fixture f;
  const auto date = now();
  auto signature = Fixture::sign(f.validator(), kPayload, 0, date);

  // A copy of its own: a cloned slice shares its bytes.
  td::BufferSlice flipped(signature.as_slice());
  flipped.as_slice()[10] ^= 0x01;
  f.inject(kRelay, kSender, f.frame(f.validator().compute_public_key(), kPayload, 0, date, std::move(flipped)));
  ASSERT_EQ(0u, f.log(kRelay).deliveries.size());
  ASSERT_TRUE(f.simple_frames_from(kRelay).empty());

  // A signature of the right key over another payload fares the same.
  f.inject(kRelay, kThird,
           f.frame(f.validator().compute_public_key(), kPayload, 0, date,
                   Fixture::sign(f.validator(), "some other payload", 0, date)));
  ASSERT_EQ(0u, f.log(kRelay).deliveries.size());

  // Both peers are now refused for a while, as before this entry existed. A
  // fresh node set shows the true signature passing.
  Fixture g;
  g.inject(kRelay, kSender,
           g.frame(g.validator().compute_public_key(), kPayload, 0, date, td::BufferSlice(signature.as_slice())));
  ASSERT_EQ(1u, g.log(kRelay).dedicated());

  // A true signature cut short by one byte.
  Fixture h;
  h.inject(kRelay, kSender,
           h.frame(h.validator().compute_public_key(), kPayload, 0, date,
                   td::BufferSlice(signature.as_slice().substr(0, 63))));
  ASSERT_EQ(0u, h.log(kRelay).deliveries.size());
  // A signature made with a key other than the named source.
  Fixture k;
  k.inject(
      kRelay, kSender,
      k.frame(k.validator().compute_public_key(), kPayload, 0, date, Fixture::sign(k.outsider(), kPayload, 0, date)));
  ASSERT_EQ(0u, k.log(kRelay).deliveries.size());
  ASSERT_TRUE(k.simple_frames_from(kRelay).empty());
}

// A source the rules forbid reaches nothing. One the rules leave to the
// application reaches the entry only if the application's check accepts it.
TEST(SimpleBroadcastEntry, IneligibleSourceNeverReachesTheEntry) {
  const auto date = now();
  {
    Options options;
    options.max_unauthorized_size = 0;
    Fixture f(options);
    f.inject(kRelay, kSender, f.signed_frame(f.outsider(), kPayload, 0, date));
    ASSERT_EQ(0u, f.log(kRelay).deliveries.size());
    ASSERT_EQ(0u, f.log(kRelay).checks);
    ASSERT_TRUE(f.simple_frames_from(kRelay).empty());
  }
  {
    // The application is asked and refuses: no delivery, no forwarding.
    Fixture f;
    f.inject(kRelay, kSender, f.signed_frame(f.outsider(), kPayload, 0, date));
    ASSERT_EQ(1u, f.log(kRelay).checks);
    ASSERT_EQ(0u, f.log(kRelay).deliveries.size());
    ASSERT_TRUE(f.simple_frames_from(kRelay).empty());
  }
  {
    // The application accepts: the source is eligible after all, and the
    // delivery says whose key it was. It is for the application to tell this
    // key from a validator's.
    Options options;
    options.accept_checks = true;
    Fixture f(options);
    f.inject(kRelay, kSender, f.signed_frame(f.outsider(), kPayload, 0, date));
    ASSERT_EQ(1u, f.log(kRelay).checks);
    ASSERT_EQ(1u, f.log(kRelay).deliveries.size());
    ASSERT_TRUE(f.log(kRelay).deliveries[0].dedicated);
    ASSERT_TRUE(f.log(kRelay).deliveries[0].key == f.outsider().compute_public_key());
  }
  {
    // A broadcast older than the date window is refused before anything else.
    Fixture f;
    f.inject(kRelay, kSender, f.signed_frame(f.validator(), kPayload, 0, date - 60));
    ASSERT_EQ(0u, f.log(kRelay).deliveries.size());
  }
}

// The verifier is chosen by the type of the source key, and a key of the
// unsigned type passes with any signature. The entry does not hide that: it
// reports the key and the signature as they were, for the application to
// refuse.
TEST(SimpleBroadcastEntry, ReportsAKeyThatVerifiesAnything) {
  Fixture f;
  f.inject(kRelay, kSender, f.frame(f.open_source(), kPayload, 0, now(), td::BufferSlice("12345")));
  ASSERT_EQ(1u, f.log(kRelay).deliveries.size());
  const auto &delivery = f.log(kRelay).deliveries[0];
  ASSERT_TRUE(delivery.dedicated);
  ASSERT_TRUE(!delivery.key.is_ed25519());
  ASSERT_TRUE(delivery.key == f.open_source());
  ASSERT_EQ(5u, delivery.signature_size);
}

// The same broadcast arriving again, from the same peer or another, is not
// delivered a second time.
TEST(SimpleBroadcastEntry, DuplicateReachesTheEntryOnce) {
  Fixture f;
  const auto date = now();
  f.inject(kRelay, kSender, f.signed_frame(f.validator(), kPayload, 0, date));
  f.inject(kRelay, kSender, f.signed_frame(f.validator(), kPayload, 0, date));
  f.inject(kRelay, kThird, f.signed_frame(f.validator(), kPayload, 0, date));
  // The date is no part of a broadcast's identity.
  f.inject(kRelay, kThird, f.signed_frame(f.validator(), kPayload, 0, date + 1));
  ASSERT_EQ(1u, f.log(kRelay).deliveries.size());
  ASSERT_EQ(1u, f.log(kRelay).dedicated());
}

// A node's own simple broadcast passes the same checks and reaches its own
// entry once; its peers receive it through theirs, with the same facts. A
// source the node may not send as reaches nobody.
TEST(SimpleBroadcastEntry, OwnSendReachesTheEntryOnce) {
  Fixture f;
  f.send_simple(kSender, f.validator(), kPayload);
  for (std::size_t node : {kSender, kRelay, kThird}) {
    const auto &log = f.log(node);
    ASSERT_EQ(1u, log.deliveries.size());
    ASSERT_TRUE(log.deliveries[0].dedicated);
    ASSERT_TRUE(log.deliveries[0].key == f.validator().compute_public_key());
    ASSERT_EQ(64u, log.deliveries[0].signature_size);
    ASSERT_EQ(0u, log.deliveries[0].flags);
    ASSERT_EQ(kPayload.str(), log.deliveries[0].payload);
    ASSERT_TRUE(log.deliveries[0].date + 5 >= now() && log.deliveries[0].date <= now() + 5);
  }
  ASSERT_EQ(f.log(kSender).deliveries[0].date, f.log(kRelay).deliveries[0].date);

  // Sending the same payload again is a duplicate for the sender too.
  f.send_simple(kSender, f.validator(), kPayload);
  ASSERT_EQ(1u, f.log(kSender).deliveries.size());

  // Not authorized, and the application refuses the check: the sender's own
  // entry is not reached and nothing leaves the node.
  const auto frames_before = f.simple_frames_from(kSender).size();
  f.send_simple(kSender, f.outsider(), "an outsider's payload");
  ASSERT_EQ(1u, f.log(kSender).deliveries.size());
  ASSERT_EQ(1u, f.log(kRelay).deliveries.size());
  ASSERT_EQ(frames_before, f.simple_frames_from(kSender).size());
}

// The manager answers for one overlay's neighbour count, the size of the
// list a simple broadcast goes to, from that overlay alone. Another overlay
// of the same node whose application owes its part of the statistics stops
// the statistics of all overlays, and does not stop this answer. The sender
// of node build records asks this question before it sends.
TEST(SimpleBroadcastEntry, NeighbourCountOfOneOverlayWaitsForNoOther) {
  Fixture f;
  // With every application answering, the statistics come too.
  ASSERT_TRUE(f.statistics_answered());
  const auto silent = f.add_overlay_with_silent_application(kSender);
  ASSERT_TRUE(!f.statistics_answered());
  ASSERT_EQ(1u, f.statistics_owed());

  for (std::size_t node : {kSender, kRelay, kThird}) {
    auto count = f.neighbours_count(f.id(node), f.overlay_id());
    ASSERT_TRUE(count.has_value());
    ASSERT_EQ(kNodes - 1, count->move_as_ok());
  }
  // The silent overlay answers for itself as well: it has no neighbour.
  auto none = f.neighbours_count(f.id(kSender), silent);
  ASSERT_TRUE(none.has_value());
  ASSERT_EQ(0u, none->move_as_ok());
  // Its application was not asked again for any of these.
  ASSERT_EQ(1u, f.statistics_owed());

  // An overlay the manager does not run for that node, and a node it does
  // not run, are errors, at once.
  auto wrong_node = f.neighbours_count(f.id(kRelay), silent);
  ASSERT_TRUE(wrong_node.has_value());
  ASSERT_TRUE(wrong_node->is_error());
  auto unknown = f.neighbours_count(adnl::AdnlNodeIdShort{td::sha256_bits256("nobody")}, f.overlay_id());
  ASSERT_TRUE(unknown.has_value());
  ASSERT_TRUE(unknown->is_error());

  // The broadcast goes to as many peers as the count says.
  f.send_simple(kSender, f.validator(), kPayload);
  ASSERT_EQ(kNodes - 1, f.simple_frames_from(kSender).size());
}

// The same payload sent as a broadcast of another kind is delivered through
// the generic callback and never through the entry.
TEST(SimpleBroadcastEntry, FecBroadcastNeverReachesTheEntry) {
  Fixture f;
  f.send_fec(kSender, f.validator(), kPayload);
  for (std::size_t node : {kSender, kRelay, kThird}) {
    const auto &log = f.log(node);
    ASSERT_EQ(0u, log.dedicated());
    ASSERT_EQ(1u, log.generic());
    ASSERT_EQ(kPayload.str(), log.deliveries[0].payload);
    ASSERT_TRUE(log.deliveries[0].source == f.validator().compute_public_key().compute_short_id());
  }
}

// An application that does not know the entry receives a simple broadcast as
// it always did, and what the node forwards is the same, byte for byte and
// peer for peer, whether or not its application takes the entry.
TEST(SimpleBroadcastEntry, RelayDoesNotDependOnTheApplication) {
  const auto date = now();
  std::vector<Sent> forwarded[2];
  for (bool takes_entry : {false, true}) {
    Options options;
    options.relay_takes_entry = takes_entry;
    Fixture f(options);
    f.inject(kRelay, kSender, f.signed_frame(f.validator(), kPayload, 0, date));
    // Refused frames between the two, so that the comparison also covers
    // what is not forwarded.
    f.inject(kRelay, kThird, f.signed_frame(f.outsider(), "refused by the application", 0, date));
    f.inject(kRelay, kSender, f.signed_frame(f.validator(), "a second payload", 0, date));

    const auto &log = f.log(kRelay);
    ASSERT_EQ(2u, log.deliveries.size());
    ASSERT_EQ(takes_entry ? 2u : 0u, log.dedicated());
    ASSERT_EQ(takes_entry ? 0u : 2u, log.generic());
    ASSERT_TRUE(log.deliveries[0].source == f.validator().compute_public_key().compute_short_id());
    ASSERT_EQ(kPayload.str(), log.deliveries[0].payload);

    forwarded[takes_entry ? 1 : 0] = f.simple_frames_from(kRelay);
    // Each of the two accepted broadcasts goes to both neighbours, unchanged.
    ASSERT_EQ(4u, forwarded[takes_entry ? 1 : 0].size());
    const auto first = f.signed_frame(f.validator(), kPayload, 0, date).as_slice().str();
    std::size_t copies = 0;
    for (const auto &sent : forwarded[takes_entry ? 1 : 0]) {
      ASSERT_TRUE(sent.to == f.id(kSender) || sent.to == f.id(kThird));
      copies += sent.bytes == first ? 1 : 0;
    }
    ASSERT_EQ(2u, copies);
    // The peers of the relay receive it whatever the relay's application does.
    ASSERT_EQ(2u, f.log(kThird).dedicated());
  }
  ASSERT_TRUE(forwarded[0] == forwarded[1]);
}
