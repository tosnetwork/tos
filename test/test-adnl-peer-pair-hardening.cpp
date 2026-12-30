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

// A peer pair records each received packet seqno once. Recording the same seqno again used to
// abort the node; it is now ignored and leaves the replay window unchanged.
//
// The transport socket is IPv4-only. An IPv6 address used to get a connection actor whose first
// send aborted the process inside the IPv4 socket; it is now refused before any actor exists.
//
// A message queued while the peer has no connection used to wait for the retry timer, about nine
// seconds, even though the connection had become ready long before. It now goes out at once.
//
// A packet whose decryption was already done used to overtake an earlier one that still waited for
// its turn. Packets are now handled in the order in which they arrived.

#include <atomic>

#include "adnl/adnl-address-list.hpp"
#include "adnl/adnl-local-id.h"
#include "adnl/adnl-peer-table.hpp"
#include "adnl/adnl-peer.hpp"
#include "adnl/adnl-test-loopback-implementation.h"
#include "adnl/adnl.h"
#include "keyring/keyring.hpp"
#include "td/actor/TestScheduler.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"

namespace tos::adnl {

class AdnlPeerPairImplTest {
 public:
  static void add_received(AdnlPeerPairImpl &pair, td::uint64 seqno) {
    pair.add_received_packet(seqno);
  }
  static bool received(const AdnlPeerPairImpl &pair, td::uint64 seqno) {
    return pair.received_packet(seqno);
  }
};

}  // namespace tos::adnl

TEST(AdnlPeerPair, RepeatedReceivedSeqnoIsIgnored) {
  using Access = tos::adnl::AdnlPeerPairImplTest;
  td::Bits256 local_bits;
  local_bits.as_slice().fill('l');
  td::Bits256 peer_bits;
  peer_bits.as_slice().fill('p');
  tos::adnl::AdnlPeerPairImpl pair({}, {}, 0, {}, {}, tos::adnl::AdnlNodeIdShort{local_bits},
                                   tos::adnl::AdnlNodeIdShort{peer_bits});
  Access::add_received(pair, 5);
  Access::add_received(pair, 3);
  ASSERT_TRUE(Access::received(pair, 5));
  ASSERT_TRUE(Access::received(pair, 3));
  ASSERT_TRUE(!Access::received(pair, 4));

  Access::add_received(pair, 5);
  Access::add_received(pair, 3);
  ASSERT_TRUE(Access::received(pair, 5));
  ASSERT_TRUE(Access::received(pair, 3));
  ASSERT_TRUE(!Access::received(pair, 4));
  ASSERT_TRUE(!Access::received(pair, 6));
}

TEST(AdnlAddressList, Udp6AddressIsRefusedBeforeAnyConnection) {
  tos::adnl::AdnlAddressUdp6 address{td::Bits128{}, 3000};
  auto connection = address.create_connection({}, {}, nullptr);
  ASSERT_TRUE(connection.is_error());
  ASSERT_EQ(connection.error().message().str(), "ipv6 is not supported");
}

TEST(AdnlPeerPair, QueuedMessageLeavesWhenTheConnectionIsReady) {
  class Receiver final : public tos::adnl::Adnl::Callback {
   public:
    explicit Receiver(std::vector<std::string> &received) : received_(received) {
    }
    void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data) override {
      received_.push_back(data.as_slice().str());
    }
    void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice,
                       td::Promise<td::BufferSlice> promise) override {
      promise.set_error(td::Status::Error("only messages are expected"));
    }

   private:
    std::vector<std::string> &received_;
  };
  using tos::adnl::Adnl;
  using tos::adnl::TestLoopbackNetworkManager;

  td::Time::allow_freezes();
  auto db_root = td::mkdtemp(td::get_temporary_dir(), "adnl-queued-message").move_as_ok();
  std::vector<std::string> received;
  td::actor::ActorOwn<tos::keyring::Keyring> keyring;
  td::actor::ActorOwn<TestLoopbackNetworkManager> network;
  td::actor::ActorOwn<Adnl> adnl;
  auto addr = TestLoopbackNetworkManager::generate_dummy_addr_list();
  tos::adnl::AdnlNodeIdFull ids[2];

  td::actor::TestScheduler scheduler;
  scheduler.begin_sync();
  scheduler.step([&] {
    keyring = tos::keyring::Keyring::create(db_root);
    network = td::actor::create_actor<TestLoopbackNetworkManager>("network");
    adnl = Adnl::create(db_root, keyring.get());
    td::actor::send_closure(adnl, &Adnl::register_network_manager, network.get());
    for (auto &id : ids) {
      auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
      id = tos::adnl::AdnlNodeIdFull{key.compute_public_key()};
      td::actor::send_closure(keyring, &tos::keyring::Keyring::add_key, std::move(key), true, [](td::Result<>) {});
      td::actor::send_closure(adnl, &Adnl::add_id, id, addr, static_cast<td::uint8>(0));
      td::actor::send_closure(network, &TestLoopbackNetworkManager::add_node_id, id.compute_short_id(), true, true);
    }
  });
  auto from = ids[0].compute_short_id();
  auto to = ids[1].compute_short_id();
  scheduler.step(
      [&] { td::actor::send_closure(adnl, &Adnl::subscribe, to, "T", std::make_unique<Receiver>(received)); });

  // Nobody knows the peer's address yet, so the message waits in the queue.
  scheduler.step([&] { td::actor::send_closure(adnl, &Adnl::send_message, from, to, td::BufferSlice{"Tqueued"}); });
  scheduler.run_for(1.0);
  ASSERT_TRUE(received.empty());

  // The address gives a connection; the message does not wait for the retry timer.
  scheduler.step([&] { td::actor::send_closure(adnl, &Adnl::add_peer, from, ids[1], addr); });
  scheduler.run_for(1.0);
  ASSERT_EQ(1u, received.size());
  ASSERT_EQ("Tqueued", received[0]);

  scheduler.step([&] {
    adnl.reset();
    network.reset();
    keyring.reset();
  });
  scheduler.end_sync();
  td::rmrf(db_root).ignore();
}

namespace {

class DecryptOrderKeyring : public tos::keyring::KeyringImpl {
 public:
  DecryptOrderKeyring() : KeyringImpl("") {
  }
  void decrypt_message(tos::PublicKeyHash, td::BufferSlice data, td::Promise<td::BufferSlice> promise) override {
    promise.set_value(std::move(data));
  }
};

class DecryptOrderPeerTable : public tos::adnl::AdnlPeerTableImpl {
 public:
  DecryptOrderPeerTable(td::actor::ActorId<tos::keyring::Keyring> keyring, std::atomic<td::uint32> &received)
      : AdnlPeerTableImpl("", keyring), received_(received) {
  }
  void start_up() override {
  }
  void receive_decrypted_packet(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlPacket packet, td::uint64) override {
    CHECK(packet.seqno() == ++expected_seqno_);
    ++received_;
  }

 private:
  std::atomic<td::uint32> &received_;
  td::uint64 expected_seqno_ = 0;
};

}  // namespace

TEST(AdnlLocalId, PacketsKeepTheirOrderThroughDecryption) {
  // A local id decrypts at most 64 packets at a time, and a source sends at most 75 in a burst. The
  // packets come in bursts below that, each from an address of its own, and a second passes after
  // each, which refills the budgets.
  constexpr td::uint32 bursts = 2000;
  constexpr td::uint32 burst_size = 60;
  std::atomic<td::uint32> received{0};
  td::actor::Scheduler scheduler({7});
  td::actor::ActorOwn<DecryptOrderKeyring> keyring;
  td::actor::ActorOwn<DecryptOrderPeerTable> table;
  td::actor::ActorOwn<tos::adnl::AdnlLocalId> local;
  scheduler.run_in_context([&] {
    keyring = td::actor::create_actor<DecryptOrderKeyring>("receive order keyring");
    table = td::actor::create_actor<DecryptOrderPeerTable>("receive order peer table", keyring.get(), received);
    auto key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
    local = td::actor::create_actor<tos::adnl::AdnlLocalId>(
        "receive order local id", tos::adnl::AdnlNodeIdFull{key.compute_public_key()}, tos::adnl::AdnlAddressList{}, 0,
        table.get(), keyring.get(), td::actor::ActorId<tos::dht::Dht>{});
  });
  for (td::uint32 burst = 0; burst < bursts; ++burst) {
    scheduler.run_in_context([&] {
      for (td::uint32 i = 1; i <= burst_size; ++i) {
        td::IPAddress addr;
        addr.init_ipv4_port(td::IPAddress::ipv4_to_str(0x7f000001 + burst), 1000).ensure();
        tos::adnl::AdnlPacket packet;
        packet.set_source(tos::adnl::AdnlNodeIdShort{td::Bits256::zero()});
        packet.set_seqno(burst * burst_size + i);
        // The identity keyring isolates scheduling of decryption completions from cryptography.
        td::actor::send_closure_later(local, &tos::adnl::AdnlLocalId::receive, addr,
                                      tos::serialize_tl_object(packet.tl(), true));
      }
    });
    auto deadline = td::Timestamp::in(60.0);
    while (received < (burst + 1) * burst_size && !deadline.is_in_past()) {
      scheduler.run(0);
    }
    CHECK(received == (burst + 1) * burst_size);
    td::Time::jump_in_future(td::Time::now() + 1.0);
  }
  scheduler.run_in_context([&] {
    local.reset();
    table.reset();
    keyring.reset();
  });
  scheduler.stop();
}
