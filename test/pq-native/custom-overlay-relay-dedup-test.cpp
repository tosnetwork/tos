/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Exercise the forwarding hooks shared by custom and public relays. Candidate
// metadata and certificate bytes occupy distinct, bounded deduplication caches.
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "block/block-db.h"
#include "block/signature-set.h"
#include "validator/full-node-relay-dedup.h"

namespace {

using tos::validator::BlockFinalityBroadcast;
using tos::validator::fullnode::CustomOverlayRelay;

[[noreturn]] void fail(const std::string &message) {
  std::cerr << "CUSTOM_OVERLAY_RELAY_DEDUP_FAILURE: " << message << '\n';
  std::exit(1);
}

void require(bool condition, const std::string &message) {
  if (!condition) {
    fail(message);
  }
}

td::Bits256 fill(unsigned char value) {
  td::Bits256 result;
  std::memset(result.data(), value, result.as_slice().size());
  return result;
}

tos::BlockIdExt block_id(td::uint32 seqno, td::Bits256 file_hash) {
  return tos::BlockIdExt{tos::masterchainId, tos::shardIdAll, seqno, fill(0x31), file_hash};
}

td::Ref<block::BlockSignatureSet> evidence(unsigned char marker) {
  std::vector<tos::BlockSignature> signatures;
  signatures.emplace_back(tos::NodeIdShort{fill(0x71)}, td::BufferSlice(std::string(64, static_cast<char>(marker))));
  return block::BlockSignatureSet::create_ordinary(std::move(signatures), 7, 0x1234);
}

struct Candidate {
  tos::BlockIdExt block_id;
  tos::CatchainSeqno cc_seqno;
  td::uint32 validator_set_hash;
  std::string data;
};

struct Harness {
  explicit Harness(size_t capacity) : relay(capacity) {
    relay.set_hooks(CustomOverlayRelay::Hooks{
        .send_candidate =
            [this](const tos::BlockIdExt &id, tos::CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                   const td::BufferSlice &data) {
              candidates.push_back(Candidate{id, cc_seqno, validator_set_hash, data.as_slice().str()});
            },
        .send_finality = [this](const BlockFinalityBroadcast &finality) { finality_sent.push_back(finality.clone()); },
        .has_targets = [this]() { return has_custom_overlays; },
    });
  }

  CustomOverlayRelay relay;
  bool has_custom_overlays = true;
  std::vector<Candidate> candidates;
  std::vector<BlockFinalityBroadcast> finality_sent;
};

}  // namespace

int main() {
  const std::string genuine_data = "the genuine block data";
  const std::string corrupted_data = "corrupted data under a known block id";
  const auto genuine_hash = block::compute_file_hash(td::Slice(genuine_data));

  {
    Harness h(16);
    auto id = block_id(13, genuine_hash);
    h.relay.offer_candidate(id, 5, 0xabcd, td::BufferSlice(corrupted_data));
    require(h.candidates.empty(), "a candidate whose data does not hash to the id is refused");
    h.relay.offer_candidate(id, 999, 0xdead, td::BufferSlice(genuine_data));
    require(h.candidates.size() == 1, "a candidate with unverifiable metadata is forwarded");
    h.relay.offer_candidate(id, 5, 0xabcd, td::BufferSlice(genuine_data));
    require(h.candidates.size() == 2 && h.candidates[1].cc_seqno == 5 && h.candidates[1].validator_set_hash == 0xabcd,
            "wrong metadata first did not suppress the genuine candidate");
    h.relay.offer_candidate(id, 5, 0xabcd, td::BufferSlice(genuine_data));
    require(h.candidates.size() == 2, "a candidate is forwarded once");
  }
  require(CustomOverlayRelay::candidate_key(block_id(14, fill(1)), 1, 2) !=
              CustomOverlayRelay::candidate_key(block_id(14, fill(1)), 2, 1),
          "candidate metadata fields are not interchangeable");

  // Finality evidence is remembered by content: bad evidence forwarded first
  // cannot suppress different evidence for the same block.
  {
    Harness h(16);
    auto id = block_id(15, fill(0x43));
    h.relay.offer_finality(BlockFinalityBroadcast{id, {}, 0});
    require(h.finality_sent.empty(), "finality without signatures is not forwarded");
    h.relay.offer_finality(BlockFinalityBroadcast{id, evidence(0x0b), 0});
    h.relay.offer_finality(BlockFinalityBroadcast{id, evidence(0x02), 0});
    require(h.finality_sent.size() == 2, "bad evidence did not suppress the genuine evidence");
    h.relay.offer_finality(BlockFinalityBroadcast{id, evidence(0x02), 0});
    require(h.finality_sent.size() == 2, "the same evidence is forwarded once");
    h.relay.offer_finality(BlockFinalityBroadcast{block_id(16, fill(0x44)), evidence(0x02), 0});
    require(h.finality_sent.size() == 3, "the same signature set for another block is different evidence");
  }

  Harness h(2);
  h.has_custom_overlays = false;
  auto offer = [&](unsigned n) {
    auto id = block_id(n, genuine_hash);
    h.relay.offer_candidate(id, 5, 1, td::BufferSlice(genuine_data));
    h.relay.offer_finality({id, evidence(1), 0});
  };
  offer(1);
  require(h.candidates.empty() && h.finality_sent.empty(), "disabled relay sent traffic");
  h.has_custom_overlays = true;
  for (auto i : {1, 1, 2, 3, 1}) {
    offer(i);
  }
  require(h.candidates.size() == 4 && h.finality_sent.size() == 4, "relay did not evict the oldest item");
  return 0;
}
