/*
 * Copyright (C) 2025-2026 TOS Network.
 *
 * Licensed under the GNU General Public License v3.0.
 */
#pragma once

#include <functional>
#include <utility>

#include "block/block-db.h"
#include "block/signature-set.h"
#include "td/utils/LRUCache.h"
#include "td/utils/crypto.h"
#include "tl-utils/tl-utils.hpp"
#include "tos/tos-tl.hpp"
#include "validator/types.h"

namespace tos::validator::fullnode {

// Each route remembers candidates by file hash and metadata, and finality by
// exact evidence. An invalid certificate cannot suppress different evidence.
class CustomOverlayRelay {
 public:
  struct Hooks {
    std::function<void(const BlockIdExt &, CatchainSeqno, td::uint32, const td::BufferSlice &)> send_candidate;
    std::function<void(const BlockFinalityBroadcast &)> send_finality;
    // Whether any custom overlay exists to forward to. With none, nothing is
    // hashed, verified or remembered. Unset means there may be.
    std::function<bool()> has_targets;
  };

  explicit CustomOverlayRelay(size_t capacity) : candidates_(capacity), finality_(capacity) {
  }

  void set_hooks(Hooks hooks) {
    hooks_ = std::move(hooks);
  }

  // Both return whether the broadcast was forwarded.
  bool offer_candidate(const BlockIdExt &block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                       const td::BufferSlice &data) {
    if (!has_targets()) {
      return false;
    }
    if (!data_is_block(block_id, data.as_slice())) {
      return false;
    }
    if (!claim(candidates_, candidate_key(block_id, cc_seqno, validator_set_hash))) {
      return false;
    }
    hooks_.send_candidate(block_id, cc_seqno, validator_set_hash, data);
    return true;
  }

  bool offer_finality(const BlockFinalityBroadcast &finality) {
    if (!has_targets() || finality.sig_set.is_null()) {
      return false;
    }
    if (!claim(finality_, finality_key(finality.block_id, *finality.sig_set))) {
      return false;
    }
    hooks_.send_finality(finality);
    return true;
  }

  static td::Bits256 finality_key(const BlockIdExt &block_id, const block::BlockSignatureSet &sig_set) {
    td::BufferSlice id = serialize_tl_object(create_tl_block_id(block_id), true);
    td::BufferSlice evidence = serialize_tl_object(sig_set.tl(), true);
    return digest({id.as_slice(), evidence.as_slice()});
  }

  static td::Bits256 candidate_key(const BlockIdExt &block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash) {
    td::BufferSlice id = serialize_tl_object(create_tl_block_id(block_id), true);
    unsigned char metadata[8];
    for (int i = 0; i < 4; i++) {
      metadata[i] = static_cast<unsigned char>(cc_seqno >> (24 - 8 * i));
      metadata[4 + i] = static_cast<unsigned char>(validator_set_hash >> (24 - 8 * i));
    }
    return digest({id.as_slice(), td::Slice(metadata, sizeof(metadata))});
  }

 private:
  bool has_targets() const {
    return !hooks_.has_targets || hooks_.has_targets();
  }

  static bool data_is_block(const BlockIdExt &block_id, td::Slice data) {
    return block::compute_file_hash(data) == block_id.file_hash;
  }

  static td::Bits256 digest(std::initializer_list<td::Slice> parts) {
    td::Sha256State state;
    state.init();
    for (auto part : parts) {
      state.feed(part);
    }
    td::Bits256 result;
    state.extract(result.as_slice());
    return result;
  }

  template <typename K>
  static bool claim(td::LRUCache<K, td::Unit> &cache, const K &key) {
    if (cache.contains(key)) {
      return false;
    }
    cache.put(key, {});
    return true;
  }

  Hooks hooks_;
  td::LRUCache<td::Bits256, td::Unit> candidates_;
  td::LRUCache<td::Bits256, td::Unit> finality_;
};

}  // namespace tos::validator::fullnode
