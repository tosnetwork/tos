/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <algorithm>
#include <array>
#include <cstring>

#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "block/mc-config.h"
#include "pq/pq-bytes.h"
#include "pq/pq-consensus.h"
#include "td/utils/HashSet.h"
#include "td/utils/crypto.h"
#include "td/utils/misc.h"
#include "vm/boc.h"
#include "vm/cells/CellBuilder.h"
#include "vm/cells/CellSlice.h"
#include "vm/cells/MerkleProof.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

#include "synthetic-mc-state.h"

namespace ro_synth {

namespace {

constexpr td::int32 kGlobalId = 77;
constexpr std::size_t kMldsa44PublicKeyBytes = 1312;

// Augmentation of the extended statistics dictionary. The schema fixes only the width of the
// value; here every node carries the newest update time below it.
struct AugCreatorStats final : block::tlb::AugmentationCheckData {
  AugCreatorStats() : AugmentationCheckData(block::gen::t_CreatorStats, block::tlb::t_uint32) {
  }
  bool eval_fork(vm::CellBuilder& cb, vm::CellSlice& left_cs, vm::CellSlice& right_cs) const override {
    unsigned long long x = 0;
    unsigned long long y = 0;
    return left_cs.fetch_ulong_bool(32, x) && right_cs.fetch_ulong_bool(32, y) &&
           cb.store_long_bool(static_cast<long long>(std::max(x, y)), 32);
  }
  bool eval_empty(vm::CellBuilder& cb) const override {
    return cb.store_long_bool(0, 32);
  }
  bool eval_leaf(vm::CellBuilder& cb, vm::CellSlice& cs) const override {
    unsigned long long mc_updated = 0;
    unsigned long long shard_updated = 0;
    // creator_info#4, then two counters of 32 + 3 * 64 bits each
    return cs.advance(4) && cs.fetch_ulong_bool(32, mc_updated) && cs.advance(192) &&
           cs.fetch_ulong_bool(32, shard_updated) &&
           cb.store_long_bool(static_cast<long long>(std::max(mc_updated, shard_updated)), 32);
  }
};

const AugCreatorStats aug_creator_stats;

bool store_counters(vm::CellBuilder& cb, const ro_verify::Counters& c) {
  return cb.store_long_bool(c.last_updated, 32) && cb.store_long_bool(static_cast<long long>(c.total), 64) &&
         cb.store_long_bool(static_cast<long long>(c.cnt2048), 64) &&
         cb.store_long_bool(static_cast<long long>(c.cnt65536), 64);
}

bool store_row(vm::CellBuilder& cb, const ro_verify::CreatorRow& row) {
  return cb.store_long_bool(4, 4) && store_counters(cb, row.mc_blocks) && store_counters(cb, row.shard_blocks);
}

// currencies$_ with a zero amount and no extra currencies
bool store_zero_currencies(vm::CellBuilder& cb) {
  return cb.store_long_bool(0, 4) && cb.store_long_bool(0, 1);
}

// shard_ident$00 of the masterchain's only shard
bool store_mc_shard_ident(vm::CellBuilder& cb) {
  return cb.store_long_bool(0, 2) && cb.store_long_bool(0, 6) && cb.store_long_bool(tos::masterchainId, 32) &&
         cb.store_long_bool(0, 64);
}

class Xorshift {
 public:
  explicit Xorshift(td::uint64 seed) : state_(seed * 0x9e3779b97f4a7c15ULL + 0x1234567ULL) {
    if (state_ == 0) {
      state_ = 1;
    }
  }
  td::uint64 next() {
    state_ ^= state_ << 13;
    state_ ^= state_ >> 7;
    state_ ^= state_ << 17;
    return state_;
  }
  void fill(td::MutableSlice out) {
    for (std::size_t i = 0; i < out.size(); i++) {
      out[i] = static_cast<char>(next() >> 32);
    }
  }

 private:
  td::uint64 state_;
};

// validators_ext#12 holding post-quantum descriptors with full-size public keys.
td::Result<td::Ref<vm::Cell>> build_validator_set(const std::vector<ro_verify::ValidatorMember>& members,
                                                  td::uint32 gen_utime, td::uint64 seed,
                                                  td::uint32 declared_total = 0) {
  if (members.empty() || members.size() > 0xffff) {
    return td::Status::Error("a validator set needs between 1 and 65535 members");
  }
  if (declared_total > 0xffff || (declared_total != 0 && declared_total < members.size())) {
    return td::Status::Error("a declared total must fit 16 bits and cover the main validators");
  }
  const auto total = declared_total != 0 ? declared_total : static_cast<td::uint32>(members.size());
  Xorshift rng{seed};
  vm::Dictionary list{16};
  td::uint64 total_weight = 0;
  for (std::size_t i = 0; i < members.size(); i++) {
    std::string public_key(kMldsa44PublicKeyBytes, '\0');
    rng.fill(public_key);
    const auto algorithm = tos::pq::PQAlgorithmId::mldsa44;
    auto key_id = tos::pq::derive_key_id(algorithm, public_key);
    if (!key_id) {
      return td::Status::Error("cannot derive a key identity for a synthetic member");
    }
    TRY_RESULT(key_cell, tos::pq::pack_pq_bytes(public_key, tos::pq::pq_bytes_hard_max));
    td::Bits256 adnl;
    rng.fill(adnl.as_slice());
    adnl.as_slice()[0] |= 1;
    vm::CellBuilder cb;
    if (!(cb.store_long_bool(0xb3, 8) && cb.store_bits_bool(members[i].validator_id) &&
          cb.store_long_bool(static_cast<long long>(algorithm), 16) &&
          cb.store_bytes_bool(td::Slice(reinterpret_cast<const char*>(key_id->data()), key_id->size())) &&
          cb.store_ref_bool(std::move(key_cell)) && cb.store_long_bool(static_cast<long long>(members[i].weight), 64) &&
          cb.store_bits_bool(adnl))) {
      return td::Status::Error("cannot serialize a synthetic validator descriptor");
    }
    if (!list.set_builder(td::BitArray<16>{static_cast<long long>(i)}, cb, vm::Dictionary::SetMode::Add)) {
      return td::Status::Error("cannot add a synthetic validator descriptor");
    }
    if (total_weight + members[i].weight < total_weight) {
      return td::Status::Error("total weight of the synthetic validator set overflows");
    }
    total_weight += members[i].weight;
  }
  vm::CellBuilder cb;
  if (!(cb.store_long_bool(0x12, 8) && cb.store_long_bool(gen_utime - 1000, 32) &&
        cb.store_long_bool(gen_utime + 100000, 32) && cb.store_long_bool(static_cast<long long>(total), 16) &&
        cb.store_long_bool(static_cast<long long>(members.size()), 16) &&
        cb.store_long_bool(static_cast<long long>(total_weight), 64) && cb.store_maybe_ref(list.get_root_cell()))) {
    return td::Status::Error("cannot serialize a synthetic validator set");
  }
  return cb.finalize_novm();
}

// Appends the statistics field to the auxiliary cell and returns the flags that go with it.
td::Result<unsigned> store_stats(vm::CellBuilder& aux_tail, const StateSpec& spec) {
  switch (spec.stats) {
    case StatsKind::NotRecorded:
      if (!spec.rows.empty()) {
        return td::Status::Error("a state without statistics cannot carry rows");
      }
      return 0u;
    case StatsKind::Ordinary:
    case StatsKind::UnknownTag: {
      vm::Dictionary dict{256};
      for (const auto& row : spec.rows) {
        vm::CellBuilder cb;
        if (!(store_row(cb, row.second) && dict.set_builder(row.first, cb, vm::Dictionary::SetMode::Add))) {
          return td::Status::Error("cannot add a statistics row (duplicate key?)");
        }
      }
      const long long tag = spec.stats == StatsKind::Ordinary ? 0x17 : 0x99;
      auto root =
          spec.rows.empty() && spec.stats == StatsKind::Ordinary ? spec.ordinary_dict_root : dict.get_root_cell();
      if (!(aux_tail.store_long_bool(tag, 8) && aux_tail.store_maybe_ref(std::move(root)))) {
        return td::Status::Error("cannot serialize the statistics field");
      }
      return 1u;
    }
    case StatsKind::Augmented: {
      vm::AugmentedDictionary dict{256, aug_creator_stats};
      for (const auto& row : spec.rows) {
        vm::CellBuilder cb;
        if (!(store_row(cb, row.second) && dict.set_builder(row.first, cb, vm::Dictionary::SetMode::Add))) {
          return td::Status::Error("cannot add an augmented statistics row (duplicate key?)");
        }
      }
      if (!(aux_tail.store_long_bool(0x34, 8) && aux_tail.append_cellslice_bool(dict.get_root()))) {
        return td::Status::Error("cannot serialize the augmented statistics field");
      }
      return 1u;
    }
  }
  return td::Status::Error("unknown statistics kind");
}

td::Result<td::Ref<vm::Cell>> build_state(const StateSpec& spec) {
  vm::Dictionary config{32};
  {
    // ConfigParam 0 keeps the dictionary non-empty whatever else is requested.
    vm::CellBuilder cb;
    if (!(cb.store_bits_bool(td::Bits256::zero()) &&
          config.set_ref(td::BitArray<32>{static_cast<long long>(0)}, cb.finalize_novm()))) {
      return td::Status::Error("cannot store configuration parameter 0");
    }
  }
  if (!spec.cp34.empty()) {
    TRY_RESULT(cell, build_validator_set(spec.cp34, spec.gen_utime, spec.key_seed, spec.cp34_declared_total));
    if (!config.set_ref(td::BitArray<32>{static_cast<long long>(34)}, std::move(cell))) {
      return td::Status::Error("cannot store configuration parameter 34");
    }
  }
  if (!spec.cp35.empty()) {
    TRY_RESULT(cell, build_validator_set(spec.cp35, spec.gen_utime, spec.key_seed + 0x1000));
    if (!config.set_ref(td::BitArray<32>{static_cast<long long>(35)}, std::move(cell))) {
      return td::Status::Error("cannot store configuration parameter 35");
    }
  }

  vm::CellBuilder stats_tail;
  TRY_RESULT(flags, store_stats(stats_tail, spec));

  // ^[ flags validator_info prev_blocks after_key_block last_key_block block_create_stats ]
  vm::CellBuilder aux;
  if (!(aux.store_long_bool(flags, 16)                                    // flags
        && aux.store_long_bool(0x1234, 32) && aux.store_long_bool(7, 32)  // validator_info
        && aux.store_long_bool(0, 1)                                      //   nx_cc_updated
        && aux.store_long_bool(0, 1)                                      // prev_blocks: empty
        && aux.store_long_bool(0, 1) && aux.store_long_bool(0, 64)        //   its augmentation value
        && aux.store_long_bool(0, 1)                                      // after_key_block
        && aux.store_long_bool(0, 1)                                      // last_key_block: nothing
        && aux.append_cellslice_bool(vm::load_cell_slice(stats_tail.finalize_novm())))) {
    return td::Status::Error("cannot serialize the auxiliary cell");
  }

  // masterchain_state_extra#cc26
  vm::CellBuilder extra;
  td::Bits256 config_addr;
  std::memset(config_addr.data(), 0x55, 32);
  if (!(extra.store_long_bool(0xcc26, 16) && extra.store_long_bool(0, 1)  // shard_hashes: empty
        && extra.store_bits_bool(config_addr) && extra.store_ref_bool(config.get_root_cell()))) {
    return td::Status::Error("cannot serialize the masterchain extension");
  }
  if (spec.extension != ExtensionLayout::AuxiliaryMissing && !extra.store_ref_bool(aux.finalize_novm())) {
    return td::Status::Error("cannot attach the auxiliary cell");
  }
  if (spec.extension == ExtensionLayout::OtherCurrencies) {
    // One other currency: 32-bit id 1 with the amount 1, as var_uint$_ len:(#< 32) value.
    vm::Dictionary other{32};
    vm::CellBuilder amount;
    if (!(amount.store_long_bool(1, 5) && amount.store_long_bool(1, 8) &&
          other.set_builder(td::BitArray<32>{1}, amount, vm::Dictionary::SetMode::Add))) {
      return td::Status::Error("cannot build the dictionary of other currencies");
    }
    if (!(extra.store_long_bool(0, 4) && extra.store_long_bool(1, 1) && extra.store_ref_bool(other.get_root_cell()))) {
      return td::Status::Error("cannot serialize a global balance with other currencies");
    }
  } else if (!store_zero_currencies(extra)) {
    return td::Status::Error("cannot serialize the global balance");
  }
  if (spec.extension == ExtensionLayout::TrailingReference &&
      !extra.store_ref_bool(vm::CellBuilder{}.finalize_novm())) {
    return td::Status::Error("cannot attach the trailing reference");
  }

  // OutMsgQueueInfo: empty queue with its augmentation value, empty processed info, no extra
  vm::CellBuilder queue;
  if (!(queue.store_long_bool(0, 1) && queue.store_long_bool(0, 64) && queue.store_long_bool(0, 1) &&
        queue.store_long_bool(0, 1))) {
    return td::Status::Error("cannot serialize the message queue");
  }
  // ShardAccounts: empty, with a zero depth-and-balance augmentation value
  vm::CellBuilder accounts;
  if (!(accounts.store_long_bool(0, 1) && accounts.store_long_bool(0, 5) && store_zero_currencies(accounts))) {
    return td::Status::Error("cannot serialize the accounts");
  }
  // ^[ overload_history underload_history total_balance total_validator_fees libraries master_ref ]
  vm::CellBuilder tail;
  if (!(tail.store_long_bool(0, 64) && tail.store_long_bool(0, 64) && store_zero_currencies(tail) &&
        store_zero_currencies(tail) && tail.store_long_bool(0, 1) && tail.store_long_bool(0, 1))) {
    return td::Status::Error("cannot serialize the state tail");
  }

  // shard_state#9023afe2
  vm::CellBuilder state;
  if (!(state.store_long_bool(0x9023afe2LL, 32) && state.store_long_bool(kGlobalId, 32) &&
        store_mc_shard_ident(state) && state.store_long_bool(spec.seqno, 32)  // seq_no
        && state.store_long_bool(0, 32)                                       // vert_seq_no
        && state.store_long_bool(spec.gen_utime, 32) &&
        state.store_long_bool(static_cast<long long>(spec.seqno) * 1000000, 64)        // gen_lt
        && state.store_long_bool(spec.seqno, 32)                                       // min_ref_mc_seqno
        && state.store_ref_bool(queue.finalize_novm()) && state.store_long_bool(0, 1)  // before_split
        && state.store_ref_bool(accounts.finalize_novm()) && state.store_ref_bool(tail.finalize_novm()) &&
        state.store_long_bool(1, 1) && state.store_ref_bool(extra.finalize_novm()))) {
    return td::Status::Error("cannot serialize the state root");
  }
  return state.finalize_novm();
}

td::Result<td::Ref<vm::Cell>> build_block(const StateSpec& spec, const td::Ref<vm::Cell>& state_root) {
  // ext_blk_ref$_ of the previous block
  vm::CellBuilder prev;
  td::Bits256 prev_root;
  td::Bits256 prev_file;
  std::memset(prev_root.data(), 0xa1, 32);
  std::memset(prev_file.data(), 0xa2, 32);
  if (!(prev.store_long_bool(static_cast<long long>(spec.seqno) * 1000000 - 1, 64) &&
        prev.store_long_bool(spec.seqno - 1, 32) && prev.store_bits_bool(prev_root) &&
        prev.store_bits_bool(prev_file))) {
    return td::Status::Error("cannot serialize the previous block reference");
  }
  // block_info#9bc7a987
  vm::CellBuilder info;
  if (!(info.store_long_bool(0x9bc7a987LL, 32) && info.store_long_bool(0, 32)   // version
        && info.store_long_bool(0, 8)                                           // not_master .. vert_seqno_incr
        && info.store_long_bool(0, 8)                                           // flags
        && info.store_long_bool(spec.seqno, 32) && info.store_long_bool(0, 32)  // seq_no, vert_seq_no
        && store_mc_shard_ident(info) && info.store_long_bool(spec.gen_utime, 32) &&
        info.store_long_bool(static_cast<long long>(spec.seqno) * 1000000, 64)         // start_lt
        && info.store_long_bool(static_cast<long long>(spec.seqno) * 1000000 + 1, 64)  // end_lt
        && info.store_long_bool(0x1234, 32) && info.store_long_bool(7, 32)  // validator list hash, catchain seqno
        && info.store_long_bool(spec.seqno, 32)                             // min_ref_mc_seqno
        && info.store_long_bool(0, 32)                                      // prev_key_block_seqno
        && info.store_ref_bool(prev.finalize_novm()))) {
    return td::Status::Error("cannot serialize the block info");
  }
  // The state update names the new state by hash only, as a block does.
  auto old_state = vm::CellBuilder().store_long(spec.seqno, 32).finalize_novm();
  auto update = vm::CellBuilder::create_merkle_update(vm::CellBuilder::create_pruned_branch(old_state, 1),
                                                      vm::CellBuilder::create_pruned_branch(state_root, 1));
  if (update.is_null()) {
    return td::Status::Error("cannot build the state update");
  }
  // block#11ef55aa; value flow and extra are placeholders no reader here opens
  vm::CellBuilder block;
  if (!(block.store_long_bool(0x11ef55aaLL, 32) && block.store_long_bool(kGlobalId, 32) &&
        block.store_ref_bool(info.finalize_novm()) &&
        block.store_ref_bool(vm::CellBuilder().store_long(1, 8).finalize_novm()) &&
        block.store_ref_bool(std::move(update)) &&
        block.store_ref_bool(vm::CellBuilder().store_long(2, 8).finalize_novm()))) {
    return td::Status::Error("cannot serialize the block");
  }
  return block.finalize_novm();
}

void visit(const td::Ref<vm::Cell>& cell, td::HashSet<vm::CellHash>& visited) {
  if (cell.is_null() || !visited.insert(cell->get_hash()).second) {
    return;
  }
  vm::CellSlice cs{vm::NoVm{}, cell};
  for (unsigned i = 0; i < cs.size_refs(); i++) {
    visit(cs.prefetch_ref(i), visited);
  }
}

}  // namespace

td::Result<ChainPoint> build_chain_point(const StateSpec& spec) {
  if (spec.seqno == 0) {
    return td::Status::Error("a synthetic chain point needs a positive seqno");
  }
  try {
    ChainPoint point;
    TRY_RESULT_ASSIGN(point.state_root, build_state(spec));
    TRY_RESULT_ASSIGN(point.block_root, build_block(spec, point.state_root));
    TRY_RESULT(block_boc, vm::std_boc_serialize(point.block_root, 31));
    point.id.id = tos::BlockId{tos::masterchainId, tos::shardIdAll, spec.seqno};
    point.id.root_hash = point.block_root->get_hash().bits();
    td::sha256(block_boc.as_slice(), point.id.file_hash.as_slice());
    return point;
  } catch (vm::VmError& err) {
    return td::Status::Error(PSLICE() << "cell error while building a synthetic chain point: " << err.get_msg());
  } catch (vm::CellBuilder::CellWriteError&) {
    return td::Status::Error("cell overflow while building a synthetic chain point");
  }
}

td::Result<std::string> serve_state_root_proof(const ChainPoint& point) {
  try {
    vm::MerkleProofBuilder pb{point.block_root};
    block::gen::Block::Record blk;
    block::gen::BlockInfo::Record info;
    if (!(tlb::unpack_cell(pb.root(), blk) && tlb::unpack_cell(blk.info, info) &&
          block::gen::BlkPrevInfo(info.after_merge).validate_ref(info.prev_ref))) {
      return td::Status::Error("cannot unpack block header");
    }
    vm::CellSlice upd_cs{vm::NoVm(), blk.state_update};
    if (!(upd_cs.is_special() && upd_cs.prefetch_long(8) == 4 && upd_cs.size_ext() == 0x20228)) {
      return td::Status::Error("invalid Merkle update in block");
    }
    if (upd_cs.prefetch_ref(1)->get_hash(0) != point.state_root->get_hash()) {
      return td::Status::Error("the block does not commit to the given state");
    }
    TRY_RESULT(boc, pb.extract_proof_boc());
    return boc.as_slice().str();
  } catch (vm::VmError& err) {
    return td::Status::Error(PSLICE() << "cell error while building the state root proof: " << err.get_msg());
  }
}

td::Result<ro_verify::StatsReply> serve_validator_stats(const ChainPoint& point, int mode, int limit,
                                                        const td::Bits256& start_after_in) {
  if (limit <= 0) {
    return td::Status::Error("requested entry count limit must be positive");
  }
  if ((mode & ~7) != 0) {
    return td::Status::Error("unknown flags set in mode");
  }
  // The start key travels only when bit 0 is set; otherwise the walk begins at zero.
  td::Bits256 start_after = (mode & 1) ? start_after_in : td::Bits256::zero();
  ro_verify::StatsReply reply;
  TRY_RESULT_ASSIGN(reply.state_proof, serve_state_root_proof(point));
  vm::MerkleProofBuilder mpb{point.state_root};
  int count = 0;
  bool complete = false;
  bool allow_eq = (mode & 3) != 1;
  limit = std::min(limit, 1000);
  try {
    auto dict = block::get_block_create_stats_dict(mpb.root());
    if (!dict) {
      return td::Status::Error("cannot extract block create stats from mc state");
    }
    for (count = 0; count < limit; count++) {
      auto v = dict->lookup_nearest_key(start_after, true, allow_eq);
      if (v.is_null()) {
        complete = true;
        break;
      }
      if (!block::gen::t_CreatorStats.validate_csr(std::move(v))) {
        return td::Status::Error("invalid CreatorStats record");
      }
      allow_eq = false;
    }
  } catch (vm::VmError& err) {
    return td::Status::Error(PSLICE() << "error while traversing required block create stats records: "
                                      << err.get_msg());
  }
  TRY_RESULT(data_boc, mpb.extract_proof_boc());
  reply.data_proof = data_boc.as_slice().str();
  reply.mode = mode & 0xff;
  reply.id = point.id;
  reply.count = count;
  reply.complete = complete;
  return reply;
}

td::Result<ro_verify::ConfigReply> serve_config_params(const ChainPoint& point, std::vector<int> params) {
  // The low mode bits a block-production reader sends are all zero; the server adds the
  // "listed parameters" bit itself.
  const int mode = 0x10000;
  ro_verify::ConfigReply reply;
  TRY_RESULT_ASSIGN(reply.state_proof, serve_state_root_proof(point));
  vm::MerkleProofBuilder mpb{point.state_root};
  auto r_config = block::Config::extract_from_state(mpb.root(), mode);
  if (r_config.is_error()) {
    return r_config.move_as_error();
  }
  auto config = r_config.move_as_ok();
  try {
    td::HashSet<vm::CellHash> visited;
    std::sort(params.begin(), params.end());
    params.erase(std::unique(params.begin(), params.end()), params.end());
    for (int i : params) {
      visit(config->get_config_param(i), visited);
    }
  } catch (vm::VmError& err) {
    return td::Status::Error(PSLICE() << "error while traversing required configuration parameters: " << err.get_msg());
  }
  TRY_RESULT(config_boc, mpb.extract_proof_boc());
  reply.config_proof = config_boc.as_slice().str();
  reply.mode = mode & 0xffff;
  reply.id = point.id;
  return reply;
}

ro_verify::CreatorRow sample_row(td::uint64 n) {
  ro_verify::CreatorRow row;
  row.mc_blocks = ro_verify::Counters{static_cast<td::uint32>(1798000000u + n), 1000 + n * 8, (2000 + n * 8) << 20,
                                      (3000 + n * 8) << 20};
  row.shard_blocks = ro_verify::Counters{static_cast<td::uint32>(1798100000u + n), 5000 + n * 8, (6000 + n * 8) << 20,
                                         (7000 + n * 8) << 20};
  return row;
}

bool store_creator_row(vm::CellBuilder& cb, const ro_verify::CreatorRow& row) {
  return store_row(cb, row);
}

td::Bits256 key_from_hex(td::Slice hex_prefix) {
  td::Bits256 key = td::Bits256::zero();
  std::string padded = hex_prefix.str();
  CHECK(padded.size() <= 64);
  padded.resize(64, '0');
  CHECK(key.from_hex(padded) == 256);
  return key;
}

}  // namespace ro_synth
