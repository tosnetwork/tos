/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Actor-level test: when the state resolver may resolve a block whose finalization is still
// being stored, and when it has to wait for the storage.
//
// One validator node runs the production CandidateResolver, StateResolver and Db actors. The
// stand-ins are the validator manager, the private overlay, the database backend and the
// block accepter. The accepter holds every FinalizeBlock while the test tells it to, which is
// what slow block storage looks like to the resolver: the finalization stays in flight. The
// manager has a block's state only once the accepter has let that block through.
//
// Blocks are X1, X2, X3 on the genesis state, with real Merkle updates, so a state built from
// the wrong base aborts the process.
//
// Modes:
//   steady        X1 stored and resolved, X2 held: X2 and then X3 resolve with X2 still held,
//                 without asking the manager for anything. X2 has no finalized marker until it
//                 is released, blocks are stored in order, and the state the manager then has
//                 for X2 equals the one resolved ahead of it.
//   empty-run     The same with a run of empty candidates between X1 and X2.
//   cold          X1 stored but never resolved here, X2 held: X2 waits, and is then taken
//                 from the manager. This is a restarted resolver, whose cache is empty.
//   empty-cold    cold, with the run of empty candidates.
//   first-block   X1 held: it waits although the session's start state is resolved, because
//                 its predecessor is not a candidate of this session.
//   evicted       X1 was resolved, but its state has left the cache: X2 waits.
//   catch-up      X1, the session's first block, held, and X2 and X3 finalized behind it. X1,
//                 X2 and X3 are asked for and all wait. Once X1 alone is stored, all three
//                 resolve while X2 is held: one wait does not make every later block wait.
//   mc-certified  Masterchain. X2 held, X3 certified behind it: X4 on X3 is validated with X2 and
//                 X3 still not stored, because the certificate alone makes X3 final.
//   mc-uncertified  Masterchain. The same, but X3 has no certificate: X4 is not validated until
//                 it has one. A masterchain block is never validated on a parent that is not final.
//   backlog       The limit on pending finalizations is one. X2 held, X3 finalized behind it: the
//                 group is told that it is over the limit while X2 is still held, and that the
//                 backlog has cleared once the storage goes on.
//   backlog-refused  The same, with room for one finalization at a time: X3 is refused by the
//                 concurrency limit and only waits for its retry, and it counts all the same.
//   newer-start   Catch-up after a restart: the session starts from a local tip (block 2)
//                 newer than its first candidates, and X1..X3 are finalized again. X3 waits
//                 for all three.
//
// The CMake file also builds this test against resolvers with the protection removed; see
// make-ahead-of-storage-mutant.py for what each of them has to do.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "auto/tl/tos_api.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "consensus/simplex/bus.h"
#include "consensus/simplex/certificate.h"
#include "consensus/simplex/votes.h"
#include "consensus/utils.h"
#include "crypto/pq/consensus-pq-signer.h"
#include "td/actor/BusRuntime.h"
#include "td/actor/TestScheduler.h"
#include "td/actor/coro_utils.h"
#include "td/utils/port/signals.h"
#include "vm/boc.h"

#include "block-auto.h"

using namespace tos;
using namespace tos::validator;
using namespace tos::validator::consensus;

namespace {

constexpr td::uint32 SLOTS_PER_LEADER_WINDOW = 4;
constexpr size_t VALIDATORS = 4;
constexpr double STEP_TIMEOUT = 10.0;
constexpr double SETTLE = 0.5;
constexpr td::uint32 EMPTY_RUN = 40;

const CatchainSeqno CC_SEQNO = 123;

td::Bits256 fill(unsigned char byte) {
  td::Bits256 value;
  std::memset(value.data(), byte, 32);
  return value;
}

td::Ref<vm::Cell> gen_shard_state(BlockSeqno seqno) {
  return vm::CellBuilder().store_long(0xabcdabcdU, 32).store_long(seqno, 32).finalize_novm();
}

// Basechain, or masterchain in the modes that validate masterchain blocks.
ShardIdFull SHARD{basechainId, shardIdAll};
const BlockIdExt MIN_MC_BLOCK_ID{masterchainId, shardIdAll, 0, fill(0xa1), fill(0xa2)};
BlockIdExt FIRST_PARENT{basechainId, shardIdAll, 0, td::Bits256(gen_shard_state(0)->get_hash().bits()), fill(0x89)};

Ref<vm::Cell> make_ext_blk_ref(BlockIdExt block_id, LogicalTime lt) {
  vm::CellBuilder cb;
  cb.store_long_bool(lt, 64);
  cb.store_long_bool(block_id.seqno(), 32);
  cb.store_bits_bool(block_id.root_hash);
  cb.store_bits_bool(block_id.file_hash);
  return cb.finalize_novm();
}

void emit(const std::string& line) {
  std::printf("%s\n", line.c_str());
  std::fflush(stdout);
}

[[noreturn]] void finish(int code, const std::string& line) {
  emit(line);
  std::fflush(stderr);
  std::_Exit(code);
}

std::string id_str(const CandidateId& id) {
  return PSTRING() << "{slot=" << id.slot << ", hash=" << id.hash.to_hex().substr(0, 16) << "}";
}

std::string mode;

// ===== What the test observes and controls =====

struct Storage {
  std::mutex mutex;
  bool hold = false;
  std::vector<td::actor::StartedTask<td::Unit>::ExternalPromise> held;
  // In the order the accepter let them through.
  std::vector<BlockIdExt> stored;
  std::vector<BlockIdExt> manager_requests;
  // Every FinalizationBacklog event, in order: over the limit or not, and how many are pending.
  std::vector<std::pair<bool, size_t>> backlog_events;
  // A block this node had before the session started.
  std::optional<BlockIdExt> local_tip;
};

Storage storage;

void hold_storage() {
  std::scoped_lock lock(storage.mutex);
  storage.hold = true;
}

// Lets the oldest held block through; later ones are still held.
void release_one_block() {
  std::optional<td::actor::StartedTask<td::Unit>::ExternalPromise> oldest;
  {
    std::scoped_lock lock(storage.mutex);
    CHECK(!storage.held.empty());
    oldest = std::move(storage.held.front());
    storage.held.erase(storage.held.begin());
  }
  oldest->set_value(td::Unit{});
}

void release_storage() {
  std::vector<td::actor::StartedTask<td::Unit>::ExternalPromise> held;
  {
    std::scoped_lock lock(storage.mutex);
    storage.hold = false;
    held = std::move(storage.held);
    storage.held.clear();
  }
  for (auto& promise : held) {
    promise.set_value(td::Unit{});
  }
}

size_t held_blocks() {
  std::scoped_lock lock(storage.mutex);
  return storage.held.size();
}

std::vector<BlockIdExt> stored_blocks() {
  std::scoped_lock lock(storage.mutex);
  return storage.stored;
}

std::vector<std::pair<bool, size_t>> backlog_events() {
  std::scoped_lock lock(storage.mutex);
  return storage.backlog_events;
}

size_t manager_requests() {
  std::scoped_lock lock(storage.mutex);
  return storage.manager_requests.size();
}

bool manager_asked_for(const BlockIdExt& id) {
  std::scoped_lock lock(storage.mutex);
  return std::find(storage.manager_requests.begin(), storage.manager_requests.end(), id) !=
         storage.manager_requests.end();
}

// Stands in for the private overlay: no candidate is ever fetched from a peer.
class OverlayStub : public td::actor::SpawnsWith<simplex::Bus>, public td::actor::ConnectsTo<simplex::Bus> {
 public:
  TOS_RUNTIME_DEFINE_EVENT_HANDLER();

  template <>
  void handle(simplex::BusHandle, std::shared_ptr<const StopRequested>) {
    stop();
  }

  template <>
  void handle(simplex::BusHandle, std::shared_ptr<const OutgoingProtocolMessage>) {
  }

  template <>
  void handle(simplex::BusHandle, std::shared_ptr<const FinalizationBacklog> event) {
    std::scoped_lock lock(storage.mutex);
    storage.backlog_events.emplace_back(event->over_limit, event->pending);
  }

  template <>
  td::actor::Task<ProtocolMessage> process(simplex::BusHandle, std::shared_ptr<OutgoingOverlayRequest>) {
    co_return ProtocolMessage{create_serialize_tl_object<tos_api::consensus_requestError>()};
  }
};

// Stands in for the block accepter and the storage behind it.
class SlowAccepter : public td::actor::SpawnsWith<simplex::Bus>, public td::actor::ConnectsTo<simplex::Bus> {
 public:
  TOS_RUNTIME_DEFINE_EVENT_HANDLER();

  template <>
  void handle(simplex::BusHandle, std::shared_ptr<const StopRequested>) {
    stop();
  }

  template <>
  td::actor::Task<> process(simplex::BusHandle, std::shared_ptr<FinalizeBlock> event) {
    std::optional<td::actor::StartedTask<td::Unit>> wait;
    {
      std::scoped_lock lock(storage.mutex);
      if (storage.hold) {
        auto [task, promise] = td::actor::StartedTask<td::Unit>::make_bridge();
        storage.held.push_back(std::move(promise));
        wait = std::move(task);
      }
    }
    if (wait.has_value()) {
      emit(PSTRING() << "STORAGE_HELD " << id_str(event->candidate->id));
      co_await std::move(*wait);
    }
    std::scoped_lock lock(storage.mutex);
    storage.stored.push_back(event->candidate->block_id());
    co_return td::Unit{};
  }
};

class MemoryDb : public consensus::Db {
 public:
  std::optional<td::BufferSlice> get(td::Slice key) const override {
    std::scoped_lock lock(mutex_);
    auto it = map_.find(td::BufferSlice{key});
    if (it == map_.end()) {
      return std::nullopt;
    }
    return it->second.clone();
  }

  std::vector<std::pair<td::BufferSlice, td::BufferSlice>> get_by_prefix(td::uint32 prefix) const override {
    std::scoped_lock lock(mutex_);
    std::vector<std::pair<td::BufferSlice, td::BufferSlice>> result;
    td::BufferSlice begin{(const char*)&prefix, 4};
    td::uint32 next_prefix = prefix + 1;
    td::BufferSlice end{(const char*)&next_prefix, 4};
    for (auto it = map_.lower_bound(begin); it != map_.end() && it->first < end; ++it) {
      result.emplace_back(it->first.clone(), it->second.clone());
    }
    return result;
  }

  td::actor::Task<std::optional<td::BufferSlice>> get_latest(td::BufferSlice key) const override {
    co_return get(key.as_slice());
  }

  td::actor::Task<> set(td::BufferSlice key, td::BufferSlice value) override {
    std::scoped_lock lock(mutex_);
    map_[std::move(key)] = std::move(value);
    co_return td::Unit{};
  }

  td::actor::Task<> close() override {
    co_return td::Unit{};
  }

 private:
  mutable std::mutex mutex_;
  std::map<td::BufferSlice, td::BufferSlice> map_;
};

BlockCandidate make_block(BlockSeqno seqno, const BlockIdExt& prev) {
  BlockSeqno prev_seqno = seqno - 1;
  double gen_utime = 1'700'000'000.0 + seqno;

  block::gen::BlockInfo::Record info;
  info.version = 0;
  info.not_master = !SHARD.is_masterchain();
  info.after_merge = info.before_split = info.after_split = false;
  info.want_split = info.want_merge = false;
  info.key_block = info.vert_seqno_incr = false;
  info.flags = 0;
  info.seq_no = seqno;
  info.vert_seq_no = 0;
  vm::CellBuilder cb;
  block::ShardId{SHARD}.serialize(cb);
  info.shard = cb.as_cellslice_ref();
  info.gen_utime = (UnixTime)gen_utime;
  info.start_lt = (LogicalTime)seqno * 1000;
  info.end_lt = (LogicalTime)seqno * 1000 + 1;
  info.gen_validator_list_hash_short = 0;
  info.gen_catchain_seqno = CC_SEQNO;
  info.min_ref_mc_seqno = MIN_MC_BLOCK_ID.seqno();
  info.prev_key_block_seqno = MIN_MC_BLOCK_ID.seqno();
  if (!SHARD.is_masterchain()) {
    info.master_ref = make_ext_blk_ref(MIN_MC_BLOCK_ID, 0);
  }
  info.prev_ref = make_ext_blk_ref(prev, (LogicalTime)prev_seqno * 1000 + 1);
  td::Ref<vm::Cell> block_info;
  CHECK(block::gen::pack_cell(block_info, info));

  td::Ref<vm::Cell> value_flow = vm::CellBuilder{}.finalize_novm();
  td::Ref<vm::Cell> merkle_update =
      vm::CellBuilder::create_merkle_update(gen_shard_state(prev_seqno), gen_shard_state(seqno));
  td::Ref<vm::Cell> block_extra = vm::CellBuilder{}.store_long(seqno, 32).finalize_novm();
  td::Ref<vm::Cell> block_root = vm::CellBuilder{}
                                     .store_long(0x11ef55aa, 32)
                                     .store_long(-111, 32)
                                     .store_ref(block_info)
                                     .store_ref(value_flow)
                                     .store_ref(merkle_update)
                                     .store_ref(block_extra)
                                     .finalize_novm();
  td::BufferSlice data = vm::std_boc_serialize(block_root, 31).move_as_ok();

  // consensus_extra_data#638eb292 flags:# gen_utime_ms:uint64 = ConsensusExtraData;
  auto extra = vm::CellBuilder{}
                   .store_long(0x638eb292, 32)
                   .store_long(0, 32)
                   .store_long((td::uint64)(gen_utime * 1000.0), 64)
                   .finalize_novm();
  td::BufferSlice collated_data = vm::std_boc_serialize_multi({extra}, 2).move_as_ok();

  return BlockCandidate(ValidatorId{fill(0x99)},
                        BlockIdExt(BlockId(SHARD, seqno), block_root->get_hash().bits(), td::sha256_bits256(data)),
                        td::sha256_bits256(collated_data), data.clone(), collated_data.clone());
}

// The blocks the test made, by ID, so the manager can answer for the ones that were stored.
std::map<BlockIdExt, td::Ref<BlockData>> known_blocks;

// The validator manager: has the genesis state, and each block once it was stored.
class StorageManager : public ManagerFacade {
 public:
  td::actor::Task<GeneratedCandidate> collate_block(CollateParams, td::CancellationToken) override {
    co_return td::Status::Error("this node does not collate");
  }

  // Stands in for the validation itself, but not for its input: the exact parent has to be passed
  // with its state. Without the state the real validation would ask the manager for it, and so wait
  // for the storage after all.
  td::actor::Task<ValidateCandidateResult> validate_block_candidate(BlockCandidate candidate, ValidateParams params,
                                                                    td::Timestamp) override {
    auto parent = known_blocks.find(params.prev.size() == 1 ? params.prev[0] : BlockIdExt{});
    if (parent == known_blocks.end() || parent->first.seqno() + 1 != candidate.id.seqno()) {
      co_return td::Status::Error("the validation was not given the exact parent");
    }
    if (params.prev_block_state_roots.size() != 1 || params.prev_block_state_roots[0].is_null() ||
        params.prev_block_state_roots[0]->get_hash() != gen_shard_state(parent->first.seqno())->get_hash()) {
      co_return td::Status::Error("the validation was not given the state of the parent");
    }
    co_return CandidateAccept{};
  }

  td::actor::Task<> accept_block(BlockIdExt, td::Ref<BlockData>, size_t, td::Ref<block::BlockSignatureSet>,
                                 ValidatorSessionId, int, bool, bool) override {
    co_return td::Unit{};
  }

  td::actor::Task<td::Ref<vm::Cell>> wait_block_state_root(BlockIdExt block_id, td::Timestamp,
                                                           std::optional<CandidateId>) override {
    if (!available(block_id)) {
      co_return td::Status::Error(ErrorCode::notready, "the block is not stored");
    }
    co_return gen_shard_state(block_id.seqno());
  }

  td::actor::Task<td::Ref<BlockData>> wait_block_data(BlockIdExt block_id, td::Timestamp) override {
    if (!available(block_id)) {
      co_return td::Status::Error(ErrorCode::notready, "the block is not stored");
    }
    co_return known_blocks.at(block_id);
  }

 private:
  static bool available(const BlockIdExt& id) {
    std::scoped_lock lock(storage.mutex);
    storage.manager_requests.push_back(id);
    return id == FIRST_PARENT || id == storage.local_tip ||
           std::find(storage.stored.begin(), storage.stored.end(), id) != storage.stored.end();
  }
};

class Driver : public td::actor::Actor {
 public:
  td::actor::Task<> run() {
    auto result = co_await run_inner().wrap();
    if (result.is_error()) {
      finish(1, "HARNESS_FAILED: " + result.error().to_string());
    }
    co_return td::Unit{};
  }

 private:
  std::vector<std::shared_ptr<const tos::pq::ValidatorPQKeyStore>> signers_;
  td::actor::Runtime runtime_;
  td::actor::ActorOwn<StorageManager> manager_;
  simplex::BusHandle bus_;
  MemoryDb* db_ = nullptr;
  std::shared_ptr<simplex::Bus> bus_ptr_;
  size_t target_ = 1;

  td::BufferSlice sign(size_t signer, td::Slice inner) const {
    auto envelope =
        create_serialize_tl_object<tos_api::consensus_dataToSign>(bus_ptr_->session_id, td::BufferSlice(inner));
    auto signature =
        signers_.at(signer)->sign_consensus(std::string_view(envelope.as_slice().data(), envelope.as_slice().size()));
    CHECK(signature.has_value());
    return td::BufferSlice(signature->signature);
  }

  // A certificate for `vote` signed by the three validators other than the node under test.
  template <typename Vote>
  td::Ref<simplex::Certificate<Vote>> make_cert(Vote vote) {
    auto inner = serialize_tl_object(vote.to_tl(), true);
    std::vector<simplex::tl::VoteSignatureRef> signatures;
    for (size_t i = 0; i < VALIDATORS; ++i) {
      if (i != target_) {
        signatures.push_back(
            create_tl_object<simplex::tl::voteSignature>(static_cast<td::int32>(i), sign(i, inner.as_slice())));
      }
    }
    auto set = create_tl_object<simplex::tl::voteSignatureSet>(std::move(signatures));
    auto cert = simplex::Certificate<Vote>::from_tl(std::move(*set), vote, *bus_ptr_);
    CHECK(cert.is_ok());
    return cert.move_as_ok();
  }

  CandidateRef make_full(const BlockCandidate& block, ParentId parent, td::uint32 slot) {
    auto id = CandidateHashData::create_full(block, parent).build_id_with(slot);
    auto leader = bus_ptr_->collator_schedule->expected_collator_for(slot);
    auto signature = sign(leader.value(), serialize_tl_object(id.to_tl(), true).as_slice());
    return td::make_ref<Candidate>(id, parent, leader, block.clone(), std::move(signature));
  }

  CandidateRef make_empty(const BlockIdExt& reference, CandidateId parent, td::uint32 slot) {
    auto id = CandidateHashData::create_empty(reference, parent).build_id_with(slot);
    auto leader = bus_ptr_->collator_schedule->expected_collator_for(slot);
    auto signature = sign(leader.value(), serialize_tl_object(id.to_tl(), true).as_slice());
    return td::make_ref<Candidate>(id, parent, leader, reference, std::move(signature));
  }

  // Stores a candidate and its notarization, without which the resolver does not find it.
  td::actor::Task<> add(CandidateRef candidate) {
    co_await bus_.publish<simplex::StoreCandidate>(candidate);
    bus_.publish<simplex::NotarizationObserved>(candidate->id, make_cert(simplex::NotarizeVote{candidate->id}));
    co_return td::Unit{};
  }

  void finalize(const CandidateRef& candidate) {
    bus_.publish<simplex::FinalizationObserved>(candidate->id, make_cert(simplex::FinalizeVote{candidate->id}));
  }

  template <typename F>
  td::actor::Task<bool> wait_until(F condition, double timeout = STEP_TIMEOUT) {
    auto deadline = td::Timestamp::in(timeout);
    while (!condition()) {
      if (deadline.is_in_past()) {
        co_return false;
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
    }
    co_return true;
  }

  td::actor::Task<> settle(double seconds = SETTLE) {
    co_await td::actor::coro_sleep(td::Timestamp::in(seconds));
    co_return td::Unit{};
  }

  void start_node(td::Ref<ChainState> start) {
    std::vector<PeerValidator> validators;
    ValidatorWeight total_weight = 0;
    for (size_t i = 0; i < VALIDATORS; ++i) {
      // Deliberately public fixture seeds, never operational key material.
      auto store = tos::pq::ValidatorPQKeyStore::from_seed(std::string(32, static_cast<char>(0x60 + i)));
      CHECK(store.has_value());
      signers_.push_back(std::make_shared<const tos::pq::ValidatorPQKeyStore>(std::move(*store)));
      auto adnl = adnl::AdnlNodeIdShort{fill(static_cast<unsigned char>(0x90 + i))};
      validators.push_back(PeerValidator{.validator_id = ValidatorId{fill(static_cast<unsigned char>(0x70 + i))},
                                         .idx = PeerValidatorId{i},
                                         .consensus_key = signers_.back()->consensus_key(),
                                         .transport_key_id = adnl.pubkey_hash(),
                                         .adnl_id = adnl,
                                         .weight = 1});
      total_weight += 1;
    }

    runtime_.register_actor<OverlayStub>("PrivateOverlay");
    runtime_.register_actor<SlowAccepter>("SlowAccepter");
    BlockValidator::register_in(runtime_);
    simplex::CandidateResolver::register_in(runtime_);
    simplex::StateResolver::register_in(runtime_);
    simplex::Db::register_in(runtime_);
    simplex::DefaultCollatorSchedule::provide_for(runtime_);

    manager_ = td::actor::create_actor<StorageManager>("StorageManager");
    auto bus = std::make_shared<simplex::Bus>();
    bus->shard = SHARD;
    bus->manager = manager_.get();
    bus->validator_set = validators;
    std::set<adnl::AdnlNodeIdShort> current_relays;
    for (const auto& validator : validators) {
      bus->all_validators.push_back(validator.adnl_id);
      current_relays.insert(validator.adnl_id);
    }
    bus->all_current_validators = std::move(current_relays);
    bus->total_weight = total_weight;
    bus->config = NewConsensusConfig{
        .max_block_size = 1 << 20,
        .max_collated_data_size = 1 << 20,
        .protocol_version = 2,
        .slots_per_leader_window = SLOTS_PER_LEADER_WINDOW,
    };
    bus->config.noncritical_params.first_block_timeout = std::chrono::milliseconds(600'000);
    bus->config.noncritical_params.standstill_timeout = std::chrono::milliseconds(600'000);
    bus->session_id = fill(0x42);
    bus->cc_seqno = CC_SEQNO;
    bus->validator_set_hash = 0;
    auto db = std::make_unique<MemoryDb>();
    db_ = db.get();
    bus->db = std::move(db);
    bus->pq_signer = signers_.at(target_);
    bus->local_id = validators.at(target_);
    bus->local_adnl_id = validators.at(target_).adnl_id;

    bus_ptr_ = bus;

    bus_ = runtime_.start(std::static_pointer_cast<simplex::Bus>(bus), "target");
    bus_.publish<Start>(std::move(start));
  }

  using Counters = simplex::QueryFinalizationState::Result;

  td::actor::Task<Counters> counters() {
    co_return co_await bus_.publish<simplex::QueryFinalizationState>(td::uint32{0});
  }

  // Everything the resolver has started has ended.
  td::actor::Task<> wait_finalized(size_t count) {
    auto deadline = td::Timestamp::in(STEP_TIMEOUT);
    while (stored_blocks().size() < count) {
      if (deadline.is_in_past()) {
        finish(1, PSTRING() << "PRECONDITION_FAILED: " << stored_blocks().size() << " blocks stored, " << count
                            << " expected");
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
    }
    while (true) {
      auto now = co_await counters();
      if (now.finalizations_started == now.finalizations_settled) {
        co_return td::Unit{};
      }
      if (deadline.is_in_past()) {
        finish(1, "PRECONDITION_FAILED: a finalization never settled");
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
    }
  }

  bool marked_finalized(const CandidateId& id) const {
    auto key = create_serialize_tl_object<tos_api::consensus_simplex_db_key_finalizedBlock>(id.to_tl());
    return db_->get(key.as_slice()).has_value();
  }

  static void check_state(const simplex::ResolveState::Result& resolved, const BlockCandidate& block) {
    auto roots = resolved.state->state();
    auto expected = gen_shard_state(block.id.seqno());
    if (roots.size() != 1 || roots[0]->get_hash() != expected->get_hash() ||
        resolved.state->block_ids() != std::vector<BlockIdExt>{block.id}) {
      finish(2, PSTRING() << "FAILED: wrong state resolved for block " << block.id.to_str());
    }
  }

  using Resolution = td::actor::StartedTask<simplex::ResolveState::Result>;

  // The candidate must resolve while the storage is held, and without the manager.
  td::actor::Task<simplex::ResolveState::Result> must_not_wait(const CandidateRef& candidate) {
    const size_t requests = manager_requests();
    const auto before = co_await counters();
    auto resolution = bus_.publish<simplex::ResolveState>(ParentId{candidate->id}).start();
    if (!co_await wait_until([&] { return resolution.await_ready(); })) {
      finish(3, PSTRING() << "FAILED: " << id_str(candidate->id) << " waited for the storage");
    }
    auto resolved = co_await std::move(resolution);
    check_state(resolved, std::get<BlockCandidate>(candidate->block));
    if (held_blocks() == 0) {
      finish(1, "PRECONDITION_FAILED: nothing was held while the state was resolved");
    }
    if (manager_requests() != requests) {
      finish(3, PSTRING() << "FAILED: " << id_str(candidate->id) << " was resolved from a manager base");
    }
    const auto after = co_await counters();
    emit(PSTRING() << "RESOLVED_AHEAD " << id_str(candidate->id)
                   << " count=" << after.states_resolved_ahead_of_storage - before.states_resolved_ahead_of_storage);
    co_return resolved;
  }

  // The candidate must wait for the storage, then resolve from what the manager stored.
  td::actor::Task<> must_wait(const CandidateRef& candidate) {
    const auto before = co_await counters();
    auto resolution = bus_.publish<simplex::ResolveState>(ParentId{candidate->id}).start();
    co_await settle();
    if (resolution.await_ready()) {
      auto resolved = co_await std::move(resolution);
      check_state(resolved, std::get<BlockCandidate>(candidate->block));
      finish(4, PSTRING() << "FAILED: " << id_str(candidate->id)
                          << " did not wait for the storage; the state it resolved is correct");
    }
    const auto waiting = co_await counters();
    if (waiting.inflight_waiters != before.inflight_waiters + 1) {
      finish(1, "PRECONDITION_FAILED: the resolution is not waiting on the finalization in flight");
    }
    if (waiting.states_resolved_ahead_of_storage != before.states_resolved_ahead_of_storage) {
      finish(4, "FAILED: a waiting resolution was counted as resolved ahead of the storage");
    }
    if (manager_asked_for(candidate->block_id())) {
      finish(4, "FAILED: the manager was asked for a block that is still being stored");
    }
    release_storage();
    if (!co_await wait_until([&] { return resolution.await_ready(); })) {
      finish(4, "FAILED: the resolution did not end after the storage did");
    }
    auto resolved = co_await std::move(resolution);
    check_state(resolved, std::get<BlockCandidate>(candidate->block));
    if (!manager_asked_for(candidate->block_id())) {
      finish(4, "FAILED: the stored block was not taken from the manager");
    }
    emit(PSTRING() << "WAITED " << id_str(candidate->id));
    co_return td::Unit{};
  }

  // The finalization of `candidate` has reached the storage and is held there.
  td::actor::Task<> finalize_held(const CandidateRef& candidate) {
    finalize(candidate);
    if (!co_await wait_until([] { return held_blocks() == 1; })) {
      finish(1, "PRECONDITION_FAILED: the finalization never reached the storage");
    }
    co_return td::Unit{};
  }

  td::actor::Task<> run_inner() {
    std::vector<BlockCandidate> blocks;
    BlockIdExt prev = FIRST_PARENT;
    for (BlockSeqno seqno = 1; seqno <= 4; ++seqno) {
      blocks.push_back(make_block(seqno, prev));
      prev = blocks.back().id;
      known_blocks[prev] = create_block(prev, blocks.back().data.clone()).move_as_ok();
    }
    if (mode == "newer-start") {
      {
        std::scoped_lock lock(storage.mutex);
        storage.local_tip = blocks[1].id;
      }
      start_node(td::make_ref<ChainState>(ChainState::NormalTip{known_blocks.at(blocks[1].id), gen_shard_state(2)},
                                          MIN_MC_BLOCK_ID));
    } else {
      start_node(td::make_ref<ChainState>(ChainState::ZerostateTip{FIRST_PARENT, gen_shard_state(0)}, MIN_MC_BLOCK_ID));
    }

    td::uint32 slot = 0;
    auto X1 = make_full(blocks[0], std::nullopt, slot++);
    co_await add(X1);
    CandidateId parent = X1->id;
    if (mode == "empty-run" || mode == "empty-cold") {
      for (td::uint32 i = 0; i < EMPTY_RUN; ++i) {
        auto empty = make_empty(X1->block_id(), parent, slot++);
        co_await add(empty);
        parent = empty->id;
      }
    }
    auto X2 = make_full(blocks[1], parent, slot++);
    auto X3 = make_full(blocks[2], X2->id, slot++);
    co_await add(X2);
    co_await add(X3);

    if (mode == "first-block") {
      auto start = co_await bus_.publish<simplex::ResolveState>(ParentId{});
      CHECK(start.state->state().at(0)->get_hash() == gen_shard_state(0)->get_hash());
      hold_storage();
      co_await finalize_held(X1);
      co_await must_wait(X1);
      finish(0, "OK first-block");
    }
    if (mode == "catch-up") {
      hold_storage();
      co_await finalize_held(X1);
      finalize(X2);
      finalize(X3);
      std::vector<Resolution> resolutions;
      for (const auto& candidate : {X1, X2, X3}) {
        resolutions.push_back(bus_.publish<simplex::ResolveState>(ParentId{candidate->id}).start());
        co_await settle();
      }
      for (auto& resolution : resolutions) {
        if (resolution.await_ready()) {
          finish(4, "FAILED: a block resolved before the first block of the session was stored");
        }
      }
      release_one_block();
      if (!co_await wait_until([&] {
            return std::all_of(resolutions.begin(), resolutions.end(), [](auto& r) { return r.await_ready(); });
          })) {
        finish(3, "FAILED: a later block waited for its own storage behind the first one");
      }
      for (size_t i = 0; i < resolutions.size(); ++i) {
        check_state(co_await std::move(resolutions[i]), blocks[i]);
      }
      if (held_blocks() != 1 || stored_blocks() != std::vector<BlockIdExt>{blocks[0].id} ||
          manager_asked_for(blocks[1].id) || manager_asked_for(blocks[2].id)) {
        finish(3, "FAILED: the later blocks were not resolved ahead of the storage");
      }
      release_storage();
      co_await wait_finalized(3);
      finish(0, "OK catch-up");
    }
    if (mode == "newer-start") {
      hold_storage();
      // Finalizing X3 finalizes its ancestors first: all three are in flight, X1 in storage.
      co_await finalize_held(X3);
      co_await must_wait(X3);
      co_await wait_finalized(3);
      finish(0, "OK newer-start");
    }

    finalize(X1);
    co_await wait_finalized(1);
    if (mode == "cold" || mode == "empty-cold") {
      hold_storage();
      co_await finalize_held(X2);
      co_await must_wait(X2);
      finish(0, "OK " + mode);
    }

    // What validating X2 does first: resolve the state of its parent.
    co_await bus_.publish<simplex::ResolveState>(ParentId{parent});
    if (mode == "evicted") {
      // The cache holds one state; resolving another drops X1's.
      co_await bus_.publish<simplex::ResolveState>(ParentId{});
      hold_storage();
      co_await finalize_held(X2);
      co_await must_wait(X2);
      finish(0, "OK evicted");
    }

    if (mode == "backlog" || mode == "backlog-refused") {
      using Events = std::vector<std::pair<bool, size_t>>;
      hold_storage();
      co_await finalize_held(X2);
      co_await settle();
      if (!backlog_events().empty()) {
        finish(7, "FAILED: one pending finalization was reported as over a limit of one");
      }
      finalize(X3);
      co_await settle();
      auto stuck = co_await counters();
      if (held_blocks() != 1 || stored_blocks().size() != 1 ||
          (stuck.finalization_retries_at_admission > 0) != (mode == "backlog-refused")) {
        finish(1, "PRECONDITION_FAILED: X3 is not pending behind the held X2 in the way this mode needs");
      }
      if (backlog_events() != Events{{true, 2}} || !stuck.backlog_over_limit) {
        finish(7, "FAILED: the backlog went over the limit unreported while the storage was stuck");
      }
      release_storage();
      co_await wait_finalized(3);
      auto drained = co_await counters();
      if (backlog_events() != Events{{true, 2}, {false, 1}} || drained.backlog_over_limit ||
          drained.pending_finalizations != 0) {
        finish(7, "FAILED: the backlog did not clear once the storage went on");
      }
      finish(0, "OK " + mode);
    }

    if (mode == "mc-certified" || mode == "mc-uncertified") {
      const bool certified = mode == "mc-certified";
      auto X4 = make_full(blocks[3], X3->id, slot++);
      hold_storage();
      co_await finalize_held(X2);
      co_await must_not_wait(X2);
      auto parent_state = co_await must_not_wait(X3);
      if (certified) {
        finalize(X3);
      }
      auto validation = bus_.publish<ValidationRequest>(parent_state.state, X4).start();
      if (certified) {
        if (!co_await wait_until([&] { return validation.await_ready(); })) {
          finish(6, "FAILED: a masterchain block waited for the storage of a block before its parent");
        }
      } else {
        co_await settle();
        if (validation.await_ready()) {
          finish(6, "FAILED: a masterchain block was validated on a parent that is not final");
        }
        finalize(X3);
        if (!co_await wait_until([&] { return validation.await_ready(); })) {
          finish(6, "FAILED: the parent's certificate did not start the validation");
        }
      }
      auto verdict = co_await std::move(validation);
      if (!verdict.has<CandidateAccept>()) {
        finish(6, "FAILED: the masterchain block was not accepted");
      }
      if (held_blocks() != 1 || stored_blocks().size() != 1) {
        finish(1, "PRECONDITION_FAILED: X2 or X3 was stored before X4 was validated");
      }
      release_storage();
      co_await wait_finalized(3);
      finish(0, "OK " + mode);
    }

    CHECK(mode == "steady" || mode == "empty-run");
    hold_storage();
    co_await finalize_held(X2);
    auto ahead = co_await must_not_wait(X2);
    if ((co_await counters()).states_resolved_ahead_of_storage != 1) {
      finish(3, "FAILED: X2 was not counted as resolved ahead of the storage");
    }
    co_await must_not_wait(X3);
    // Validation went ahead; the storage did not.
    if (stored_blocks().size() != 1 || marked_finalized(X2->id)) {
      finish(5, "FAILED: X2 was reported stored while its storage was held");
    }
    finalize(X3);
    co_await settle();
    if (held_blocks() != 1 || marked_finalized(X3->id)) {
      finish(5, "FAILED: X3 did not wait for X2 to be stored");
    }
    release_storage();
    co_await wait_finalized(3);
    if (stored_blocks() != std::vector<BlockIdExt>{blocks[0].id, blocks[1].id, blocks[2].id}) {
      finish(5, "FAILED: the blocks were not stored once each, in order");
    }
    if (!marked_finalized(X2->id) || !marked_finalized(X3->id)) {
      finish(5, "FAILED: a stored block has no finalized marker");
    }
    auto stored = co_await ChainState::from_manager(manager_.get(), SHARD, {X2->block_id()}, MIN_MC_BLOCK_ID);
    if (stored->state().at(0)->get_hash() != ahead.state->state().at(0)->get_hash() ||
        stored->block_ids() != ahead.state->block_ids() ||
        stored->min_mc_block_id() != ahead.state->min_mc_block_id()) {
      finish(2, "FAILED: the state resolved ahead of the storage is not the stored one");
    }
    finish(0, "OK " + mode);
  }
};

}  // namespace

int main(int argc, char** argv) {
  td::Time::allow_freezes();  // before the first clock read
  SET_VERBOSITY_LEVEL(verbosity_WARNING);
  td::set_default_failure_signal_handler().ensure();
  const std::set<std::string> modes{"steady",          "empty-run",  "cold",         "empty-cold",     "first-block",
                                    "evicted",         "catch-up",   "mc-certified", "mc-uncertified", "backlog",
                                    "backlog-refused", "newer-start"};
  if (argc != 2 || !modes.contains(argv[1])) {
    std::fprintf(stderr,
                 "usage: %s steady|empty-run|cold|empty-cold|first-block|evicted|catch-up|"
                 "mc-certified|mc-uncertified|backlog|backlog-refused|newer-start\n",
                 argv[0]);
    return 2;
  }
  mode = argv[1];
  if (mode.starts_with("mc-")) {
    SHARD = ShardIdFull{masterchainId};
    FIRST_PARENT.id.workchain = masterchainId;
  }
  if (mode == "evicted") {
    CHECK(setenv("TOS_SIMPLEX_STATE_CACHE_MAX_ENTRIES", "1", 1) == 0);
  }
  if (mode.starts_with("backlog")) {
    CHECK(setenv("TOS_SIMPLEX_PENDING_FINALIZATIONS_MAX", "1", 1) == 0);
  }
  if (mode == "backlog-refused") {
    CHECK(setenv("TOS_SIMPLEX_FINALIZED_INFLIGHT_MAX", "1", 1) == 0);
  }
  td::actor::ActorOwn<Driver> driver;
  // One thread and virtual time: when nothing is runnable, time jumps to the next alarm, so
  // every wait in the driver ends only after all the work it allowed has run.
  td::actor::TestScheduler scheduler;
  scheduler.begin_sync();
  scheduler.step([&] {
    driver = td::actor::create_actor<Driver>("driver");
    td::actor::ask(driver, &Driver::run).detach();
  });
  scheduler.run_until_no_alarm();
  std::fprintf(stderr, "the driver is stuck with no work and no alarm pending\n");
  return 1;
}
