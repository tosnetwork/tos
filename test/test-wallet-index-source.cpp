/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-or-later */
// The standalone wallet index's source pipeline: request hand-off, the shared
// request limit and prefetch budget, ordering, errors, reset and shutdown,
// and the replay loop's readiness, all against a fixture source served
// through the production inbox, replies and prefetcher.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <map>
#include <mutex>
#include <random>
#include <thread>
#include <vector>

#include "common/errorcode.h"
#include "services/index-prefetch.h"
#include "services/index-reader.h"
#include "services/index-replay-loop.h"
#include "services/index-verify.h"
#include "services/service-common.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/path.h"
#include "td/utils/port/thread.h"
#include "td/utils/tests.h"
#include "validator-engine/wallet-index-snapshot.h"
#include "validator/db/package.hpp"
#include "validator/fabric.h"
#include "vm/boc.h"
#include "vm/cells/DataCell.h"

#include "wallet-index-chain-fixture.h"

namespace {
using namespace tos;
using namespace tos::services;
using Clock = std::chrono::steady_clock;

// Assert success, logging the error otherwise.
#define ASSERT_OK(result)                                \
  do {                                                   \
    if ((result).is_error()) {                           \
      LOG(ERROR) << #result << ": " << (result).error(); \
    }                                                    \
    ASSERT_TRUE((result).is_ok());                       \
  } while (0)

// Wait for `done`, at most `limit`; false when it did not happen in time.
template <class F>
bool eventually(F done, std::chrono::milliseconds limit = std::chrono::seconds(10)) {
  auto deadline = Clock::now() + limit;
  while (!done()) {
    if (Clock::now() >= deadline)
      return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return true;
}

// Runs a scheduler with the inbox actor on its own thread. `poll_timeout`
// is how long the scheduler sleeps when nothing wakes it.
class SchedulerThread {
 public:
  SchedulerThread(std::shared_ptr<SourceCore> core, double poll_timeout) : core_(std::move(core)) {
    thread_ = td::thread([this, poll_timeout] {
      td::actor::Scheduler scheduler({1});
      td::actor::ActorOwn<SourceInbox> inbox;
      scheduler.run_in_context([&] { inbox = SourceInbox::create(core_); });
      while (!quit_.load())
        scheduler.run(poll_timeout);
      scheduler.run_in_context([&] { inbox.reset(); });
      scheduler.run_in_context([] { td::actor::SchedulerContext::get().stop(); });
      while (scheduler.run(0.01)) {
      }
    });
  }
  ~SchedulerThread() {
    quit_ = true;
    thread_.join();
  }

 private:
  std::shared_ptr<SourceCore> core_;
  std::atomic<bool> quit_{false};
  td::thread thread_;
};

// A masterchain block of the fixture: only its identity matters, so its root
// is one cell naming its seqno, or that cell with a payload hanging off it.
td::Ref<vm::Cell> master_root(uint32_t seqno, td::Ref<vm::Cell> payload = {}) {
  vm::CellBuilder cb;
  cb.store_long(0x6d617374, 32);
  cb.store_long(seqno, 32);
  if (payload.not_null())
    cb.store_ref(payload);
  return cb.finalize();
}

BlockIdExt block_id_of(int workchain, uint32_t seqno, const td::Ref<vm::Cell>& root, const td::BufferSlice& boc) {
  td::Bits256 file_hash;
  td::sha256(boc.as_slice(), file_hash.as_slice());
  if (workchain == masterchainId)
    return BlockIdExt{masterchainId, shardIdAll, seqno, root->get_hash().bits(), file_hash};
  return BlockIdExt{workchain, shardIdAll, seqno, root->get_hash().bits(), file_hash};
}

// The identity of the plain fixture masterchain block `seqno`.
BlockIdExt master_id(uint32_t seqno) {
  auto root = master_root(seqno);
  return block_id_of(masterchainId, seqno, root, vm::std_boc_serialize(root, 31).move_as_ok());
}

// A payload of about `bytes` bytes hanging off a block root, so the block's
// serialized size can be chosen.
td::Ref<vm::Cell> payload(size_t bytes, uint32_t salt) {
  std::vector<td::Ref<vm::Cell>> level;
  for (size_t i = 0; i < std::max<size_t>(1, bytes / 128); ++i) {
    vm::CellBuilder cb;
    std::string data(120, static_cast<char>((i + salt) & 0xff));
    cb.store_bytes(data);
    cb.store_long(static_cast<long long>(i), 32);
    level.push_back(cb.finalize());
  }
  // Four children per cell keeps the tree shallow.
  while (level.size() > 1) {
    std::vector<td::Ref<vm::Cell>> up;
    for (size_t i = 0; i < level.size(); i += 4) {
      vm::CellBuilder cb;
      for (size_t j = i; j < std::min(level.size(), i + 4); ++j)
        cb.store_ref(level[j]);
      up.push_back(cb.finalize());
    }
    level = std::move(up);
  }
  return level.front();
}

// The fixture block `root` with `payload` hanging off its value flow, which
// the index never reads: a block of a chosen size that still indexes.
td::Ref<vm::Cell> with_payload(const td::Ref<vm::Cell>& root, const td::Ref<vm::Cell>& payload) {
  auto cs = vm::load_cell_slice(root);
  vm::CellBuilder flow;
  flow.store_long(0, 1);
  flow.store_ref(payload);
  vm::CellBuilder out;
  CHECK(out.store_bits_bool(cs.data_bits(), static_cast<unsigned>(cs.size())) &&
        out.store_ref_bool(cs.prefetch_ref(0)) && out.store_ref_bool(flow.finalize()) &&
        out.store_ref_bool(cs.prefetch_ref(2)) && out.store_ref_bool(cs.prefetch_ref(3)));
  return out.finalize();
}

struct ChainOptions {
  // Payload hung off each shard block, and off every `oversized_every`-th
  // shard block instead `oversized_bytes` of it (0: none).
  size_t payload_bytes = 0;
  uint32_t oversized_every = 0;
  size_t oversized_bytes = (size_t{9} << 20) / 2;
  // Payload hung off each masterchain block, and off masterchain block
  // `oversized_master` instead `oversized_bytes` of it (0: none).
  size_t master_payload_bytes = 0;
  uint32_t oversized_master = 0;
  // Serialization mode of every block; 0 stores no hashes, so decoding a
  // block's root materializes every cell under it.
  int boc_mode = 31;
  // Seconds between masterchain blocks' generation times (0: the handles
  // carry none, and the window base never moves).
  uint32_t master_seconds = 0;
  // When set, every block is also stored in a package file in this
  // directory and raw reads go through the archive's size-limited read.
  std::string package_dir;
};

// Masterchain blocks 1..masters; interval n holds `per_interval` basechain
// blocks, each the child of the one before, the first the child of the last
// block of interval n-1.
struct FakeChain {
  std::map<uint32_t, validator::BlockHandle> masters;
  // Identities authenticated by the head state, independent of which
  // historical block handles or bytes the fixture still retains.
  std::map<uint32_t, BlockIdExt> master_history;
  std::map<uint32_t, std::vector<BlockIdExt>> heads;
  std::map<uint32_t, std::vector<BlockIdExt>> order;
  std::map<BlockIdExt, validator::BlockHandle> shards;
  std::map<BlockIdExt, std::string> data;
  std::shared_ptr<Package> package;
  std::map<BlockIdExt, td::uint64> offsets;
  uint32_t tip = 0;
};

std::shared_ptr<FakeChain> make_chain(uint32_t masters, uint32_t per_interval, ChainOptions options) {
  auto chain = std::make_shared<FakeChain>();
  if (!options.package_dir.empty()) {
    chain->package =
        std::make_shared<Package>(Package::open(options.package_dir + "/blocks.pack", false, true).move_as_ok());
  }
  auto store = [&](const BlockIdExt& id, const td::BufferSlice& boc) {
    chain->data[id] = boc.as_slice().str();
    if (chain->package)
      chain->offsets[id] = chain->package->append(id.to_str(), boc.as_slice(), false);
  };
  BlockIdExt previous_shard{0, shardIdAll, 0, td::Bits256::zero(), td::Bits256::zero()};
  BlockIdExt previous_master;
  uint32_t shard_seqno = 0;
  for (uint32_t n = 1; n <= masters; ++n) {
    size_t master_bytes = n == options.oversized_master ? options.oversized_bytes : options.master_payload_bytes;
    auto master_cell = master_root(n, master_bytes ? payload(master_bytes, n) : td::Ref<vm::Cell>());
    auto master_boc = vm::std_boc_serialize(master_cell, options.boc_mode).move_as_ok();
    auto mid = block_id_of(masterchainId, n, master_cell, master_boc);
    master_cell = {};
    store(mid, master_boc);
    auto master = validator::create_empty_block_handle(mid);
    master->set_merge(false);
    if (n > 1)
      master->set_prev(previous_master);
    master->set_applied();
    if (options.master_seconds != 0)
      master->set_unix_time(n * options.master_seconds);
    // A fixture handle is never written; mark it as such.
    master->flushed_upto(master->version());
    chain->masters[n] = master;
    chain->master_history[n] = mid;
    previous_master = mid;
    for (uint32_t j = 0; j < per_interval; ++j) {
      ++shard_seqno;
      td::Bits256 account;
      account.set_zero();
      account.as_slice().copy_from(td::Slice(reinterpret_cast<const char*>(&shard_seqno), sizeof(shard_seqno)));
      auto root = wallet_index_fixture::block(shard_seqno, 1000ull * shard_seqno, 1000 + shard_seqno,
                                              {wallet_index_fixture::Tx{account, 1000ull * shard_seqno - 10, 0}});
      bool oversized = options.oversized_every != 0 && shard_seqno % options.oversized_every == 0;
      size_t bytes = oversized ? options.oversized_bytes : options.payload_bytes;
      if (bytes)
        root = with_payload(root, payload(bytes, shard_seqno));
      auto boc = vm::std_boc_serialize(root, options.boc_mode).move_as_ok();
      auto id = block_id_of(0, shard_seqno, root, boc);
      root = {};
      auto handle = validator::create_empty_block_handle(id);
      handle->set_merge(false);
      handle->set_prev(previous_shard);
      handle->set_masterchain_ref_block(n);
      handle->set_applied();
      handle->flushed_upto(handle->version());
      chain->shards[id] = handle;
      store(id, boc);
      chain->order[n].push_back(id);
      previous_shard = id;
    }
    chain->heads[n] = {previous_shard};
  }
  if (chain->package)
    chain->package->sync();
  chain->tip = masters;
  return chain;
}

std::shared_ptr<FakeChain> make_chain(uint32_t masters, uint32_t per_interval, size_t payload_bytes = 0) {
  ChainOptions options;
  options.payload_bytes = payload_bytes;
  return make_chain(masters, per_interval, options);
}

// What the fixture source does with requests: answer at once, or hold shard
// block reads until the test releases them, and fail chosen ones.
struct Gate {
  std::mutex mutex;
  bool hold_blocks = false;
  bool hold_tips = false;
  std::vector<std::pair<BlockIdExt, td::Promise<td::BufferSlice>>> held_blocks;
  std::vector<td::Promise<BlockIdExt>> held_tips;
  // Errors for the next request of these blocks, then cleared.
  std::map<BlockIdExt, std::string> block_errors;
  // Masterchain blocks the source does not have: every request fails, so a
  // read-ahead that reaches one before a reset cannot use up its error.
  std::map<uint32_t, std::string> master_errors;
  std::map<BlockIdExt, int> block_requests;
  // Blocks the replay thread read on its own lane.
  std::map<BlockIdExt, int> replay_reads;
  size_t held_count() {
    std::lock_guard<std::mutex> lock(mutex);
    return held_blocks.size();
  }
};

// A block as the archive's size-limited read returns it: from the package
// file when the chain has one, otherwise refusing a block over the limit the
// way the archive does.
td::Result<td::BufferSlice> raw_from(const FakeChain& chain, const BlockIdExt& id) {
  if (chain.package) {
    auto offset = chain.offsets.find(id);
    if (offset == chain.offsets.end())
      return td::Status::Error("no such block in the fixture");
    TRY_RESULT(entry, chain.package->read(offset->second, static_cast<td::uint32>(kPrefetchBlockBytesMax)));
    return std::move(entry.second);
  }
  auto it = chain.data.find(id);
  if (it == chain.data.end())
    return td::Status::Error("no such block in the fixture");
  if (it->second.size() > kPrefetchBlockBytesMax)
    return td::Status::Error(ErrorCode::error, td::Slice(kFileOverReadLimit));
  return td::BufferSlice(it->second);
}

td::Result<td::Ref<validator::BlockData>> block_from(const FakeChain& chain, const BlockIdExt& id) {
  auto it = chain.data.find(id);
  if (it == chain.data.end())
    return td::Status::Error("no such block in the fixture");
  return validator::create_block(id, td::BufferSlice(it->second));
}

void release_blocks(Gate& gate, const FakeChain& chain, bool reverse) {
  std::vector<std::pair<BlockIdExt, td::Promise<td::BufferSlice>>> held;
  {
    std::lock_guard<std::mutex> lock(gate.mutex);
    held.swap(gate.held_blocks);
  }
  if (reverse)
    std::reverse(held.begin(), held.end());
  for (auto& [id, promise] : held)
    promise.set_result(raw_from(chain, id));
}

class FakeReader final : public IndexReader {
 public:
  FakeReader(std::shared_ptr<SourceCore> core, std::shared_ptr<FakeChain> chain, std::shared_ptr<Gate> gate,
             ReplayStats* stats = nullptr, std::chrono::milliseconds timeout = std::chrono::seconds(20))
      : IndexReader({}, std::move(core), timeout, stats), chain_(std::move(chain)), gate_(std::move(gate)) {
  }
  using IndexReader::handle;
  using IndexReader::masterchain;
  td::Result<validator::ConstBlockHandle> masterchain(uint32_t seqno, Context context) override {
    return query<validator::ConstBlockHandle>(
        [chain = chain_, gate = gate_, seqno](auto, td::Promise<validator::ConstBlockHandle> promise) {
          {
            std::lock_guard<std::mutex> lock(gate->mutex);
            auto error = gate->master_errors.find(seqno);
            if (error != gate->master_errors.end()) {
              promise.set_error(td::Status::Error(error->second));
              return;
            }
          }
          auto it = chain->masters.find(seqno);
          if (it == chain->masters.end())
            return promise.set_error(td::Status::Error(tos::ErrorCode::notready, "no such masterchain block"));
          promise.set_value(it->second);
        },
        context);
  }
  td::Result<validator::BlockHandle> handle(BlockIdExt id, Context context) override {
    return query<validator::BlockHandle>(
        [chain = chain_, id](auto, td::Promise<validator::BlockHandle> promise) {
          auto shard = chain->shards.find(id);
          if (shard != chain->shards.end())
            return promise.set_value(validator::BlockHandle(shard->second));
          if (id.is_masterchain()) {
            auto master = chain->masters.find(id.seqno());
            if (master != chain->masters.end() && master->second->id() == id)
              return promise.set_value(validator::BlockHandle(master->second));
          }
          promise.set_error(td::Status::Error("no such block handle"));
        },
        context);
  }
  td::Result<std::vector<BlockIdExt>> shard_heads(validator::ConstBlockHandle master) override {
    return query<std::vector<BlockIdExt>>(
        [chain = chain_, seqno = master->id().seqno()](auto, td::Promise<std::vector<BlockIdExt>> promise) {
          promise.set_value(std::vector<BlockIdExt>(chain->heads[seqno]));
        });
  }
  td::Result<std::shared_ptr<SourceReply<RawBlock>>> submit_block(validator::ConstBlockHandle handle,
                                                                  Context context) override {
    return submit_raw_block(
        [chain = chain_, gate = gate_, id = handle->id()](auto, td::Promise<td::BufferSlice> promise) {
          std::unique_lock<std::mutex> lock(gate->mutex);
          if (!id.is_masterchain()) {
            gate->block_requests[id]++;
            auto error = gate->block_errors.find(id);
            if (error != gate->block_errors.end()) {
              auto message = error->second;
              gate->block_errors.erase(error);
              lock.unlock();
              return promise.set_error(td::Status::Error(message));
            }
            if (gate->hold_blocks) {
              gate->held_blocks.emplace_back(id, std::move(promise));
              return;
            }
          }
          lock.unlock();
          promise.set_result(raw_from(*chain, id));
        },
        context);
  }
  td::Result<td::Ref<validator::BlockData>> read_block(validator::ConstBlockHandle handle) override {
    return query<td::Ref<validator::BlockData>>(
        [chain = chain_, gate = gate_, id = handle->id()](auto, td::Promise<td::Ref<validator::BlockData>> promise) {
          {
            std::lock_guard<std::mutex> lock(gate->mutex);
            gate->replay_reads[id]++;
          }
          promise.set_result(block_from(*chain, id));
        });
  }
  td::Result<td::Ref<vm::Cell>> state(validator::ConstBlockHandle) override {
    return td::Status::Error("the fixture source keeps no states");
  }
  td::Result<BlockIdExt> tip() override {
    return query<BlockIdExt>([chain = chain_, gate = gate_](auto, td::Promise<BlockIdExt> promise) {
      std::unique_lock<std::mutex> lock(gate->mutex);
      if (gate->hold_tips) {
        gate->held_tips.push_back(std::move(promise));
        return;
      }
      lock.unlock();
      promise.set_value(chain->masters.at(chain->tip)->id());
    });
  }

 protected:
  // The fixture's masterchain blocks record no shard configuration: decode
  // and check the block as the source does, then supply its heads.
  td::Result<std::vector<BlockIdExt>> decoded_shard_heads(const validator::ConstBlockHandle& master,
                                                          td::BufferSlice data) override {
    TRY_RESULT(block, decode_block(master->id(), std::move(data)));
    TRY_STATUS(checked_root(master, block));
    return std::vector<BlockIdExt>(chain_->heads.at(master->id().seqno()));
  }

 private:
  std::shared_ptr<FakeChain> chain_;
  std::shared_ptr<Gate> gate_;
};

std::shared_ptr<SourceCore> make_core(SourceLimits limits = {}) {
  stop_requested = false;
  return SourceCore::create(limits).move_as_ok();
}

// Read intervals first..last from the prefetcher as the replay thread does,
// returning the shard block ids in the order they were handed over.
td::Result<std::vector<BlockIdExt>> consume(Prefetcher& prefetcher, uint32_t first, uint32_t last) {
  std::vector<BlockIdExt> seen;
  for (uint32_t n = first; n <= last; ++n) {
    TRY_RESULT(interval, prefetcher.interval(n));
    if (interval->error.is_error())
      return interval->error.clone();
    for (size_t i = 0; i < interval->blocks.size(); ++i) {
      TRY_RESULT(data, prefetcher.block_data(*interval, i));
      TRY_STATUS(IndexReader::checked_root(interval->blocks[i].handle, data));
      seen.push_back(interval->blocks[i].handle->id());
    }
    interval.reset();
    prefetcher.pop(n);
  }
  return seen;
}

std::vector<BlockIdExt> expected_order(const FakeChain& chain, uint32_t first, uint32_t last) {
  std::vector<BlockIdExt> all;
  for (uint32_t n = first; n <= last; ++n)
    all.insert(all.end(), chain.order.at(n).begin(), chain.order.at(n).end());
  return all;
}

BlockIdExt before_first() {
  return BlockIdExt{};
}

}  // namespace

// A request is run as soon as it is queued: with the scheduler asleep for up
// to 10 s at a time, 200 sequential reads still take well under a second each.
TEST(WalletIndexSource, requests_wake_the_scheduler_instead_of_waiting_for_its_loop) {
  auto core = make_core();
  auto chain = make_chain(2, 1);
  auto gate = std::make_shared<Gate>();
  SchedulerThread scheduler(core, 10.0);
  FakeReader reader(core, chain, gate, nullptr, std::chrono::seconds(3));
  auto started = Clock::now();
  for (int i = 0; i < 200; ++i) {
    auto handle = reader.masterchain(1);
    ASSERT_OK(handle);
    ASSERT_TRUE(handle.ok()->id() == master_id(1));
  }
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
  ASSERT_TRUE(elapsed < std::chrono::milliseconds(2000));
  // Leave the scheduler loop promptly: one more request wakes it.
  core->shutdown();
  reader.masterchain(1).ignore();
}

// Blocks complete in reverse and in shuffled order; the replay thread still
// receives every interval, and every block in it, in chain order.
TEST(WalletIndexSource, out_of_order_completions_are_handed_over_in_order) {
  for (unsigned seed : {0u, 1u, 7u}) {
    auto core = make_core();
    auto chain = make_chain(12, 3);
    auto gate = std::make_shared<Gate>();
    gate->hold_blocks = true;
    SchedulerThread scheduler(core, 0.05);
    FakeReader reader(core, chain, gate);
    Prefetcher prefetcher(reader, Prefetcher::Options{});
    prefetcher.start();
    prefetcher.follow(1, before_first(), chain->tip);
    std::atomic<bool> done{false};
    td::thread releaser([&] {
      std::mt19937 random(seed);
      while (!done.load()) {
        std::vector<std::pair<BlockIdExt, td::Promise<td::BufferSlice>>> held;
        {
          std::lock_guard<std::mutex> lock(gate->mutex);
          // Let several pile up so their completions can be reordered.
          if (gate->held_blocks.size() >= 3 || (!gate->held_blocks.empty() && random() % 4 == 0))
            held.swap(gate->held_blocks);
        }
        if (seed == 0)
          std::reverse(held.begin(), held.end());
        else
          std::shuffle(held.begin(), held.end(), random);
        for (auto& [id, promise] : held)
          promise.set_result(raw_from(*chain, id));
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    });
    auto seen = consume(prefetcher, 1, chain->tip);
    done = true;
    releaser.join();
    ASSERT_OK(seen);
    ASSERT_TRUE(seen.ok() == expected_order(*chain, 1, chain->tip));
    core->shutdown();
  }
}

// Later results fill the byte budget and the earliest completes last; the
// replay thread still advances. With a budget of one block reservation, the
// handles a prefetched interval keeps already exceed what is left, and the
// interval's first block is admitted anyway.
TEST(WalletIndexSource, the_result_needed_next_is_admitted_when_later_ones_fill_the_budget) {
  {
    auto core = make_core(SourceLimits{8, 1, 2 * kSourceBlockReserveBytes});
    auto chain = make_chain(6, 2, 3u << 20);
    auto gate = std::make_shared<Gate>();
    gate->hold_blocks = true;
    SchedulerThread scheduler(core, 0.05);
    FakeReader reader(core, chain, gate);
    Prefetcher prefetcher(reader, Prefetcher::Options{});
    prefetcher.start();
    prefetcher.follow(1, before_first(), chain->tip);
    std::atomic<bool> done{false};
    td::thread releaser([&] {
      while (!done.load()) {
        // Hold the earliest until a later one has completed and kept its
        // bytes, then release the earliest last.
        std::vector<std::pair<BlockIdExt, td::Promise<td::BufferSlice>>> held;
        {
          std::lock_guard<std::mutex> lock(gate->mutex);
          if (gate->held_blocks.size() >= 2)
            held.swap(gate->held_blocks);
        }
        std::reverse(held.begin(), held.end());
        for (auto& [id, promise] : held)
          promise.set_result(raw_from(*chain, id));
        // A lone request is released after a pause, so the test also
        // covers the case where nothing later is outstanding.
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        {
          std::lock_guard<std::mutex> lock(gate->mutex);
          held.clear();
          if (gate->held_blocks.size() == 1)
            held.swap(gate->held_blocks);
        }
        for (auto& [id, promise] : held)
          promise.set_result(raw_from(*chain, id));
      }
    });
    td::Result<std::vector<BlockIdExt>> seen = td::Status::Error("not run");
    std::atomic<bool> finished{false};
    td::thread consumer([&] {
      seen = consume(prefetcher, 1, chain->tip);
      finished = true;
    });
    ASSERT_TRUE(eventually([&] { return finished.load(); }));
    consumer.join();
    done = true;
    releaser.join();
    ASSERT_OK(seen);
    ASSERT_TRUE(seen.ok() == expected_order(*chain, 1, chain->tip));
    // Never more than the budget plus the one result admitted past it.
    ASSERT_TRUE(core->counters().prefetch_bytes_high_water.load() <=
                2 * kSourceBlockReserveBytes + kSourceBlockReserveBytes + 8 * kSourceHandleBytes);
    core->shutdown();
  }
  {
    auto core = make_core(SourceLimits{8, 1, kSourceBlockReserveBytes});
    auto chain = make_chain(3, 1);
    auto gate = std::make_shared<Gate>();
    SchedulerThread scheduler(core, 0.05);
    FakeReader reader(core, chain, gate);
    Prefetcher prefetcher(reader, Prefetcher::Options{});
    prefetcher.start();
    prefetcher.follow(1, before_first(), chain->tip);
    td::Result<std::vector<BlockIdExt>> seen = td::Status::Error("not run");
    std::atomic<bool> finished{false};
    td::thread consumer([&] {
      seen = consume(prefetcher, 1, chain->tip);
      finished = true;
    });
    bool in_time = eventually([&] { return finished.load(); }, std::chrono::seconds(5));
    core->shutdown();
    consumer.join();
    ASSERT_TRUE(in_time);
    ASSERT_OK(seen);
  }
}

// A consumer that takes nothing: the prefetch lane stops at its share of the
// request limit, the interval count and the byte budget, and everything is
// released again once the consumer has taken it.
TEST(WalletIndexSource, prefetch_stops_at_its_limits_and_gives_everything_back) {
  SourceLimits limits{8, 1, size_t{64} << 20};
  auto core = make_core(limits);
  auto chain = make_chain(40, 2, 64u << 10);
  auto gate = std::make_shared<Gate>();
  SchedulerThread scheduler(core, 0.05);
  FakeReader reader(core, chain, gate);
  Prefetcher prefetcher(reader, Prefetcher::Options{8});
  prefetcher.start();
  prefetcher.follow(1, before_first(), chain->tip);
  // Seven places for the prefetch lane: three full intervals and one block
  // of the fourth, whose next block waits for a place.
  ASSERT_TRUE(eventually([&] {
    std::lock_guard<std::mutex> lock(core->mutex());
    return core->prefetch_outstanding_locked() == limits.requests - limits.consumer_reserve;
  }));
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  {
    std::lock_guard<std::mutex> lock(core->mutex());
    ASSERT_EQ(core->prefetch_outstanding_locked(), limits.requests - limits.consumer_reserve);
    ASSERT_TRUE(core->outstanding_locked() <= limits.requests);
    ASSERT_TRUE(core->prefetch_bytes_locked() <= limits.prefetch_bytes);
  }
  ASSERT_TRUE(prefetcher.buffered() <= 8);
  ASSERT_TRUE(core->counters().outstanding_high_water.load() <= limits.requests);
  ASSERT_TRUE(core->counters().prefetch_bytes_high_water.load() <= limits.prefetch_bytes);
  // The replay thread's own read still gets the reserved place.
  ASSERT_OK(reader.masterchain(1));
  auto seen = consume(prefetcher, 1, chain->tip);
  ASSERT_OK(seen);
  ASSERT_TRUE(seen.ok() == expected_order(*chain, 1, chain->tip));
  ASSERT_TRUE(eventually([&] {
    std::lock_guard<std::mutex> lock(core->mutex());
    return core->outstanding_locked() == 0 && core->prefetch_bytes_locked() == 0;
  }));
  ASSERT_EQ(prefetcher.buffered(), 0u);
  core->shutdown();
}

// A failure is reported where it happened: the intervals before it are handed
// over intact, the failing block reports the source's own message, and after
// a reset the pipeline requests that block again instead of keeping the error.
TEST(WalletIndexSource, errors_surface_at_their_block_and_a_retry_requests_again) {
  auto core = make_core();
  auto chain = make_chain(8, 2);
  auto gate = std::make_shared<Gate>();
  const std::string refusal = "archive package needs repair by the node";
  auto failing = chain->order.at(4).at(1);
  gate->block_errors[failing] = refusal;
  gate->master_errors[7] = "source has no such masterchain block";
  SchedulerThread scheduler(core, 0.05);
  FakeReader reader(core, chain, gate);
  Prefetcher prefetcher(reader, Prefetcher::Options{});
  prefetcher.start();
  prefetcher.follow(1, before_first(), chain->tip);
  auto first = consume(prefetcher, 1, 3);
  ASSERT_OK(first);
  ASSERT_TRUE(first.ok() == expected_order(*chain, 1, 3));
  auto interval = prefetcher.interval(4).move_as_ok();
  ASSERT_OK(interval->error);
  ASSERT_TRUE(prefetcher.block_data(*interval, 0).is_ok());
  auto failed = prefetcher.block_data(*interval, 1);
  ASSERT_TRUE(failed.is_error());
  ASSERT_EQ(failed.error().message().str(), refusal);
  interval.reset();
  int requested_before;
  {
    std::lock_guard<std::mutex> lock(gate->mutex);
    requested_before = gate->block_requests[failing];
  }
  prefetcher.reset();
  prefetcher.follow(4, master_id(3), chain->tip);
  auto retried = consume(prefetcher, 4, 6);
  ASSERT_OK(retried);
  ASSERT_TRUE(retried.ok() == expected_order(*chain, 4, 6));
  {
    std::lock_guard<std::mutex> lock(gate->mutex);
    ASSERT_EQ(gate->block_requests[failing], requested_before + 1);
  }
  // A masterchain lookup failure is the interval's own error.
  auto missing = prefetcher.interval(7);
  ASSERT_OK(missing);
  ASSERT_TRUE(missing.ok()->error.is_error());
  ASSERT_EQ(missing.ok()->error.message().str(), std::string("source has no such masterchain block"));
  core->shutdown();
}

// Shutdown with requests queued, dispatched and waiting for a place: every
// waiter returns at once, the threads join, and replies that complete after
// the reader, the prefetcher and the statistics are gone touch none of them.
TEST(WalletIndexSource, shutdown_wakes_every_waiter_and_late_replies_are_harmless) {
  auto core = make_core(SourceLimits{3, 1, size_t{64} << 20});
  auto chain = make_chain(6, 3);
  auto gate = std::make_shared<Gate>();
  gate->hold_blocks = true;
  gate->hold_tips = true;
  {
    SchedulerThread scheduler(core, 0.05);
    auto stats = std::make_unique<ReplayStats>();
    auto reader = std::make_unique<FakeReader>(core, chain, gate, stats.get(), std::chrono::seconds(60));
    auto prefetcher = std::make_unique<Prefetcher>(*reader, Prefetcher::Options{});
    prefetcher->start();
    prefetcher->follow(1, before_first(), chain->tip);
    // Two prefetch places, both dispatched and held.
    ASSERT_TRUE(eventually([&] { return gate->held_count() == 2; }));
    // The replay thread waits for the first block; another consumer-lane
    // read holds the reserved place; a third waits for a place.
    td::Result<std::vector<BlockIdExt>> consumed = td::Status::Error("not run");
    td::thread consumer([&] { consumed = consume(*prefetcher, 1, chain->tip); });
    td::Result<BlockIdExt> tip = td::Status::Error("not run");
    td::thread tip_reader([&] { tip = reader->tip(); });
    ASSERT_TRUE(eventually([&] {
      std::lock_guard<std::mutex> lock(gate->mutex);
      return gate->held_tips.size() == 1;
    }));
    td::Result<validator::ConstBlockHandle> queued = td::Status::Error("not run");
    td::thread waiter([&] { queued = reader->masterchain(1); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto stopped_at = Clock::now();
    core->shutdown();
    consumer.join();
    tip_reader.join();
    waiter.join();
    prefetcher.reset();
    auto stopped = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - stopped_at);
    ASSERT_TRUE(stopped < std::chrono::milliseconds(1000));
    ASSERT_TRUE(consumed.is_error());
    ASSERT_TRUE(tip.is_error());
    ASSERT_TRUE(queued.is_error());
    ASSERT_EQ(queued.error().message().str(), std::string("source request cancelled"));
    reader.reset();
    stats.reset();
  }
  // The scheduler, reader, prefetcher and statistics are gone; complete the
  // held requests now. Only the core is touched, and every place returns.
  release_blocks(*gate, *chain, false);
  {
    std::vector<td::Promise<BlockIdExt>> tips;
    {
      std::lock_guard<std::mutex> lock(gate->mutex);
      tips.swap(gate->held_tips);
    }
    for (auto& promise : tips)
      promise.set_value(master_id(1));
  }
  std::lock_guard<std::mutex> lock(core->mutex());
  ASSERT_EQ(core->outstanding_locked(), 0u);
  ASSERT_EQ(core->prefetch_bytes_locked(), 0u);
}

// The deadline holds for every request, not only for ones a thread waits on:
// a request dropped by a reset that never completes still stops the process.
// A result that has completed is not timed out however long it waits to be
// taken.
TEST(WalletIndexSource, abandoned_requests_still_time_out_and_completed_ones_do_not) {
  {
    auto core = make_core();
    auto chain = make_chain(4, 1);
    auto gate = std::make_shared<Gate>();
    gate->hold_blocks = true;
    SchedulerThread scheduler(core, 0.05);
    FakeReader reader(core, chain, gate, nullptr, std::chrono::milliseconds(300));
    Prefetcher prefetcher(reader, Prefetcher::Options{});
    prefetcher.start();
    prefetcher.follow(1, before_first(), chain->tip);
    ASSERT_TRUE(eventually([&] { return gate->held_count() > 0; }));
    prefetcher.reset();
    ASSERT_TRUE(eventually([&] { return core->timed_out(); }, std::chrono::seconds(3)));
    ASSERT_TRUE(stop_requested.load());
    stop_requested = false;
    release_blocks(*gate, *chain, false);
  }
  {
    auto core = make_core();
    auto chain = make_chain(4, 1);
    auto gate = std::make_shared<Gate>();
    SchedulerThread scheduler(core, 0.05);
    FakeReader reader(core, chain, gate, nullptr, std::chrono::milliseconds(300));
    Prefetcher prefetcher(reader, Prefetcher::Options{});
    prefetcher.start();
    prefetcher.follow(1, before_first(), chain->tip);
    ASSERT_TRUE(eventually([&] { return prefetcher.buffered() == 4; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    ASSERT_TRUE(!core->timed_out());
    auto seen = consume(prefetcher, 1, chain->tip);
    ASSERT_OK(seen);
    core->shutdown();
  }
}

// Resets race completions: each round lets some blocks complete while the
// pipeline is reset and restarted, so completions, cancellations and
// retries interleave. Every interval handed over belongs to the current
// generation, every block is the one its handle names, and the places all
// return once the last late reply is in.
TEST(WalletIndexSource, resets_racing_completions_never_leak_an_old_generation) {
  auto core = make_core();
  auto chain = make_chain(30, 2);
  auto gate = std::make_shared<Gate>();
  gate->hold_blocks = true;
  SchedulerThread scheduler(core, 0.05);
  FakeReader reader(core, chain, gate);
  Prefetcher prefetcher(reader, Prefetcher::Options{});
  prefetcher.start();
  std::atomic<bool> done{false};
  td::thread releaser([&] {
    std::mt19937 random(11);
    while (!done.load()) {
      std::vector<std::pair<BlockIdExt, td::Promise<td::BufferSlice>>> held;
      {
        std::lock_guard<std::mutex> lock(gate->mutex);
        held.swap(gate->held_blocks);
      }
      std::shuffle(held.begin(), held.end(), random);
      for (auto& [id, promise] : held)
        promise.set_result(raw_from(*chain, id));
      std::this_thread::sleep_for(std::chrono::microseconds(random() % 500));
    }
  });
  std::mt19937 random(5);
  uint32_t cursor = 0;
  for (int round = 0; round < 200 && cursor < chain->tip; ++round) {
    auto previous = cursor == 0 ? before_first() : master_id(cursor);
    prefetcher.follow(cursor + 1, previous, chain->tip);
    auto steps = 1 + random() % 3;
    for (uint32_t s = 0; s < steps && cursor < chain->tip; ++s) {
      auto interval = prefetcher.interval(cursor + 1);
      ASSERT_OK(interval);
      ASSERT_EQ(interval.ok()->generation, core->generation());
      bool whole = true;
      for (size_t i = 0; i < interval.ok()->blocks.size(); ++i) {
        // Sometimes give up mid-interval, as an index failure would.
        if (random() % 5 == 0) {
          whole = false;
          break;
        }
        auto data = prefetcher.block_data(*interval.ok(), i);
        ASSERT_OK(data);
        ASSERT_TRUE(IndexReader::checked_root(interval.ok()->blocks[i].handle, data.ok()).is_ok());
      }
      if (!whole)
        break;
      interval = td::Status::Error("released");
      prefetcher.pop(cursor + 1);
      ++cursor;
    }
    prefetcher.reset();
  }
  ASSERT_TRUE(cursor > 0);
  done = true;
  releaser.join();
  release_blocks(*gate, *chain, false);
  ASSERT_TRUE(eventually([&] {
    release_blocks(*gate, *chain, false);
    std::lock_guard<std::mutex> lock(core->mutex());
    return core->outstanding_locked() == 0 && core->prefetch_bytes_locked() == 0;
  }));
  core->shutdown();
}

namespace {
std::string temporary_directory() {
  return td::mkdtemp(td::get_temporary_dir(), "wallet-index-source").move_as_ok();
}

// Removes a test's directory when the test scope ends.
struct RemoveOnExit {
  std::string path;
  ~RemoveOnExit() {
    td::rmrf(path).ignore();
  }
};

// The fixture chain's masterchain blocks as the verifier reads them (defined
// below), for the window base records replay writes.
std::unique_ptr<VerifySource> chain_verify_source(std::shared_ptr<FakeChain> chain);

// A replay loop over the fixture source and the index database in `path`,
// as one run of the service: destroying it is the process stopping.
struct ReplayHarness {
  ReplayHarness(std::shared_ptr<FakeChain> chain_in, uint32_t ceiling, std::string path_in)
      : core(make_core()), chain(std::move(chain_in)), gate(std::make_shared<Gate>()), path(std::move(path_in)) {
    tos_wallet_index::set_wallet_index_db(tos_wallet_index::WalletIndexDb::open(path + "/index").move_as_ok());
    scheduler = std::make_unique<SchedulerThread>(core, 0.05);
    reader = std::make_unique<FakeReader>(core, chain, gate, &stats);
    prefetcher = std::make_unique<Prefetcher>(*reader, Prefetcher::Options{});
    prefetcher->start();
    checked = chain_verify_source(chain);
    replay = std::make_unique<ReplayLoop>(*reader, *prefetcher, progress, stats, ceiling, *checked);
  }
  ~ReplayHarness() {
    core->shutdown();
    replay.reset();
    prefetcher.reset();
    reader.reset();
    scheduler.reset();
    tos_wallet_index::release_wc0_index_state();
    tos_wallet_index::set_wallet_index_db(nullptr);
    stop_requested = false;
  }
  td::Status run_until_idle() {
    for (int i = 0; i < 1000; ++i) {
      TRY_STATUS(replay->step());
      if (replay->idle())
        return td::Status::OK();
    }
    return td::Status::Error("replay never went idle");
  }
  std::shared_ptr<SourceCore> core;
  std::shared_ptr<FakeChain> chain;
  std::shared_ptr<Gate> gate;
  std::string path;
  Progress progress;
  ReplayStats stats;
  std::unique_ptr<SchedulerThread> scheduler;
  std::unique_ptr<FakeReader> reader;
  std::unique_ptr<Prefetcher> prefetcher;
  std::unique_ptr<VerifySource> checked;
  std::unique_ptr<ReplayLoop> replay;
};

// Every key and value of a stopped index, in key order.
std::vector<std::pair<std::string, std::string>> index_content(const std::string& path) {
  std::vector<std::pair<std::string, std::string>> rows;
  auto db = td::RocksDb::open(path + "/index").move_as_ok();
  db.for_each([&](td::Slice key, td::Slice value) {
      rows.emplace_back(key.str(), value.str());
      return td::Status::OK();
    }).ensure();
  return rows;
}
}  // namespace

// A restart with a ceiling below the durable cursor is refused instead of
// replaying nothing and never going idle; the ceiling at the cursor settles.
TEST(WalletIndexSource, a_ceiling_below_the_durable_cursor_is_refused) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  {
    ReplayHarness h(make_chain(5, 1), 0, dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 5u);
  }
  {
    ReplayHarness h(make_chain(5, 1), 3, dir);
    auto status = h.replay->step();
    ASSERT_TRUE(status.is_error());
    ASSERT_TRUE(status.message().str().find("past the replay ceiling") != std::string::npos);
    ASSERT_TRUE(!h.replay->idle());
  }
  {
    ReplayHarness h(make_chain(5, 1), 5, dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 5u);
  }
}

// Readiness belongs to the observation of the source, not to the end of the
// replay that followed it: a blocked source and a slow consumer both leave
// /readyz unready, and a ceiling below the tip never makes it ready.
TEST(WalletIndexSource, readiness_expires_from_the_observation_and_a_ceiling_is_not_the_tip) {
  {
    auto dir = temporary_directory();
    RemoveOnExit remove{dir};
    ReplayHarness h(make_chain(5, 1), 0, dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 5u);
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
    // The source stops answering: the step blocks in its observation, and
    // readiness expires five seconds after the last one.
    {
      std::lock_guard<std::mutex> lock(h.gate->mutex);
      h.gate->hold_tips = true;
    }
    td::Status blocked;
    td::thread stepper([&] { blocked = h.replay->step(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(5500));
    ASSERT_TRUE(!h.progress.is_ready(td::Time::now()));
    {
      std::lock_guard<std::mutex> lock(h.gate->mutex);
      h.gate->hold_tips = false;
      for (auto& promise : h.gate->held_tips)
        promise.set_value(h.chain->masters.at(h.chain->tip)->id());
      h.gate->held_tips.clear();
    }
    stepper.join();
    ASSERT_OK(blocked);
    // That step's observation was asked for 5.5 s ago: still not fresh.
    ASSERT_TRUE(!h.progress.is_ready(td::Time::now()));
    ASSERT_OK(h.replay->step());
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
  }
  {
    // One block behind; its data arrives six seconds after the tip was
    // observed. Replay catches up, but what it caught up to is six seconds
    // old, so it is not reported as freshly checked.
    auto dir = temporary_directory();
    RemoveOnExit remove{dir};
    ReplayHarness h(make_chain(4, 1), 0, dir);
    h.chain->tip = 3;
    ASSERT_OK(h.run_until_idle());
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
    h.chain->tip = 4;
    {
      std::lock_guard<std::mutex> lock(h.gate->mutex);
      h.gate->hold_blocks = true;
    }
    td::Status slow;
    td::thread stepper([&] { slow = h.replay->step(); });
    ASSERT_TRUE(eventually([&] { return h.gate->held_count() == 1; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(6000));
    release_blocks(*h.gate, *h.chain, false);
    stepper.join();
    ASSERT_OK(slow);
    ASSERT_EQ(h.progress.cursor.load(), 4u);
    ASSERT_TRUE(h.progress.ready.load());
    ASSERT_TRUE(!h.progress.is_ready(td::Time::now()));
    {
      std::lock_guard<std::mutex> lock(h.gate->mutex);
      h.gate->hold_blocks = false;
    }
    ASSERT_OK(h.replay->step());
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
  }
  {
    auto dir = temporary_directory();
    RemoveOnExit remove{dir};
    ReplayHarness h(make_chain(6, 1), 4, dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 4u);
    ASSERT_EQ(h.progress.tip.load(), 6u);
    ASSERT_TRUE(h.progress.settled.load());
    ASSERT_TRUE(!h.progress.ready.load());
    ASSERT_TRUE(!h.progress.is_ready(td::Time::now()));
  }
}

// An index replayed with interruptions (a source failure in the middle of an
// interval, and the service stopping and starting again from its durable
// checkpoint) holds exactly the content of one replayed straight through.
TEST(WalletIndexSource, a_restarted_replay_matches_an_uninterrupted_one) {
  auto chain = make_chain(24, 2);
  auto straight_dir = temporary_directory();
  auto restarted_dir = temporary_directory();
  {
    ReplayHarness h(chain, 0, straight_dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 24u);
  }
  {
    ReplayHarness h(chain, 7, restarted_dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 7u);
  }
  {
    // The second block of interval 8 fails once, after the first was walked.
    ReplayHarness h(chain, 12, restarted_dir);
    h.gate->block_errors[chain->order.at(8).at(1)] = "transient source failure";
    auto failed = h.replay->step();
    ASSERT_TRUE(failed.is_error());
    ASSERT_EQ(h.progress.cursor.load(), 7u);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 12u);
  }
  {
    ReplayHarness h(chain, 0, restarted_dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 24u);
  }
  auto straight = index_content(straight_dir);
  auto restarted = index_content(restarted_dir);
  td::rmrf(straight_dir).ignore();
  td::rmrf(restarted_dir).ignore();
  // More than the schema and the checkpoint: every block left events.
  ASSERT_TRUE(straight.size() > 48);
  ASSERT_TRUE(straight == restarted);
}

TEST(WalletIndexSource, a_verified_snapshot_resumes_without_historical_block_one) {
  auto chain = make_chain(24, 2);
  auto straight_dir = temporary_directory();
  auto donor_dir = temporary_directory();
  auto restored_dir = temporary_directory();
  RemoveOnExit straight_remove{straight_dir}, donor_remove{donor_dir}, restored_remove{restored_dir};
  {
    ReplayHarness h(chain, 0, straight_dir);
    ASSERT_OK(h.run_until_idle());
  }
  {
    ReplayHarness h(chain, 17, donor_dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 17u);
  }
  auto snapshot = donor_dir + "/snapshot";
  auto made = tos_wallet_index::WalletIndexSnapshotFile::create(donor_dir + "/index", snapshot).move_as_ok();
  tos_wallet_index::WalletIndexSnapshotFile::restore(snapshot, restored_dir + "/index", made.sha256).ensure();
  // The new source retained the authenticated checkpoint, but never had
  // historical blocks 1..16. Its later source reads still use the production
  // inbox, prefetcher, decoder, replay loop, writer and RocksDB checkpoint.
  for (uint32_t i = 1; i < 17; ++i)
    chain->masters.erase(i);
  {
    ReplayHarness h(chain, 0, restored_dir);
    ASSERT_OK(h.run_until_idle());
    ASSERT_EQ(h.progress.cursor.load(), 24u);
    ASSERT_EQ(h.stats.mc_blocks.load(), 7u);
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
  }
  ASSERT_TRUE(index_content(straight_dir) == index_content(restored_dir));
}

TEST(WalletIndexSource, snapshot_resume_requires_the_full_applied_checkpoint_identity) {
  auto chain = make_chain(12, 1);
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  {
    ReplayHarness h(chain, 7, dir);
    ASSERT_OK(h.run_until_idle());
  }
  auto expected = chain->masters.at(7);
  auto foreign = expected->id();
  foreign.root_hash.as_slice()[0] ^= 1;
  auto replacement = validator::create_empty_block_handle(foreign);
  replacement->set_applied();
  replacement->flushed_upto(replacement->version());
  chain->masters[7] = replacement;
  chain->masters.erase(1);
  {
    ReplayHarness h(chain, 0, dir);
    auto status = h.replay->step();
    ASSERT_TRUE(status.is_error());
    ASSERT_TRUE(status.message().str().find("differs from committed replay chain") != std::string::npos);
    ASSERT_EQ(tos_wallet_index::wallet_index_db()->replay_checkpoint().move_as_ok().value().committed, expected->id());
    ASSERT_TRUE(!h.progress.ready.load());
  }
  // Matching hashes alone do not make an unapplied checkpoint a source anchor.
  replacement = validator::create_empty_block_handle(expected->id());
  replacement->flushed_upto(replacement->version());
  chain->masters[7] = replacement;
  {
    ReplayHarness h(chain, 0, dir);
    auto status = h.replay->step();
    ASSERT_TRUE(status.is_error());
    ASSERT_TRUE(status.message().str().find("differs from committed replay chain") != std::string::npos);
    ASSERT_TRUE(!h.progress.ready.load());
  }
}

TEST(WalletIndexSource, a_fresh_index_still_requires_block_one) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  auto chain = make_chain(12, 1);
  chain->masters.erase(1);
  ReplayHarness h(chain, 0, dir);
  auto status = h.replay->step();
  ASSERT_TRUE(status.is_error());
  ASSERT_TRUE(status.message().str().find("source has no masterchain block 1") != std::string::npos);
  ASSERT_TRUE(!h.progress.ready.load());
  ASSERT_TRUE(!tos_wallet_index::wallet_index_db()->replay_checkpoint().move_as_ok());
}

namespace {
// The fixture chain as verification reads it. Its masterchain handles carry
// no generation time, so block s is given s * 100000 here; one basechain
// shard, whose block q ends at lt 1000 * q. The head state is supplied.
class ChainVerifySource final : public VerifySource {
 public:
  ChainVerifySource(std::shared_ptr<FakeChain> chain, std::map<td::Bits256, tos_wallet_index::AccountHead> heads)
      : chain_(std::move(chain)), heads_(std::move(heads)) {
  }
  td::Result<BlockIdExt> tip() override {
    return chain_->masters.at(chain_->tip)->id();
  }
  td::Result<td::optional<VerifyMasterchainBlock>> masterchain_block(uint32_t seqno) override {
    probes.push_back(seqno);
    if (auto error = errors.find(seqno); error != errors.end()) {
      return td::Status::Error(error->second);
    }
    if (auto override = overrides.find(seqno); override != overrides.end()) {
      return td::optional<VerifyMasterchainBlock>(override->second);
    }
    auto it = chain_->masters.find(seqno);
    if (it == chain_->masters.end()) {
      return td::optional<VerifyMasterchainBlock>{};
    }
    VerifyMasterchainBlock block;
    block.id = it->second->id();
    if (seqno > 1) {
      // The fixture's masterchain blocks record no previous block in their
      // bytes; the handle's is the only one.
      block.prev = it->second->one_prev(true);
      block.handle_prev = block.prev;
    }
    block.applied = it->second->is_applied();
    block.unix_time = it->second->inited_unix_time() ? it->second->unix_time() : seqno * 100000;
    for (auto& head : chain_->heads.at(seqno)) {
      block.tips.push_back({head.shard_full(), 1000ull * head.seqno()});
    }
    return td::optional<VerifyMasterchainBlock>(std::move(block));
  }
  td::Result<std::unique_ptr<HeadAccounts>> accounts(const BlockIdExt& head) override {
    if (head != chain_->masters.at(head.seqno())->id()) {
      return td::Status::Error("no such head");
    }
    struct Accounts final : HeadAccounts {
      explicit Accounts(const std::map<td::Bits256, tos_wallet_index::AccountHead>& heads) : heads(heads) {
      }
      td::Status for_each(
          const std::function<td::Status(const td::Bits256&, const tos_wallet_index::AccountHead&)>& cb) override {
        for (auto& [account, head] : heads) {
          TRY_STATUS(cb(account, head));
        }
        return td::Status::OK();
      }
      td::Result<td::optional<tos_wallet_index::AccountHead>> find(const td::Bits256& account) override {
        auto it = heads.find(account);
        if (it == heads.end()) {
          return td::optional<tos_wallet_index::AccountHead>{};
        }
        return td::optional<tos_wallet_index::AccountHead>(it->second);
      }
      std::map<td::Bits256, tos_wallet_index::AccountHead> heads;
    };
    return std::unique_ptr<HeadAccounts>(new Accounts(heads_));
  }
  td::Result<std::vector<td::Bits256>> state_roots(const BlockIdExt&) override {
    return std::vector<td::Bits256>{td::Bits256::zero()};
  }
  td::Result<std::vector<tos_wallet_index::OwnershipHeadState>> head_states(const BlockIdExt&) override {
    return td::Status::Error(kVerifyTerminalError, "the fixture chain keeps no shard states");
  }
  // The interval's shard blocks, walked by the production interval walk: a
  // block whose bytes the fixture lost is not held.
  td::Status for_each_interval_transaction_cell(
      const VerifyMasterchainBlock& master,
      const std::function<td::Status(const td::Bits256&, uint64_t, const td::Ref<vm::Cell>&)>& cb,
      const std::atomic<bool>* cancel) override {
    std::vector<validator::BlockHandle> blocks;
    for (auto& id : chain_->order.at(master.id.seqno())) {
      blocks.push_back(chain_->shards.at(id));
    }
    auto chain = chain_;
    return walk_interval_block_cells(
        blocks,
        [chain](const validator::BlockHandle& block) -> td::Result<td::optional<td::Ref<vm::Cell>>> {
          if (chain->data.count(block->id()) == 0) {
            return td::optional<td::Ref<vm::Cell>>{};
          }
          TRY_RESULT(data, block_from(*chain, block->id()));
          return td::optional<td::Ref<vm::Cell>>(data->root_cell());
        },
        cb, cancel);
  }
  td::Result<BlockIdExt> first_block_from_head(const BlockIdExt&) override {
    if (!first_block) {
      return td::Status::Error(kVerifyTerminalError, "no block 1 recorded");
    }
    return first_block.value();
  }
  td::Result<BlockIdExt> ancestor_from_head(const BlockIdExt& head, uint32_t seqno) override {
    ancestor_queries.emplace_back(head, seqno);
    auto bound = chain_->master_history.find(head.seqno());
    auto ancestor = chain_->master_history.find(seqno);
    if (bound == chain_->master_history.end() || bound->second != head || seqno >= head.seqno() ||
        ancestor == chain_->master_history.end()) {
      return td::Status::Error(kVerifyTerminalError, "no authenticated fixture ancestor");
    }
    auto override = ancestor_overrides.find(seqno);
    return override == ancestor_overrides.end() ? ancestor->second : override->second;
  }
  // Block 1's identity, kept when the source no longer holds it.
  td::optional<BlockIdExt> first_block;
  std::map<uint32_t, VerifyMasterchainBlock> overrides;
  std::map<uint32_t, std::string> errors;
  std::map<uint32_t, BlockIdExt> ancestor_overrides;
  std::vector<uint32_t> probes;
  std::vector<std::pair<BlockIdExt, uint32_t>> ancestor_queries;
  td::Status for_each_interval_transaction(
      const VerifyMasterchainBlock& master,
      const std::function<td::Status(const td::Bits256&, uint64_t, const td::Bits256&)>& cb,
      const std::atomic<bool>* cancel) override {
    std::vector<validator::BlockHandle> blocks;
    for (auto& id : chain_->order.at(master.id.seqno())) {
      blocks.push_back(chain_->shards.at(id));
    }
    auto chain = chain_;
    return walk_interval_blocks(
        blocks,
        [chain](const validator::BlockHandle& block) -> td::Result<td::optional<td::Ref<vm::Cell>>> {
          if (chain->data.count(block->id()) == 0) {
            return td::optional<td::Ref<vm::Cell>>{};
          }
          TRY_RESULT(data, block_from(*chain, block->id()));
          return td::optional<td::Ref<vm::Cell>>(data->root_cell());
        },
        cb, cancel);
  }

 private:
  std::shared_ptr<FakeChain> chain_;
  std::map<td::Bits256, tos_wallet_index::AccountHead> heads_;
};

std::unique_ptr<VerifySource> chain_verify_source(std::shared_ptr<FakeChain> chain) {
  return std::make_unique<ChainVerifySource>(std::move(chain), std::map<td::Bits256, tos_wallet_index::AccountHead>{});
}

// Every account's newest row in a stopped index, as the head state would
// record its last transaction.
std::map<td::Bits256, tos_wallet_index::AccountHead> newest_rows(const std::string& path) {
  std::map<td::Bits256, tos_wallet_index::AccountHead> heads;
  auto db = tos_wallet_index::WalletIndexDb::open(path + "/index").move_as_ok();
  db->for_each_event_record([&](const td::Bits256& account, uint64_t lt, td::Slice value) {
      if (heads.count(account) == 0) {
        auto cell = vm::std_boc_deserialize(value).move_as_ok();
        heads[account] = tos_wallet_index::AccountHead{lt, cell->get_hash().bits()};
      }
      return td::Status::OK();
    }).ensure();
  return heads;
}
}  // namespace

// An untrusted snapshot onto a node that joined later: its rows are placed in
// the window from the node's own blocks, the production replay loop resumes
// from its checkpoint, and the check at the head leaves it Partial, with the
// accounts its state cannot vouch for marked; a row changed in the snapshot
// refuses it.
TEST(WalletIndexSource, an_untrusted_snapshot_is_prepared_replayed_and_verified_at_the_head) {
  for (bool tampered : {false, true}) {
    auto chain = make_chain(24, 2);
    auto straight_dir = temporary_directory();
    auto donor_dir = temporary_directory();
    auto imported_dir = temporary_directory();
    RemoveOnExit straight_remove{straight_dir}, donor_remove{donor_dir}, imported_remove{imported_dir};
    {
      ReplayHarness h(chain, 0, straight_dir);
      ASSERT_OK(h.run_until_idle());
    }
    {
      ReplayHarness h(chain, 17, donor_dir);
      ASSERT_OK(h.run_until_idle());
    }
    auto snapshot = donor_dir + "/snapshot";
    tos_wallet_index::WalletIndexSnapshotFile::create(donor_dir + "/index", snapshot).ensure();
    tos_wallet_index::WalletIndexSnapshotFile::import_untrusted(snapshot, imported_dir + "/index").ensure();
    // The node holds masterchain blocks from 10, the window base at the
    // checkpoint (block 10 is the last generated more than seven days before
    // block 17).
    for (uint32_t i = 1; i < 10; ++i)
      chain->masters.erase(i);
    ChainVerifySource source(chain, newest_rows(straight_dir));
    // Shard block q holds one transaction, of account q, at lt 1000 q - 10.
    td::Bits256 changed = td::Bits256::zero();
    uint32_t changed_seqno = 30;
    changed.as_slice().copy_from(td::Slice(reinterpret_cast<const char*>(&changed_seqno), sizeof(changed_seqno)));
    {
      ReplayHarness h(chain, 0, imported_dir);
      auto* db = tos_wallet_index::wallet_index_db();
      ASSERT_TRUE(db->get_verification_state().move_as_ok() == tos_wallet_index::VerificationState::Quarantined);
      if (tampered) {
        std::lock_guard<std::mutex> guard(db->write_mutex());
        // ASSERT_OK evaluates its argument more than once: call each once.
        auto begun = db->begin_batch();
        ASSERT_OK(begun);
        auto put = db->put_event(changed, 1000ull * changed_seqno - 10,
                                 wallet_index_fixture::transaction({changed, 1000ull * changed_seqno - 10, 5}));
        ASSERT_OK(put);
        auto committed = db->commit_batch();
        ASSERT_OK(committed);
      }
      auto prepared = prepare_quarantined_index(*db, source).move_as_ok();
      ASSERT_TRUE(prepared.step == VerifyStep::Done);
      // Shard blocks 1..20 were referenced by the base: 14 of the 34 rows
      // are inside the window.
      ASSERT_EQ(prepared.kept, 14u);
      ASSERT_EQ(prepared.dropped, 20u);
      ASSERT_EQ(db->get_window_base().move_as_ok(), 10u);
      ASSERT_TRUE(db->window_base_record().move_as_ok().value().block == chain->masters.at(10)->id());
      ASSERT_OK(h.run_until_idle());
      ASSERT_EQ(h.progress.cursor.load(), 24u);
      auto head = db->replay_checkpoint().move_as_ok().value().committed;
      auto verified = verify_index_at_head(*db, source, head).move_as_ok();
      if (tampered) {
        ASSERT_TRUE(verified.step == VerifyStep::Refused);
        ASSERT_TRUE(verified.account && verified.account.value() == changed);
        ASSERT_TRUE(db->get_verification_state().move_as_ok() == tos_wallet_index::VerificationState::Refused);
      } else {
        // Every fixture account is created by its only transaction, so
        // none of the 28 in the window can be proven complete by the state.
        ASSERT_TRUE(verified.step == VerifyStep::Done);
        ASSERT_EQ(verified.unverified, 28u);
        ASSERT_TRUE(db->get_verification_state().move_as_ok() == tos_wallet_index::VerificationState::Partial);
        ASSERT_TRUE(db->is_unverified_account(changed).move_as_ok());
        // The window's real blocks, walked as production walks them, prove
        // every marked account.
        td::Result<VerifyOutcome> pass = td::Status::Error("not run");
        for (int i = 0; i < 10000; ++i) {
          pass = run_block_pass_step(*db, source);
          if (pass.is_error() || pass.ok().step != VerifyStep::Working)
            break;
        }
        ASSERT_TRUE(pass.is_ok() && pass.ok().step == VerifyStep::Done);
        ASSERT_TRUE(!db->is_unverified_account(changed).move_as_ok());
        ASSERT_TRUE(!db->next_unverified_account(td::optional<td::Bits256>{}).move_as_ok());
      }
    }
  }
}

// A shard block of the window whose bytes the node no longer holds, under a
// masterchain chain that still links, is a gap: the block pass stops there as
// terminal and never advances past it.
TEST(WalletIndexSource, the_block_pass_stops_at_a_shard_block_the_node_does_not_hold) {
  auto chain = make_chain(24, 2);
  auto straight_dir = temporary_directory();
  auto donor_dir = temporary_directory();
  auto imported_dir = temporary_directory();
  RemoveOnExit straight_remove{straight_dir}, donor_remove{donor_dir}, imported_remove{imported_dir};
  {
    ReplayHarness h(chain, 0, straight_dir);
    ASSERT_OK(h.run_until_idle());
  }
  {
    ReplayHarness h(chain, 17, donor_dir);
    ASSERT_OK(h.run_until_idle());
  }
  auto snapshot = donor_dir + "/snapshot";
  tos_wallet_index::WalletIndexSnapshotFile::create(donor_dir + "/index", snapshot).ensure();
  tos_wallet_index::WalletIndexSnapshotFile::import_untrusted(snapshot, imported_dir + "/index").ensure();
  for (uint32_t i = 1; i < 10; ++i)
    chain->masters.erase(i);
  ChainVerifySource source(chain, newest_rows(straight_dir));
  {
    ReplayHarness h(chain, 0, imported_dir);
    auto* db = tos_wallet_index::wallet_index_db();
    ASSERT_TRUE(prepare_quarantined_index(*db, source).move_as_ok().step == VerifyStep::Done);
    ASSERT_OK(h.run_until_idle());
    auto head = db->replay_checkpoint().move_as_ok().value().committed;
    ASSERT_TRUE(verify_index_at_head(*db, source, head).move_as_ok().step == VerifyStep::Done);
    // Interval 20's second shard block loses its bytes after the replay.
    chain->data.erase(chain->order.at(20).at(1));
    td::Result<VerifyOutcome> pass = td::Status::Error("not run");
    for (int i = 0; i < 10000; ++i) {
      pass = run_block_pass_step(*db, source);
      if (pass.is_error() || pass.ok().step != VerifyStep::Working)
        break;
    }
    ASSERT_TRUE(pass.is_error());
    ASSERT_TRUE(is_terminal_verify_error(pass.error()));
    ASSERT_TRUE(pass.error().message().str().find("gap") != std::string::npos);
    ASSERT_TRUE(!block_pass_done(*db).move_as_ok());
  }
}

namespace {
// Prefetch-lane bytes held and places taken, read under the core mutex.
struct Held {
  size_t bytes = 0;
  size_t outstanding = 0;
};
Held held(SourceCore& core) {
  std::lock_guard<std::mutex> lock(core.mutex());
  return Held{core.prefetch_bytes_locked(), core.outstanding_locked()};
}

// Requests issued and completed so far are equal, and stay equal for a
// moment: nothing more is being read.
bool quiet(SourceCore& core) {
  auto settled = [&] { return core.counters().requests.load() == core.counters().completed.load(); };
  if (!settled())
    return false;
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  return settled();
}
}  // namespace

// The archive's size-limited read refuses an entry over the limit from its
// header alone, and reads one within it whole; without a limit it reads
// anything, as every node path does.
TEST(WalletIndexSource, a_size_limited_archive_read_refuses_before_reading_the_bytes) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  auto package = Package::open(dir + "/limit.pack", false, true).move_as_ok();
  std::string big(kPrefetchBlockBytesMax + 1, 'b');
  std::string fits(kPrefetchBlockBytesMax, 'f');
  auto big_at = package.append("big", big, false);
  auto fits_at = package.append("fits", fits, false);
  auto refused = package.read(big_at, static_cast<td::uint32>(kPrefetchBlockBytesMax));
  ASSERT_TRUE(refused.is_error());
  ASSERT_EQ(refused.error().message().str(), std::string(kFileOverReadLimit));
  auto as_raw = raw_block(refused.move_as_error());
  ASSERT_OK(as_raw);
  ASSERT_TRUE(as_raw.ok().too_large);
  ASSERT_EQ(as_raw.ok().data.size(), 0u);
  ASSERT_EQ(raw_block_charge(as_raw), kSourceResultOverheadBytes);
  auto read = package.read(fits_at, static_cast<td::uint32>(kPrefetchBlockBytesMax));
  ASSERT_OK(read);
  ASSERT_TRUE(read.ok().second.as_slice() == td::Slice(fits));
  auto unlimited = package.read(big_at);
  ASSERT_OK(unlimited);
  ASSERT_EQ(unlimited.ok().second.size(), big.size());
}

// Large and oversized blocks complete together while nothing is consumed:
// every read reserved the largest result before it was issued, so the
// completions never take the prefetch lane past its budget, the oversized
// ones hold no bytes, and the buffers retained are the charged ones. The
// replay thread then reads each oversized block on its own lane, and every
// reservation is returned.
TEST(WalletIndexSource, large_and_oversized_results_completing_together_stay_within_the_budget) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  ChainOptions options;
  options.payload_bytes = (size_t{7} << 20) / 2;  // serialized: about 3.9 MiB, under the limit
  options.oversized_every = 3;                    // serialized: about 4.8 MiB, over it
  options.package_dir = dir;
  auto chain = make_chain(8, 2, options);
  SourceLimits limits{8, 1, 4 * kSourceBlockReserveBytes};
  for (auto& [id, data] : chain->data) {
    if (!id.is_masterchain() && data.size() <= kPrefetchBlockBytesMax)
      ASSERT_TRUE(data.size() > (size_t{7} << 20) / 2);
  }
  // What a prefetched interval charges for its handles, outside the
  // reservation of any read.
  const size_t handles = 8 * 3 * kSourceHandleBytes;
  auto core = make_core(limits);
  auto gate = std::make_shared<Gate>();
  gate->hold_blocks = true;
  SchedulerThread scheduler(core, 0.05);
  FakeReader reader(core, chain, gate);
  auto buffers_before = td::BufferAllocator::get_buffer_mem();
  Prefetcher prefetcher(reader, Prefetcher::Options{});
  prefetcher.start();
  prefetcher.follow(1, before_first(), chain->tip);
  size_t released = 0;
  // The most results of each kind completed in one release.
  size_t most_large = 0, most_oversized = 0;
  for (int round = 0; round < 50; ++round) {
    // Let the prefetch lane fill to its limits with every block held, then
    // complete all of them at once.
    ASSERT_TRUE(eventually([&] { return gate->held_count() > 0 || quiet(*core); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto before = held(*core);
    ASSERT_TRUE(before.bytes <= limits.prefetch_bytes + handles);
    auto count = gate->held_count();
    if (count == 0)
      break;
    released += count;
    {
      std::lock_guard<std::mutex> lock(gate->mutex);
      size_t large = 0, oversized = 0;
      for (auto& entry : gate->held_blocks)
        ++(chain->data.at(entry.first).size() > kPrefetchBlockBytesMax ? oversized : large);
      most_large = std::max(most_large, large);
      most_oversized = std::max(most_oversized, oversized);
    }
    release_blocks(*gate, *chain, round % 2 == 1);
    auto after = held(*core);
    ASSERT_TRUE(after.bytes <= limits.prefetch_bytes + handles);
  }
  ASSERT_TRUE(released >= 4);
  ASSERT_TRUE(most_large >= 2);
  ASSERT_TRUE(most_oversized >= 1);
  ASSERT_TRUE(eventually([&] { return quiet(*core); }));
  auto full = held(*core);
  ASSERT_TRUE(full.bytes <= limits.prefetch_bytes + handles);
  ASSERT_TRUE(core->counters().prefetch_bytes_high_water.load() <= limits.prefetch_bytes + handles);
  // The buffers kept alive are the charged ones: nothing beyond the charge
  // (bytes plus a fixed allowance each) is retained for a completed result.
  auto buffers_held =
      td::BufferAllocator::get_buffer_mem() - std::min(buffers_before, td::BufferAllocator::get_buffer_mem());
  ASSERT_TRUE(buffers_held <= full.bytes + (size_t{1} << 20));
  {
    std::lock_guard<std::mutex> lock(gate->mutex);
    ASSERT_TRUE(gate->replay_reads.empty());
    gate->hold_blocks = false;
  }
  release_blocks(*gate, *chain, false);
  auto seen = consume(prefetcher, 1, chain->tip);
  ASSERT_OK(seen);
  ASSERT_TRUE(seen.ok() == expected_order(*chain, 1, chain->tip));
  size_t oversized = 0;
  {
    std::lock_guard<std::mutex> lock(gate->mutex);
    for (auto& [id, data] : chain->data) {
      if (!id.is_masterchain() && data.size() > kPrefetchBlockBytesMax) {
        ++oversized;
        ASSERT_EQ(gate->replay_reads[id], 1);
      }
    }
  }
  ASSERT_EQ(oversized, 5u);
  ASSERT_TRUE(eventually([&] {
    auto now = held(*core);
    return now.bytes == 0 && now.outstanding == 0;
  }));
  core->shutdown();
}

// A block over the prefetch limit is read by the replay thread on its own
// lane and indexed like any other: replay reaches the tip, every shard block
// is walked, and only the oversized block was read on the replay lane.
TEST(WalletIndexSource, an_oversized_block_is_read_on_the_replay_lane_and_applied) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  ChainOptions options;
  options.oversized_every = 5;
  auto chain = make_chain(4, 2, options);
  ReplayHarness h(chain, 0, dir);
  ASSERT_OK(h.run_until_idle());
  ASSERT_EQ(h.progress.cursor.load(), 4u);
  ASSERT_EQ(h.stats.shard_blocks.load(), 8u);
  auto oversized = chain->order.at(3).at(0);
  ASSERT_TRUE(chain->data.at(oversized).size() > kPrefetchBlockBytesMax);
  std::lock_guard<std::mutex> lock(h.gate->mutex);
  ASSERT_EQ(h.gate->replay_reads.size(), 1u);
  ASSERT_EQ(h.gate->replay_reads[oversized], 1);
}

// A masterchain block over the prefetch limit: the prefetch lane reads none
// of its interval, and the replay thread reads that interval's shard heads,
// handles and blocks itself, then continues from what was read ahead.
TEST(WalletIndexSource, an_oversized_masterchain_block_is_replayed_on_the_replay_lane) {
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  ChainOptions options;
  options.oversized_master = 2;
  auto chain = make_chain(4, 2, options);
  ASSERT_TRUE(chain->data.at(chain->masters.at(2)->id()).size() > kPrefetchBlockBytesMax);
  ReplayHarness h(chain, 0, dir);
  ASSERT_OK(h.run_until_idle());
  ASSERT_EQ(h.progress.cursor.load(), 4u);
  ASSERT_EQ(h.stats.shard_blocks.load(), 8u);
  std::lock_guard<std::mutex> lock(h.gate->mutex);
  ASSERT_EQ(h.gate->replay_reads.size(), 2u);
  for (auto& id : chain->order.at(2)) {
    ASSERT_EQ(h.gate->replay_reads[id], 1);
    ASSERT_EQ(h.gate->block_requests.count(id), 0u);
  }
}

// Blocks serialized without stored hashes decode into every cell they hold.
// The prefetch lane keeps such shard blocks as bytes until the replay thread
// takes them, and decodes each masterchain block only long enough to read
// its shard heads: with the whole read-ahead done, no decoded cells remain.
TEST(WalletIndexSource, prefetch_leaves_no_decoded_blocks_behind) {
  ChainOptions options;
  options.payload_bytes = 256u << 10;
  options.master_payload_bytes = 256u << 10;
  options.boc_mode = 0;
  auto chain = make_chain(4, 2, options);
  auto core = make_core();
  auto gate = std::make_shared<Gate>();
  SchedulerThread scheduler(core, 0.05);
  FakeReader reader(core, chain, gate);
  // One decoded block of this chain is about this many cells.
  auto cells_per_block = static_cast<td::int64>(options.payload_bytes / 128);
  auto cells_before = vm::DataCell::get_total_data_cells();
  Prefetcher prefetcher(reader, Prefetcher::Options{});
  prefetcher.start();
  prefetcher.follow(1, before_first(), chain->tip);
  ASSERT_TRUE(eventually([&] { return prefetcher.buffered() == 4 && quiet(*core); }));
  // Four masterchain reads and eight shard block reads, all complete.
  ASSERT_TRUE(core->counters().completed.load() >= 12u);
  auto cells_prefetched = vm::DataCell::get_total_data_cells() - cells_before;
  ASSERT_TRUE(cells_prefetched < cells_per_block / 4);
  // Taking a block decodes it on the taking thread.
  auto interval = prefetcher.interval(1);
  ASSERT_OK(interval);
  auto data = prefetcher.block_data(*interval.ok(), 0);
  ASSERT_OK(data);
  ASSERT_OK(IndexReader::checked_root(interval.ok()->blocks[0].handle, data.ok()));
  ASSERT_TRUE(vm::DataCell::get_total_data_cells() - cells_before > cells_per_block);
  data = td::Status::Error("released");
  auto second = prefetcher.block_data(*interval.ok(), 1);
  ASSERT_OK(second);
  ASSERT_OK(IndexReader::checked_root(interval.ok()->blocks[1].handle, second.ok()));
  second = td::Status::Error("released");
  interval = td::Status::Error("released");
  prefetcher.pop(1);
  auto rest = consume(prefetcher, 2, chain->tip);
  ASSERT_OK(rest);
  ASSERT_TRUE(rest.ok() == expected_order(*chain, 2, chain->tip));
  core->shutdown();
}

// A completion at or after the request's deadline is a timeout: the result
// is never handed over, whether a waiter was blocked on it or nobody waits.
// One that arrives before the deadline is handed over. Either way the
// reservation returns when the reply is released.
TEST(WalletIndexSource, a_completion_after_the_deadline_is_a_timeout) {
  const auto deadline = std::chrono::milliseconds(10);
  const size_t reserve = 64u << 10;
  for (bool waited : {true, false}) {
    auto core = make_core();
    auto generation = core->generation();
    auto started = Clock::now();
    auto ticket = core->acquire(SourceLane::Prefetch, generation, reserve, deadline);
    ASSERT_OK(ticket);
    auto reply = std::make_shared<SourceReply<int>>(core, ticket.move_as_ok(), SourceLane::Prefetch, generation);
    td::Result<int> taken = td::Status::Error("not taken");
    if (waited) {
      td::thread waiter([&] { taken = reply->take(); });
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
      {
        // The waiter cannot get the mutex back between its deadline and the
        // completion at 50 ms.
        std::unique_lock<std::mutex> lock(core->mutex());
        std::this_thread::sleep_until(started + std::chrono::milliseconds(50));
        reply->complete_locked(42, 8);
      }
      waiter.join();
      ASSERT_TRUE(taken.is_error());
      ASSERT_TRUE(taken.error().message().str().find("timed out") != std::string::npos);
    } else {
      std::this_thread::sleep_until(started + std::chrono::milliseconds(50));
      reply->complete(42, 8);
    }
    ASSERT_TRUE(core->timed_out());
    ASSERT_TRUE(stop_requested.load());
    // The late result was never published: its reservation is unchanged and
    // nothing can take it.
    ASSERT_EQ(held(*core).bytes, reserve);
    ASSERT_TRUE(reply->take().is_error());
    reply.reset();
    auto now = held(*core);
    ASSERT_EQ(now.bytes, 0u);
    ASSERT_EQ(now.outstanding, 0u);
    stop_requested = false;
  }
  // In time: handed over, and nothing times out. The deadline is far longer than the 5 ms
  // the reply takes, so a host that stalls this thread for a few milliseconds, as a shared
  // CI runner does, still completes it in time.
  const auto in_time_deadline = std::chrono::seconds(1);
  bool checked = false;
  for (int attempt = 0; attempt < 5 && !checked; ++attempt) {
    auto core = make_core();
    auto generation = core->generation();
    auto ticket = core->acquire(SourceLane::Prefetch, generation, reserve, in_time_deadline);
    ASSERT_OK(ticket);
    auto issued = Clock::now();
    auto reply = std::make_shared<SourceReply<int>>(core, ticket.move_as_ok(), SourceLane::Prefetch, generation);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    if (Clock::now() - issued >= in_time_deadline - std::chrono::milliseconds(100))
      continue;  // the host stalled this thread almost to the deadline; try again
    reply->complete(42, 8);
    auto result = reply->take();
    ASSERT_OK(result);
    ASSERT_EQ(result.ok(), 42);
    ASSERT_TRUE(!core->timed_out());
    reply.reset();
    auto now = held(*core);
    ASSERT_EQ(now.bytes, 0u);
    ASSERT_EQ(now.outstanding, 0u);
    checked = true;
  }
  ASSERT_TRUE(checked);
}

// Replay moves the window base with time, and each move writes the record of
// the block it moves to, read from the node's own block, in the checkpoint's
// batch: history is then served from that window.
TEST(WalletIndexSource, replay_moves_the_window_base_with_its_blocks_record) {
  ChainOptions options;
  // As the fixture source reports them: block n generated at n * 100000.
  options.master_seconds = 100000;
  auto chain = make_chain(24, 1, options);
  auto dir = temporary_directory();
  RemoveOnExit remove{dir};
  ReplayHarness h(chain, 0, dir);
  ASSERT_OK(h.run_until_idle());
  auto* db = tos_wallet_index::wallet_index_db();
  // Seven days before block 24's time: the base is block 17.
  ASSERT_EQ(db->get_window_base().move_as_ok(), 17u);
  auto record = db->window_base_record().move_as_ok();
  ASSERT_TRUE(record && record.value().block == chain->masters.at(17)->id());
  ASSERT_TRUE(db->history_window().is_ok());
}

namespace {
std::shared_ptr<FakeChain> retention_chain() {
  ChainOptions options;
  options.master_seconds = 100000;
  return make_chain(30, 1, options);
}

// A real trusted export and restore at C=17/B=10. The recipient joined at
// C, so no handle below C can move the donor's base one block at a time.
struct TrustedRetentionCase {
  TrustedRetentionCase()
      : chain(retention_chain())
      , donor(temporary_directory())
      , restored(temporary_directory())
      , donor_remove{donor}
      , restored_remove{restored} {
    {
      ReplayHarness h(chain, 17, donor);
      ASSERT_OK(h.run_until_idle());
      ASSERT_EQ(tos_wallet_index::wallet_index_db()->get_window_base().move_as_ok(), 10u);
    }
    auto snapshot = donor + "/snapshot";
    auto made = tos_wallet_index::WalletIndexSnapshotFile::create(donor + "/index", snapshot).move_as_ok();
    tos_wallet_index::WalletIndexSnapshotFile::restore(snapshot, restored + "/index", made.sha256).ensure();
    for (uint32_t seqno = 1; seqno < 17; ++seqno) {
      chain->masters.erase(seqno);
    }
  }
  std::shared_ptr<FakeChain> chain;
  std::string donor, restored;
  RemoveOnExit donor_remove, restored_remove;
};

td::Bits256 chain_account(uint32_t shard_seqno) {
  td::Bits256 account = td::Bits256::zero();
  account.as_slice().copy_from(td::Slice(reinterpret_cast<const char*>(&shard_seqno), sizeof(shard_seqno)));
  return account;
}
}  // namespace

// Retention resumes without historical blocks before the trusted
// checkpoint. Young retained blocks cannot justify a jump; once they have
// expired the checkpoint and exact base record move together and old rows
// are pruned. Authentication uses the observed head, not a replay state
// the recipient might already have pruned.
TEST(WalletIndexSource, a_trusted_restore_resumes_retention_after_the_source_bootstrap_gap) {
  TrustedRetentionCase c;
  {
    ReplayHarness h(c.chain, 23, c.restored);
    ASSERT_OK(h.run_until_idle());
    auto* db = tos_wallet_index::wallet_index_db();
    ASSERT_EQ(db->get_window_base().move_as_ok(), 10u);
    ASSERT_TRUE(db->has_events(chain_account(17)).move_as_ok());
    auto* source = static_cast<ChainVerifySource*>(h.checked.get());
    ASSERT_TRUE(source->ancestor_queries.empty());
  }
  {
    ReplayHarness h(c.chain, 0, c.restored);
    ASSERT_OK(h.run_until_idle());
    auto* db = tos_wallet_index::wallet_index_db();
    ASSERT_EQ(db->replay_checkpoint().move_as_ok().value().committed, master_id(30));
    ASSERT_EQ(db->get_window_base().move_as_ok(), 23u);
    auto record = db->window_base_record().move_as_ok();
    ASSERT_TRUE(record && record.value().block == master_id(23));
    ASSERT_TRUE(db->history_window().is_ok());
    ASSERT_TRUE(!db->has_events(chain_account(17)).move_as_ok());
    ASSERT_TRUE(db->has_events(chain_account(24)).move_as_ok());
    ASSERT_TRUE(h.progress.is_ready(td::Time::now()));
    auto* source = static_cast<ChainVerifySource*>(h.checked.get());
    ASSERT_TRUE(!source->ancestor_queries.empty());
    for (const auto& [head, ancestor] : source->ancestor_queries) {
      ASSERT_EQ(head, master_id(30));
      ASSERT_TRUE(ancestor >= 17 && ancestor < head.seqno());
    }
  }
}

TEST(WalletIndexSource, a_retained_base_must_be_strictly_older_than_the_retention_cutoff) {
  TrustedRetentionCase c;
  ChainVerifySource source(c.chain, {});
  auto exact = 1700000u + tos_wallet_index::kEventRetentionSeconds;
  auto young = find_retained_window_base(source, master_id(30), 30, 10, exact).move_as_ok();
  ASSERT_TRUE(!young);
  ASSERT_TRUE(source.ancestor_queries.empty());
  auto expired = find_retained_window_base(source, master_id(30), 30, 10, exact + 1).move_as_ok();
  ASSERT_TRUE(expired && expired.value().block == master_id(17));
  ASSERT_EQ(source.ancestor_queries.size(), 1u);
}

// The authenticated shortcut only repairs a fully verified index. A
// quarantined or partial import must keep the window its verification is
// checking, even when a newer retained block would be safe for Full.
TEST(WalletIndexSource, only_a_full_index_can_rebase_retention_across_a_source_gap) {
  using tos_wallet_index::VerificationState;
  for (auto state : {VerificationState::Quarantined, VerificationState::Partial, VerificationState::Full}) {
    TrustedRetentionCase c;
    {
      auto db = tos_wallet_index::WalletIndexDb::open(c.restored + "/index").move_as_ok();
      db->begin_batch().ensure();
      db->put_verification_state(state).ensure();
      db->commit_batch().ensure();
    }
    ReplayHarness h(c.chain, 0, c.restored);
    ASSERT_OK(h.run_until_idle());
    auto* db = tos_wallet_index::wallet_index_db();
    ASSERT_EQ(db->get_window_base().move_as_ok(), state == VerificationState::Full ? 23u : 10u);
    ASSERT_TRUE(db->get_verification_state().move_as_ok() == state);
    auto* source = static_cast<ChainVerifySource*>(h.checked.get());
    ASSERT_EQ(source->ancestor_queries.empty(), state != VerificationState::Full);
  }
}

// Malformed records, unapplied blocks and an identity not authenticated by
// the head must never become a pruning base. Exercise the actual replay
// commit boundary, including failure after its shard rows were written.
TEST(WalletIndexSource, an_invalid_retained_candidate_never_commits_a_new_window_base) {
  for (unsigned fault = 0; fault < 6; ++fault) {
    TrustedRetentionCase c;
    ReplayHarness h(c.chain, 0, c.restored);
    auto* source = static_cast<ChainVerifySource*>(h.checked.get());
    auto candidate = source->masterchain_block(17).move_as_ok().value();
    std::string expected;
    switch (fault) {
      case 0:
        candidate.applied = false;
        expected = "requested applied masterchain block";
        break;
      case 1:
        candidate.handle_prev = master_id(15);
        expected = "requested applied masterchain block";
        break;
      case 2:
        candidate.tips.clear();
        expected = "no or too many shard tips";
        break;
      case 3:
        candidate.id.root_hash.as_slice()[0] ^= 1;
        expected = "not an ancestor";
        break;
      case 4: {
        auto foreign = candidate.id;
        foreign.file_hash.as_slice()[0] ^= 1;
        source->ancestor_overrides[17] = foreign;
        expected = "not an ancestor";
        break;
      }
      case 5:
        source->errors[17] = "retained fixture read failure";
        expected = "retained fixture read failure";
        break;
    }
    source->overrides[17] = candidate;
    auto failed = h.run_until_idle();
    ASSERT_TRUE(failed.is_error() && failed.message().str().find(expected) != std::string::npos);
    auto* db = tos_wallet_index::wallet_index_db();
    ASSERT_EQ(db->get_window_base().move_as_ok(), 10u);
    ASSERT_EQ(db->window_base_record().move_as_ok().value().block, master_id(10));
    ASSERT_TRUE(db->replay_checkpoint().move_as_ok().value().committed.seqno() < 24);
  }
}

// A missing probe cannot stand in for a block. Sparse retention may leave
// extra history, but the chosen bound still names a held, expired ancestor
// and never jumps to a young block on the other side of a hole.
TEST(WalletIndexSource, sparse_retention_only_rebases_to_a_held_expired_ancestor) {
  TrustedRetentionCase c;
  for (uint32_t seqno : {18u, 21u, 23u}) {
    c.chain->masters.erase(seqno);
  }
  ChainVerifySource source(c.chain, {});
  auto record = find_retained_window_base(source, master_id(30), 30, 10, 3000000).move_as_ok();
  ASSERT_TRUE(record && record.value().block == master_id(22));
  ASSERT_TRUE(source.probes.size() <= 32);
  ASSERT_TRUE(c.chain->masters.count(record.value().block.seqno()) == 1);
  ASSERT_TRUE(record.value().block.seqno() * 100000 < 3000000 - tos_wallet_index::kEventRetentionSeconds);
  c.chain->masters.erase(22);
  source.probes.clear();
  record = find_retained_window_base(source, master_id(30), 30, 10, 3000000).move_as_ok();
  ASSERT_TRUE(record && record.value().block == master_id(20));
  ASSERT_TRUE(source.probes.size() <= 32);
}

TEST(WalletIndexSource, retained_base_search_is_bounded_and_cancellable) {
  ChainVerifySource source(std::make_shared<FakeChain>(), {});
  const uint32_t last = std::numeric_limits<int32_t>::max();
  ASSERT_TRUE(master_id(last).is_valid_full());
  auto missing = find_retained_window_base(source, master_id(last), last, 0, last).move_as_ok();
  ASSERT_TRUE(!missing);
  ASSERT_TRUE(!source.probes.empty() && source.probes.size() <= 32);
  source.probes.clear();
  std::atomic<bool> cancelled{true};
  auto interrupted = find_retained_window_base(source, master_id(last), last, 0, last, &cancelled);
  ASSERT_TRUE(interrupted.is_error() && interrupted.error().message().str().find("interrupted") != std::string::npos);
  ASSERT_TRUE(source.probes.empty());
}
