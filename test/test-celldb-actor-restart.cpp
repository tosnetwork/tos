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

// Actor/restart regression coverage for CellDb streaming-import rollback
// manifests. These tests intentionally use the real CellDb actor wrapper
// and RocksDB-backed storage, then restart the actor against the same DB
// path so startup recovery runs through CellDbIn::start_up().

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "td/actor/actor.h"
#include "td/db/RocksDb.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/port/FileFd.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "validator/db/celldb.hpp"
#include "validator/state-download-buffer.h"
#include "validator/validator.h"
#include "vm/cells/CellBuilder.h"
#include "vm/cells/DataCell.h"
#include "vm/db/CellStorage.h"
#include "vm/db/DynamicBagOfCellsDb.h"

namespace tos::validator {

class FailSecondPinBatchRead final : public td::PrefixedKeyValue {
 public:
  explicit FailSecondPinBatchRead(std::shared_ptr<td::KeyValue> db) : td::PrefixedKeyValue(db, ""), db_(std::move(db)) {
  }

  td::Result<GetStatus> get(td::Slice key, std::string& value) override {
    if (td::begins_with(key, "tos-celldb-streaming-import-pin-journal/head/") && ++head_reads_ == 2) {
      return td::Status::Error("injected second pin batch read failure");
    }
    return td::PrefixedKeyValue::get(key, value);
  }

  td::Status merge(td::Slice key, td::Slice value) override {
    return db_->merge(key, value);
  }

 private:
  std::shared_ptr<td::KeyValue> db_;
  unsigned head_reads_ = 0;
};

struct CellDbActorTestAccess {
  static void pause_automatic_gc(td::actor::ActorId<CellDb> db, td::Promise<td::Unit> promise) {
    td::actor::send_lambda(db, [db, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, promise = std::move(promise)]() mutable {
        inner.get_actor_unsafe().pause_gc_for_import();
        promise.set_value(td::Unit{});
      });
    });
  }

  static void gc(td::actor::ActorId<CellDb> db, BlockIdExt block) {
    td::actor::send_lambda(
        db, [db, block] { td::actor::send_closure(db.get_actor_unsafe().cell_db_, &CellDbIn::gc_cont2, block); });
  }

  static void inject_pin_cleanup_failure(td::actor::ActorId<CellDb> db, td::Promise<td::Unit> promise) {
    td::actor::send_lambda(db, [db, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, promise = std::move(promise)]() mutable {
        auto& actor = inner.get_actor_unsafe();
        actor.cell_db_ = std::make_shared<FailSecondPinBatchRead>(actor.cell_db_);
        promise.set_value(td::Unit{});
      });
    });
  }

  static void pin_cleanup_failed(td::actor::ActorId<CellDb> db, td::Promise<bool> promise) {
    td::actor::send_lambda(db, [db, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, promise = std::move(promise)]() mutable {
        promise.set_value(bool{inner.get_actor_unsafe().streaming_pin_cleanup_failed_});
      });
    });
  }

  static void try_migration(td::actor::ActorId<CellDb> db, vm::Cell::Hash hash, td::Promise<bool> promise) {
    td::actor::send_lambda(db, [db, hash, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, hash, promise = std::move(promise)]() mutable {
        auto& actor = inner.get_actor_unsafe();
        actor.migrate_cell(td::Bits256{hash.bits()});
        actor.migrate_cells();
        std::string value;
        auto result = actor.cell_db_->get(hash.as_slice(), value);
        if (result.is_error()) {
          promise.set_error(result.move_as_error());
        } else if (result.ok() != td::KeyValue::GetStatus::Ok || value.size() < sizeof(td::int32)) {
          promise.set_error(td::Status::Error("missing CellDb migration fixture"));
        } else {
          td::int32 tag;
          std::memcpy(&tag, value.data(), sizeof(tag));
          promise.set_value(tag == -1);
        }
      });
    });
  }

  static void read_stored_cell(td::actor::ActorId<CellDb> db, vm::Cell::Hash hash, td::Promise<std::string> promise) {
    td::actor::send_lambda(db, [db, hash, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, hash, promise = std::move(promise)]() mutable {
        std::string value;
        auto result = inner.get_actor_unsafe().cell_db_->get(hash.as_slice(), value);
        if (result.is_error()) {
          promise.set_error(result.move_as_error());
        } else if (result.ok() == td::KeyValue::GetStatus::NotFound) {
          promise.set_error(td::Status::Error("missing serialized CellDb cell"));
        } else {
          promise.set_value(std::move(value));
        }
      });
    });
  }

  static void pin_count(td::actor::ActorId<CellDb> db, td::Promise<td::uint64> promise) {
    td::actor::send_lambda(db, [db, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, promise = std::move(promise)]() mutable {
        td::uint64 total = 0;
        auto result = inner.get_actor_unsafe().cell_db_->for_each_in_range(
            "tos-celldb-streaming-import-pin-journal/head/", "tos-celldb-streaming-import-pin-journal/head0",
            [&total](td::Slice, td::Slice value) {
              td::uint64 pins = 0;
              if (value.size() != sizeof(pins)) {
                return td::Status::Error("invalid test pin journal count");
              }
              std::memcpy(&pins, value.data(), sizeof(pins));
              total += pins;
              return td::Status::OK();
            });
        if (result.is_error()) {
          promise.set_error(std::move(result));
        } else {
          promise.set_value(std::move(total));
        }
      });
    });
  }

  static void refcount(td::actor::ActorId<CellDb> db, vm::Cell::Hash hash, td::Promise<td::int32> promise) {
    td::actor::send_lambda(db, [db, hash, promise = std::move(promise)]() mutable {
      auto inner = db.get_actor_unsafe().cell_db_.get();
      td::actor::send_lambda(inner, [inner, hash, promise = std::move(promise)]() mutable {
        vm::CellLoader loader(inner.get_actor_unsafe().cell_db_->snapshot());
        auto result = loader.load_refcnt(hash.as_slice());
        if (result.is_error()) {
          promise.set_error(result.move_as_error());
        } else if (result.ok().status != vm::CellLoader::LoadResult::Ok) {
          promise.set_value(td::int32{0});
        } else {
          promise.set_value(result.ok().refcnt());
        }
      });
    });
  }
};

}  // namespace tos::validator

namespace {

#define EXPECT_TRUE(cond)                                                                              \
  do {                                                                                                 \
    if (!(cond)) {                                                                                     \
      std::fprintf(stderr, "FAIL %s:%d  expected true: %s\n", __FILE__, __LINE__, #cond);              \
      std::exit(1);                                                                                    \
    }                                                                                                  \
  } while (0)

#define EXPECT_FALSE(cond)                                                                             \
  do {                                                                                                 \
    if (cond) {                                                                                        \
      std::fprintf(stderr, "FAIL %s:%d  expected false: %s\n", __FILE__, __LINE__, #cond);             \
      std::exit(1);                                                                                    \
    }                                                                                                  \
  } while (0)

void expect_status_ok(td::Status status, const char* what) {
  if (status.is_error()) {
    std::fprintf(stderr, "FAIL %s: %s\n", what, status.to_string().c_str());
    std::exit(1);
  }
}

template <class T>
T expect_result_ok(td::Result<T> result, const char* what) {
  if (result.is_error()) {
    auto error = result.move_as_error();
    std::fprintf(stderr, "FAIL %s: %s\n", what, error.to_string().c_str());
    std::exit(1);
  }
  return result.move_as_ok();
}

std::string unique_tmp_root(td::Slice suffix) {
  return expect_result_ok(td::mkdtemp("", "tos-test-celldb-" + suffix.str() + "-"), "create unique test directory");
}

td::Ref<tos::validator::ValidatorManagerOptions> make_options(bool v2 = false) {
  auto opts = tos::validator::ValidatorManagerOptions::create(tos::BlockIdExt{}, tos::BlockIdExt{},
                                                              /*allow_blockchain_init=*/false,
                                                              /*sync_blocks_before=*/0.0,
                                                              /*block_ttl=*/0.0,
                                                              /*state_ttl=*/0.0,
                                                              /*archive_ttl=*/0.0,
                                                              /*key_proof_ttl=*/0.0,
                                                              /*initial_sync_disabled=*/true);
  auto& writable = opts.write();
  writable.set_disable_rocksdb_stats(true);
  writable.set_celldb_compress_depth(0);
  writable.set_celldb_in_memory(false);
  writable.set_celldb_v2(v2);
  if (v2) {
    writable.set_celldb_cache_size(16U << 20);
    writable.set_celldb_cache_min_size(16U << 20);
  }
  writable.set_celldb_disable_bloom_filter(true);
  writable.set_permanent_celldb(false);
  writable.set_catchain_broadcast_speed_multiplier(1.0);
  return opts;
}

td::Ref<vm::DataCell> make_test_cell() {
  vm::CellBuilder cb;
  const char payload[] = "cell-db-actor-restart-rollback-regression";
  cb.store_bytes(payload, sizeof(payload) - 1);
  auto cell = cb.finalize();
  auto data_cell = td::Ref<vm::DataCell>{cell};
  EXPECT_TRUE(data_cell.not_null());
  return data_cell;
}

std::string serialize_imported_cell_value(const td::Ref<vm::DataCell>& cell) {
  EXPECT_TRUE(cell.not_null());
  return vm::CellStorer::serialize_value(/*refcnt=*/1, cell, /*as_boc=*/false);
}

tos::BlockIdExt make_test_block_id(td::uint32 seqno, const vm::Cell::Hash& hash) {
  return tos::BlockIdExt{tos::masterchainId, tos::shardIdAll, seqno, hash.bits(), tos::FileHash::zero()};
}

bool path_exists(const std::string& path) {
  return td::stat(path).is_ok();
}

std::string write_rollback_manifest(const std::string& persistent_state_dir, const vm::Cell::Hash& hash,
                                    td::Slice serialized_value, td::Slice name, td::uint32 records = 1) {
  expect_status_ok(td::mkpath(persistent_state_dir + "/", 0700), "mk persistent-state dir");
  auto path = persistent_state_dir + "/" + name.str() + ".celldb-rollback.test.partial";
  auto fd = expect_result_ok(td::FileFd::open(path,
                                             td::FileFd::Flags::Write |
                                                 td::FileFd::Flags::Create |
                                                 td::FileFd::Flags::Truncate),
                             "open rollback manifest");

  constexpr td::uint32 header_size = static_cast<td::uint32>(vm::Cell::hash_bytes + sizeof(td::uint32));
  std::array<char, header_size> header{};
  std::memcpy(header.data(), hash.as_slice().data(), vm::Cell::hash_bytes);
  auto len = static_cast<td::uint32>(serialized_value.size());
  std::memcpy(header.data() + vm::Cell::hash_bytes, &len, sizeof(len));
  for (td::uint32 i = 0; i < records; ++i) {
    expect_status_ok(fd.write_all(td::Slice(header.data(), header.size())), "write rollback manifest header");
    expect_status_ok(fd.write_all(serialized_value), "write rollback manifest cell value");
  }
  expect_status_ok(fd.sync(), "sync rollback manifest");
  fd.close();
  return path;
}

void append_trailing_partial_manifest_record(const std::string& manifest_path) {
  auto fd = expect_result_ok(td::FileFd::open(manifest_path,
                                             td::FileFd::Flags::Write |
                                                 td::FileFd::Flags::Append),
                             "open rollback manifest for trailing partial append");
  const char partial[] = "partial-record-crash";
  expect_status_ok(fd.write_all(td::Slice(partial, sizeof(partial) - 1)), "append trailing partial manifest bytes");
  expect_status_ok(fd.sync(), "sync trailing partial manifest bytes");
  fd.close();
}

void write_adopted_marker(const std::string& manifest_path, td::uint64 cells, td::uint64 bytes) {
  auto marker_path = manifest_path + ".adopted";
  auto fd = expect_result_ok(td::FileFd::open(marker_path,
                                             td::FileFd::Flags::Write |
                                                 td::FileFd::Flags::Create |
                                                 td::FileFd::Flags::Truncate),
                             "open adopted marker");
  auto payload = std::string("adopted\ncells=") + std::to_string(cells) +
                 "\nbytes=" + std::to_string(bytes) + "\n";
  expect_status_ok(fd.write_all(td::Slice(payload.data(), payload.size())), "write adopted marker");
  expect_status_ok(fd.sync(), "sync adopted marker");
  fd.close();
}

class CellDbActorSession {
 public:
  CellDbActorSession(std::string db_path, td::Ref<tos::validator::ValidatorManagerOptions> opts)
      : db_path_(std::move(db_path)), opts_(std::move(opts)), scheduler_({1}) {
    scheduler_.run_in_context([&] {
      cell_db_ = td::actor::create_actor<tos::validator::CellDb>(
          "test-celldb", td::actor::ActorId<tos::validator::RootDb>{}, db_path_, opts_);
      cell_db_id_ = cell_db_.get();
    });
  }

  CellDbActorSession(const CellDbActorSession&) = delete;
  CellDbActorSession& operator=(const CellDbActorSession&) = delete;

  ~CellDbActorSession() {
    stop();
  }

  td::Result<std::unique_ptr<tos::validator::CellDbStreamingWriter>> create_writer() {
    return ask<std::unique_ptr<tos::validator::CellDbStreamingWriter>>(
        [&](td::Promise<std::unique_ptr<tos::validator::CellDbStreamingWriter>> promise) {
          td::actor::send_closure(cell_db_id_,
                                  &tos::validator::CellDb::create_celldb_streaming_writer_unsafe_for_tests_only,
                                  std::move(promise));
        });
  }

  td::Result<std::shared_ptr<vm::CellDbReader>> get_reader() {
    return ask<std::shared_ptr<vm::CellDbReader>>(
        [&](td::Promise<std::shared_ptr<vm::CellDbReader>> promise) {
          td::actor::send_closure(cell_db_id_, &tos::validator::CellDb::get_cell_db_reader, std::move(promise));
        });
  }

  td::Result<td::Ref<vm::DataCell>> store_cell(tos::BlockIdExt block_id, td::Ref<vm::Cell> cell) {
    return ask<td::Ref<vm::DataCell>>(
        [&, block_id, cell = std::move(cell)](td::Promise<td::Ref<vm::DataCell>> promise) mutable {
          td::actor::send_closure(cell_db_id_, &tos::validator::CellDb::store_cell, block_id, std::move(cell),
                                  vm::StoreCellHint{}, std::move(promise));
        });
  }

  void check_interleaved_rollback(const std::string& db_path, const std::string& manifest_dir,
                                  td::Ref<vm::DataCell> external) {
    using tos::validator::CellDbIn;
    td::actor::ActorOwn<CellDbIn> inner;
    scheduler_.run_in_context([&] {
      inner = td::actor::create_actor<CellDbIn>("rollback-under-test", td::actor::ActorId<tos::validator::RootDb>{},
                                                cell_db_id_, db_path, opts_);
    });
    auto reader = [&] {
      return expect_result_ok(ask<std::shared_ptr<vm::CellDbReader>>([&](auto promise) {
                                td::actor::send_closure(inner, &CellDbIn::get_cell_db_reader, std::move(promise));
                              }),
                              "get rollback reader");
    };
    auto old = reader();
    auto hash = external->get_hash();
    EXPECT_TRUE(old->load_cell(hash.as_slice()).is_ok());
    auto value = serialize_imported_cell_value(external);
    constexpr auto records = tos::validator::kMaxImportActorBatchCells + 1;
    auto manifest = write_rollback_manifest(manifest_dir, hash, value, "multi", records);
    auto bytes = records * (vm::Cell::hash_bytes + sizeof(td::uint32) + value.size());
    auto ordinary = vm::CellBuilder().store_long(91, 8).finalize();
    expect_result_ok(ask<td::Ref<vm::DataCell>>([&](auto promise) {
                       // Queue the ordinary store behind batch one and ahead of its continuation.
                       td::actor::send_closure_later(inner, &CellDbIn::rollback_streaming_import_manifest, manifest,
                                                     records, bytes, "reader isolation test", false);
                       td::actor::send_closure_later(
                           inner, &CellDbIn::store_cell, make_test_block_id(1, ordinary->get_hash()),
                           td::Ref<vm::Cell>{ordinary}, vm::StoreCellHint{}, std::move(promise));
                     }),
                     "store during rollback");
    run_until([&] { return !path_exists(manifest); }, "completed rollback");
    auto current = reader();
    EXPECT_TRUE(old->load_cell(hash.as_slice()).is_ok());
    EXPECT_TRUE(old->load_cell(ordinary->get_hash().as_slice()).is_error());
    EXPECT_TRUE(current->load_cell(hash.as_slice()).is_error());
    EXPECT_TRUE(current->load_cell(ordinary->get_hash().as_slice()).is_ok());
    scheduler_.run_in_context([&] { inner.reset(); });
  }

  td::Result<tos::validator::PersistentStateImportResult> import_with_expected_root(
      const std::string& path, td::Ref<vm::DataCell> root, const vm::Cell::Hash& expected_root) {
    auto boc = expect_result_ok(vm::std_boc_serialize(root), "serialize fixture");
    auto fd = expect_result_ok(td::FileFd::open(path, td::FileFd::Create | td::FileFd::Write), "open fixture");
    expect_status_ok(fd.write_all(boc.as_slice()), "write fixture");
    fd.close();
    return import_file(path, boc.size(), expected_root);
  }

  td::Result<tos::validator::PersistentStateImportResult> import_file(const std::string& path, td::uint64 size,
                                                                      const vm::Cell::Hash& expected_root) {
    tos::validator::PersistentStateImportRequest request;
    request.tempfile_path = path;
    request.file_size = size;
    request.expected_root_hash = expected_root.bits();
    return ask<tos::validator::PersistentStateImportResult>([&](auto promise) {
      td::actor::send_closure(cell_db_id_, &tos::validator::CellDb::import_persistent_state_streaming,
                              std::move(request), std::move(promise));
    });
  }

  tos::validator::PersistentStateImportResult import(const std::string& path, td::Ref<vm::DataCell> root) {
    auto result = expect_result_ok(import_with_expected_root(path, root, root->get_hash()), "import snapshot");
    EXPECT_TRUE(expect_result_ok(get_reader(), "reader after import")->load_cell(root->get_hash().as_slice()).is_ok());
    return result;
  }

  void import_then_rollback(const std::string& path, td::Ref<vm::DataCell> root) {
    auto result = import(path, root);
    scheduler_.run_in_context([&] { result.gc_lease.reset(); });
    run_until(
        [&] {
          auto reader = expect_result_ok(get_reader(), "reader after rollback");
          return reader->load_cell(root->get_hash().as_slice()).is_error();
        },
        "rollback of new root");
  }

  void abandon_import(tos::validator::PersistentStateImportResult result) {
    scheduler_.run_in_context([&] { result.gc_lease.reset(); });
  }

  void adopt_import(tos::BlockIdExt block, tos::validator::PersistentStateImportResult result) {
    expect_result_ok(store_cell(block, result.hash_only_root), "store imported root");
    scheduler_.run_in_context([&] { result.gc_lease->release_after_root_store_committed(); });
  }

  bool try_migration(const vm::Cell::Hash& hash) {
    return expect_result_ok(ask<bool>([&](auto promise) {
                              tos::validator::CellDbActorTestAccess::try_migration(cell_db_id_, hash,
                                                                                   std::move(promise));
                            }),
                            "try CellDb migration at an import boundary");
  }

  void inject_pin_cleanup_failure() {
    expect_result_ok(ask<td::Unit>([&](auto promise) {
                       tos::validator::CellDbActorTestAccess::inject_pin_cleanup_failure(cell_db_id_,
                                                                                         std::move(promise));
                     }),
                     "install second-batch failure");
  }

  void wait_for_pin_cleanup_failure() {
    run_until(
        [&] {
          return expect_result_ok(ask<bool>([&](auto promise) {
                                    tos::validator::CellDbActorTestAccess::pin_cleanup_failed(cell_db_id_,
                                                                                              std::move(promise));
                                  }),
                                  "read pin cleanup outcome");
        },
        "pin cleanup failure after first batch");
  }

  void pause_automatic_gc() {
    expect_result_ok(ask<td::Unit>([&](auto promise) {
                       tos::validator::CellDbActorTestAccess::pause_automatic_gc(cell_db_id_, std::move(promise));
                     }),
                     "pause timer-driven GC in the fixture without a RootDb");
  }

  void collect(tos::BlockIdExt block, const vm::Cell::Hash& root_hash) {
    scheduler_.run_in_context([&] { tos::validator::CellDbActorTestAccess::gc(cell_db_id_, block); });
    run_until([&] { return refcount(root_hash) == 0; }, "garbage collection of old root");
  }

  std::string read_stored_cell(const vm::Cell::Hash& hash) {
    return expect_result_ok(ask<std::string>([&](auto promise) {
                              tos::validator::CellDbActorTestAccess::read_stored_cell(cell_db_id_, hash,
                                                                                      std::move(promise));
                            }),
                            "read stored CellDb value with the standard merge operator");
  }

  td::uint64 pin_count() {
    return expect_result_ok(ask<td::uint64>([&](auto promise) {
                              tos::validator::CellDbActorTestAccess::pin_count(cell_db_id_, std::move(promise));
                            }),
                            "read durable import pin count");
  }

  td::int32 refcount(const vm::Cell::Hash& hash) {
    return expect_result_ok(ask<td::int32>([&](auto promise) {
                              tos::validator::CellDbActorTestAccess::refcount(cell_db_id_, hash, std::move(promise));
                            }),
                            "read CellDb reference count");
  }

  void stop() {
    if (stopped_) {
      return;
    }
    stopped_ = true;
    scheduler_.run_in_context([&] {
      cell_db_.reset();
      td::actor::SchedulerContext::get().stop();
    });
    scheduler_.run();
  }

 private:
  template <class T, class Send>
  td::Result<T> ask(Send send) {
    std::optional<td::Result<T>> result;
    scheduler_.run_in_context([&] {
      auto promise = td::PromiseCreator::lambda([&](td::Result<T> r) mutable {
        result.emplace(std::move(r));
      });
      send(std::move(promise));
    });
    run_until([&] { return result.has_value(); }, "CellDb actor promise");
    return std::move(*result);
  }

  void run_until(const std::function<bool()>& done, const char* what) {
    auto deadline = td::Timestamp::in(30.0);
    while (!done()) {
      if (deadline.is_in_past()) {
        std::fprintf(stderr, "FAIL timeout waiting for %s\n", what);
        std::exit(1);
      }
      if (!scheduler_.run(1) && !done()) {
        std::fprintf(stderr, "FAIL scheduler stopped before %s\n", what);
        std::exit(1);
      }
    }
  }

  std::string db_path_;
  td::Ref<tos::validator::ValidatorManagerOptions> opts_;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<tos::validator::CellDb> cell_db_;
  td::actor::ActorId<tos::validator::CellDb> cell_db_id_;
  bool stopped_ = false;
};

void store_cell_through_actor_writer(const std::string& db_path,
                                     const td::Ref<tos::validator::ValidatorManagerOptions>& opts,
                                     const td::Ref<vm::DataCell>& cell) {
  CellDbActorSession session(db_path, opts);
  auto writer = expect_result_ok(session.create_writer(), "create test CellDb streaming writer");
  expect_status_ok(writer->begin_batch(), "begin CellDb writer batch");
  expect_status_ok(writer->store_cell(cell), "store CellDb test cell");
  expect_status_ok(writer->commit_batch(), "commit CellDb writer batch");
  writer.reset();
  session.stop();
}

bool load_cell_after_actor_restart(const std::string& db_path,
                                   const td::Ref<tos::validator::ValidatorManagerOptions>& opts,
                                   const vm::Cell::Hash& hash) {
  CellDbActorSession session(db_path, opts);
  auto reader = expect_result_ok(session.get_reader(), "get CellDb reader after restart");
  auto loaded = reader->load_cell(hash.as_slice());
  session.stop();
  return loaded.is_ok() && loaded.ok().not_null() && loaded.ok()->get_hash() == hash;
}

void prepare_temp_roots(const std::string& root, std::string& db_path, std::string& persistent_state_dir) {
  db_path = root + "/celldb/";
  auto tempfile_root = root + "/tmp";
  persistent_state_dir = tempfile_root + "/persistent-state";
  expect_status_ok(td::mkpath(db_path, 0700), "mk CellDb path");
  expect_status_ok(td::mkpath(persistent_state_dir + "/", 0700), "mk persistent-state path");
  tos::validator::fullnode::set_persistent_state_tempfile_dir(tempfile_root);
}

void test_streaming_cell_content_check() {
  auto cell = make_test_cell();
  auto raw = vm::CellStorer::serialize_value(1, cell, false);
  auto wrapped = vm::CellStorer::serialize_value(3, cell, true);
  auto other = vm::CellBuilder().store_long(99, 8).finalize();
  EXPECT_FALSE(
      expect_result_ok(vm::CellStorer::same_streaming_cell(wrapped, vm::CellStorer::serialize_value(1, other, false)),
                       "compare different mixed-format cells"));
  EXPECT_FALSE(
      expect_result_ok(vm::CellStorer::same_streaming_cell(vm::CellStorer::serialize_value(3, other, false), raw),
                       "compare different raw cells"));
  EXPECT_TRUE(vm::CellStorer::same_streaming_cell(wrapped + "trailing", raw).is_error());
}

void test_large_streaming_duplicate_decodes_only_root_payload() {
  std::vector<td::Ref<vm::Cell>> level;
  const std::string payload(120, 'a');
  for (int i = 0; i < 65536; ++i) {
    level.push_back(vm::CellBuilder().store_long(i, 16).store_bytes(payload).finalize());
  }
  while (level.size() > 1) {
    std::vector<td::Ref<vm::Cell>> parents;
    for (size_t i = 0; i < level.size(); i += 4) {
      vm::CellBuilder parent;
      for (size_t child = i; child < i + 4; ++child) {
        parent.store_ref(level[child]);
      }
      parents.push_back(parent.finalize());
    }
    level = std::move(parents);
  }
  td::Ref<vm::DataCell> root{level.front()};
  auto bytes = expect_result_ok(vm::std_boc_serialize(root, vm::BagOfCells::WithIndex | vm::BagOfCells::WithCRC32C),
                                "serialize wide BoC");
  EXPECT_TRUE(bytes.size() > (4 << 20));
  auto compact =
      expect_result_ok(vm::BagOfCells::deserialize_compact_root(bytes.as_slice(), 32 << 20), "verify wide BoC");
  EXPECT_TRUE(compact->get_hash() == root->get_hash());
  EXPECT_FALSE(compact->get_ref(0)->is_loaded());
  EXPECT_TRUE(vm::BagOfCells::deserialize_compact_root(bytes.as_slice(), 64 << 10).is_error());
  EXPECT_TRUE(expect_result_ok(vm::CellStorer::same_streaming_cell(vm::CellStorer::serialize_value(3, root, true),
                                                                   vm::CellStorer::serialize_value(1, root, false)),
                               "compare large legacy BoC to raw cell"));
}

void test_compact_streaming_duplicate_preserves_sparse_merkle_levels() {
  auto first = make_test_cell();
  auto second = vm::CellBuilder().store_long(99, 8).finalize();
  auto sparse = vm::CellBuilder()
                    .store_long(static_cast<int>(vm::Cell::SpecialType::PrunnedBranch), 8)
                    .store_long(0b101, 8)
                    .store_bytes(first->get_hash().as_slice())
                    .store_bytes(second->get_hash().as_slice())
                    .store_long(12, 16)
                    .store_long(9, 16)
                    .finalize(true);
  auto proof = vm::CellBuilder::create_merkle_proof(sparse);
  auto bytes = expect_result_ok(vm::std_boc_serialize(proof, vm::BagOfCells::WithIntHashes), "serialize sparse proof");
  auto compact =
      expect_result_ok(vm::BagOfCells::deserialize_compact_root(bytes.as_slice(), 1 << 20), "verify sparse proof");
  auto child = compact->get_ref(0);
  EXPECT_FALSE(child->is_loaded());
  EXPECT_TRUE(child->get_level_mask() == sparse->get_level_mask());
  for (unsigned level = 0; level <= vm::Cell::max_level; ++level) {
    EXPECT_TRUE(child->get_hash(level) == sparse->get_hash(level));
    EXPECT_TRUE(child->get_depth(level) == sparse->get_depth(level));
    EXPECT_TRUE(compact->get_hash(level) == proof->get_hash(level));
    EXPECT_TRUE(compact->get_depth(level) == proof->get_depth(level));
  }
  EXPECT_TRUE(expect_result_ok(vm::CellStorer::same_streaming_cell(vm::CellStorer::serialize_value(3, proof, true),
                                                                   vm::CellStorer::serialize_value(1, proof, false)),
                               "compare sparse proof across stored formats"));
}

void test_compact_decoder_refuses_invalid_input() {
  auto root = vm::CellBuilder().store_ref(make_test_cell()).finalize();
  auto valid = expect_result_ok(vm::std_boc_serialize(root, vm::BagOfCells::WithCRC32C), "serialize compact fixture");
  const auto expect_error = [](td::Slice data, td::uint64 budget, std::string_view expected) {
    auto result = vm::BagOfCells::deserialize_compact_root(data, budget);
    EXPECT_TRUE(result.is_error());
    EXPECT_TRUE(result.error().message().str().find(expected) != std::string::npos);
  };
  expect_error(valid.as_slice(), 0, "metadata budget exceeded");
  expect_error(valid.as_slice().str() + "x", 4096, "trailing bytes");
  auto corrupted = valid.as_slice().str();
  corrupted.back() ^= 1;
  expect_error(corrupted, 4096, "CRC32C mismatch");
  expect_error(valid.as_slice().substr(0, valid.size() - 1), 4096, "not enough bytes");
  vm::BagOfCells multiple;
  multiple.add_root(root);
  multiple.add_root(make_test_cell());
  expect_status_ok(multiple.import_cells(), "build compact fixture with two roots");
  auto encoded = expect_result_ok(multiple.serialize_to_slice(), "serialize compact fixture with two roots");
  expect_error(encoded, 4096, "more root cells");
}

void test_import_preserves_shared_cell(bool v2, bool as_boc) {
  std::string db_path, manifest_dir;
  auto dir = unique_tmp_root(as_boc ? "shared-boc" : "shared-raw");
  prepare_temp_roots(dir, db_path, manifest_dir);
  auto opts = make_options(v2);
  auto child = make_test_cell();
  auto shared = vm::CellBuilder().store_ref(child).finalize();
  auto value = vm::CellStorer::serialize_value(3, shared, as_boc);
  {
    CellDbActorSession session(db_path, opts);
    auto writer = expect_result_ok(session.create_writer(), "create fixture writer");
    expect_status_ok(writer->begin_batch(), "begin fixture");
    expect_status_ok(writer->store_cell(child), "seed child");
    expect_status_ok(writer->store_cell(shared->get_hash().as_slice(), value), "seed shared cell");
    expect_status_ok(writer->commit_batch(), "commit fixture");
    writer.reset();
    session.import_then_rollback(manifest_dir + "/shared.boc", vm::CellBuilder().store_ref(shared).finalize());
  }
  {
    CellDbActorSession session(db_path, opts);
    EXPECT_TRUE(session.read_stored_cell(shared->get_hash()) == value);
  }
  td::rmrf(dir).ignore();
}

void test_ordinary_store_during_rollback(bool v2) {
  std::string db_path, manifest_dir;
  auto root = unique_tmp_root("interleaved");
  prepare_temp_roots(root, db_path, manifest_dir);
  auto opts = make_options(v2);
  auto external = make_test_cell();
  store_cell_through_actor_writer(db_path, opts, external);
  auto parent_path = root + "/parent/";
  expect_status_ok(td::mkpath(parent_path, 0700), "create parent DB path");
  {
    CellDbActorSession session(parent_path, opts);
    session.check_interleaved_rollback(db_path, manifest_dir, external);
  }
  td::rmrf(root).ignore();
}

void test_import_adopt_and_gc(bool v2, bool shared_with_old_root) {
  auto dir = unique_tmp_root(shared_with_old_root ? td::Slice("adopt-old-shared") : td::Slice("adopt-diamond"));
  std::string db_path, manifest_dir;
  prepare_temp_roots(dir, db_path, manifest_dir);
  auto opts = make_options(v2);
  auto shared = make_test_cell();
  const std::string payload(48, 's');
  auto first = vm::CellBuilder().store_long(1, 8).store_bytes(payload).store_ref(shared).finalize();
  auto second = vm::CellBuilder().store_long(2, 8).store_bytes(payload).store_ref(shared).finalize();
  vm::CellBuilder root_builder;
  root_builder.store_long(3, 8).store_bytes(payload).store_ref(second);
  if (!shared_with_old_root) {
    root_builder.store_ref(first);
  }
  auto root = root_builder.finalize();
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    const auto old = make_test_block_id(1, first->get_hash());
    if (shared_with_old_root) {
      expect_result_ok(session.store_cell(old, first), "store original owner");
    }
    session.adopt_import(make_test_block_id(2, root->get_hash()), session.import(manifest_dir + "/adopt.boc", root));
    EXPECT_TRUE(session.refcount(shared->get_hash()) == 2);
    if (shared_with_old_root) {
      session.collect(old, first->get_hash());
    }
  }
  {
    CellDbActorSession reopened(db_path, opts);
    reopened.pause_automatic_gc();
    auto reader = expect_result_ok(reopened.get_reader(), "fresh reader after collection and restart");
    EXPECT_TRUE(reopened.refcount(shared->get_hash()) == (shared_with_old_root ? 1 : 2));
    std::vector<td::Ref<vm::Cell>> pending{root};
    while (!pending.empty()) {
      auto expected = std::move(pending.back());
      pending.pop_back();
      auto actual = expect_result_ok(reader->load_cell(expected->get_hash().as_slice()), "walk adopted DAG after GC");
      auto loaded = expect_result_ok(actual->load_cell(), "load adopted DAG node");
      EXPECT_TRUE(loaded.data_cell->get_hash() == expected->get_hash());
      for (unsigned i = 0; i < loaded.data_cell->size_refs(); ++i) {
        pending.push_back(loaded.data_cell->get_ref(i));
      }
    }
    reopened.collect(make_test_block_id(2, root->get_hash()), root->get_hash());
    EXPECT_TRUE(reopened.refcount(shared->get_hash()) == 0);
  }
  td::rmrf(dir).ignore();
}

void test_wrong_snapshot_root(bool v2) {
  const auto dir = unique_tmp_root("wrong-snapshot-root");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  auto child = make_test_cell();
  auto root = vm::CellBuilder().store_ref(child).finalize();
  const auto file = tempfile_dir + "/wrong-root.boc";
  auto opts = make_options(v2);
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    auto result = session.import_with_expected_root(file, root, child->get_hash());
    EXPECT_TRUE(result.is_error());
    EXPECT_TRUE(result.error().message().str().find("root hash mismatch") != std::string::npos);
    EXPECT_TRUE(session.refcount(root->get_hash()) == 0);
    EXPECT_TRUE(session.refcount(child->get_hash()) == 0);
    const auto block = make_test_block_id(1, root->get_hash());
    session.adopt_import(block, session.import(file, root));
    EXPECT_TRUE(session.refcount(root->get_hash()) == 1);
    EXPECT_TRUE(session.refcount(child->get_hash()) == 1);
    session.collect(block, root->get_hash());
    EXPECT_TRUE(session.refcount(child->get_hash()) == 0);
  }
  td::rmrf(dir).ignore();
}

void test_overlapping_import_pins(bool v2) {
  const auto dir = unique_tmp_root("overlapping-import-pins");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  auto opts = make_options(v2);
  auto child = make_test_cell();
  auto root = vm::CellBuilder().store_ref(child).finalize();
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    auto first = session.import(tempfile_dir + "/first.boc", root);
    auto second = session.import(tempfile_dir + "/second.boc", root);
    EXPECT_TRUE(session.pin_count() == 2);
    session.abandon_import(std::move(first));
    auto block = make_test_block_id(1, root->get_hash());
    session.adopt_import(block, std::move(second));
    EXPECT_TRUE(session.refcount(root->get_hash()) == 1);
    EXPECT_TRUE(session.refcount(child->get_hash()) == 1);
    session.collect(block, root->get_hash());
    EXPECT_TRUE(session.refcount(child->get_hash()) == 0);
  }
  td::rmrf(dir).ignore();
}

std::pair<td::Ref<vm::DataCell>, vm::Cell::Hash> make_multi_batch_tree() {
  // A balanced DAG large enough to cross the actor batch limit while
  // staging and when replaying the journal. Each leaf has a unique hash.
  std::vector<td::Ref<vm::Cell>> level;
  constexpr unsigned leaf_count = 2048;
  static_assert(leaf_count > tos::validator::kMaxImportActorBatchCells);
  const std::string leaf_payload(48, 's');
  for (unsigned i = 0; i < leaf_count; ++i) {
    level.push_back(vm::CellBuilder().store_long(i, 32).store_bytes(leaf_payload).finalize());
  }
  const auto leaf = level[0]->get_hash();
  while (level.size() > 1) {
    std::vector<td::Ref<vm::Cell>> parents;
    for (size_t i = 0; i < level.size(); i += 2) {
      parents.push_back(vm::CellBuilder().store_ref(level[i]).store_ref(level[i + 1]).finalize());
    }
    level = std::move(parents);
  }
  auto loaded = expect_result_ok(level[0]->load_cell(), "load multi-batch fixture root");
  return {std::move(loaded.data_cell), leaf};
}

void test_pinned_cells_defer_migration(bool v2) {
  const auto dir = unique_tmp_root("pinned-cell-migration");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  auto opts = make_options(v2);
  opts.write().set_celldb_compress_depth(1);
  auto root = vm::CellBuilder().store_ref(make_test_cell()).finalize();
  const auto block = make_test_block_id(1, root->get_hash());
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    auto state = session.import(tempfile_dir + "/staged.boc", root);
    EXPECT_FALSE(session.try_migration(root->get_hash()));
    session.adopt_import(block, std::move(state));
    EXPECT_TRUE(session.refcount(root->get_hash()) == 1);
  }
  {
    CellDbActorSession session(db_path, opts);
    EXPECT_TRUE(session.try_migration(root->get_hash()));
  }
  td::rmrf(dir).ignore();
}

void test_pin_cleanup_failure_refreshes_reader(bool v2) {
  const auto dir = unique_tmp_root("pin-cleanup-read-failure");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  auto opts = make_options(v2);
  auto [root, leaf] = make_multi_batch_tree();
  const auto block = make_test_block_id(1, root->get_hash());
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    auto state = session.import(tempfile_dir + "/failed-cleanup.boc", root);
    // The balanced graph crosses several staging batches. Every prior
    // frontier pin must have been transferred to a durable parent edge.
    EXPECT_TRUE(session.pin_count() == 1);
    EXPECT_TRUE(session.refcount(leaf) == 1);
    session.inject_pin_cleanup_failure();
    session.abandon_import(std::move(state));
    session.wait_for_pin_cleanup_failure();
    EXPECT_TRUE(session.refcount(root->get_hash()) == 0);
    auto reader = expect_result_ok(session.get_reader(), "reader after partial pin cleanup");
    EXPECT_TRUE(reader->load_cell(root->get_hash().as_slice()).is_error());

    expect_result_ok(session.store_cell(block, root), "store root after failed cleanup");
    EXPECT_TRUE(session.refcount(root->get_hash()) == 1);
  }
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    EXPECT_TRUE(session.refcount(root->get_hash()) == 1);
    EXPECT_TRUE(session.refcount(leaf) == 1);
    session.collect(block, root->get_hash());
    EXPECT_TRUE(session.refcount(leaf) == 0);
  }
  td::rmrf(dir).ignore();
}

void test_restart_import_pin_recovery(bool v2) {
  const auto dir = unique_tmp_root("restart-import-pins");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  auto opts = make_options(v2);
  auto shared = make_test_cell();
  auto old_root = vm::CellBuilder().store_long(1, 8).store_ref(shared).finalize();
  auto adopted = vm::CellBuilder().store_long(2, 8).store_ref(shared).store_ref(shared).finalize();
  auto [tree, orphan_leaf] = make_multi_batch_tree();
  auto abandoned = vm::CellBuilder().store_long(3, 8).store_ref(shared).store_ref(tree).finalize();
  const auto old_block = make_test_block_id(1, old_root->get_hash());
  const auto adopted_block = make_test_block_id(2, adopted->get_hash());
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    expect_result_ok(session.store_cell(old_block, old_root), "store original owner");
    auto state = session.import(tempfile_dir + "/adopted.boc", adopted);
    expect_result_ok(session.store_cell(adopted_block, state.hash_only_root), "store imported root before restart");
    auto cancelled = session.import(tempfile_dir + "/abandoned.boc", abandoned);
    // Both lease destructors run after the actor stops. Startup must unwind
    // the abandoned import and preserve the independently committed root.
    session.stop();
  }
  expect_status_ok(td::rmrf(tempfile_dir), "discard snapshot tempfiles before restart");
  {
    CellDbActorSession session(db_path, opts);
    session.pause_automatic_gc();
    EXPECT_TRUE(session.refcount(abandoned->get_hash()) == 0);
    EXPECT_TRUE(session.refcount(orphan_leaf) == 0);
    EXPECT_TRUE(session.refcount(adopted->get_hash()) == 1);
    EXPECT_TRUE(session.refcount(shared->get_hash()) == 3);
    session.collect(old_block, old_root->get_hash());
    EXPECT_TRUE(session.refcount(shared->get_hash()) == 2);
    session.collect(adopted_block, adopted->get_hash());
    EXPECT_TRUE(session.refcount(shared->get_hash()) == 0);
  }
  td::rmrf(dir).ignore();
}

void test_restart_replays_unadopted_manifest(bool v2) {
  std::printf("=== test_restart_replays_unadopted_manifest V%d ===\n", v2 ? 2 : 1);
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root(v2 ? "unadopted-v2" : "unadopted-v1");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options(v2);
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  auto manifest = write_rollback_manifest(persistent_state_dir, cell->get_hash(), td::Slice(value), "state");
  EXPECT_TRUE(path_exists(manifest));

  EXPECT_FALSE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(manifest));

  td::rmrf(root).ignore();
}

void test_restart_tolerates_trailing_partial_manifest_record() {
  std::printf("=== test_restart_tolerates_trailing_partial_manifest_record ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("trailing-partial");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  auto manifest = write_rollback_manifest(persistent_state_dir, cell->get_hash(), td::Slice(value), "state");
  append_trailing_partial_manifest_record(manifest);
  EXPECT_TRUE(path_exists(manifest));

  EXPECT_FALSE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(manifest));

  td::rmrf(root).ignore();
}

void test_restart_skips_adopted_manifest() {
  std::printf("=== test_restart_skips_adopted_manifest ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("adopted");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  auto manifest = write_rollback_manifest(persistent_state_dir, cell->get_hash(), td::Slice(value), "state");
  auto marker = manifest + ".adopted";
  write_adopted_marker(manifest, /*cells=*/1, /*bytes=*/value.size());
  EXPECT_TRUE(path_exists(manifest));
  EXPECT_TRUE(path_exists(marker));

  EXPECT_TRUE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(manifest));
  EXPECT_FALSE(path_exists(marker));

  td::rmrf(root).ignore();
}

void test_restart_unlinks_orphaned_adopted_marker() {
  std::printf("=== test_restart_unlinks_orphaned_adopted_marker ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("orphaned-adopted");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  auto missing_manifest = persistent_state_dir + "/state.celldb-rollback.orphan.partial";
  auto marker = missing_manifest + ".adopted";
  write_adopted_marker(missing_manifest, /*cells=*/1, /*bytes=*/value.size());
  EXPECT_FALSE(path_exists(missing_manifest));
  EXPECT_TRUE(path_exists(marker));

  EXPECT_TRUE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(marker));

  td::rmrf(root).ignore();
}

void test_restart_unlinks_committed_manifest_without_rollback() {
  std::printf("=== test_restart_unlinks_committed_manifest_without_rollback ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("committed");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  auto manifest = write_rollback_manifest(persistent_state_dir, cell->get_hash(), td::Slice(value), "state");
  auto committed = manifest + ".committed";
  expect_status_ok(td::rename(manifest, committed), "rename manifest to committed fallback");
  EXPECT_FALSE(path_exists(manifest));
  EXPECT_TRUE(path_exists(committed));

  EXPECT_TRUE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(committed));

  td::rmrf(root).ignore();
}

void test_restart_preserves_unmarked_manifest_after_canonical_store() {
  std::printf("=== test_restart_preserves_unmarked_manifest_after_canonical_store ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("canonical-before-marker");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  auto cell = make_test_cell();
  auto value = serialize_imported_cell_value(cell);
  store_cell_through_actor_writer(db_path, opts, cell);

  std::string manifest;
  {
    // Start the actor before creating the manifest so startup recovery
    // cannot consume it. This models the real root-store crash window:
    // streaming import has committed and produced a manifest; the
    // canonical store then adopts the cell; the process crashes before
    // release_after_root_store_committed() writes the adopted marker.
    CellDbActorSession session(db_path, opts);
    auto reader = expect_result_ok(session.get_reader(), "prime CellDb actor before creating rollback manifest");
    EXPECT_TRUE(reader != nullptr);

    manifest = write_rollback_manifest(persistent_state_dir, cell->get_hash(), td::Slice(value), "state");
    EXPECT_TRUE(path_exists(manifest));

    td::Ref<vm::Cell> cell_ref{cell};
    auto stored = expect_result_ok(session.store_cell(make_test_block_id(/*seqno=*/1, cell->get_hash()),
                                                      std::move(cell_ref)),
                                   "store CellDb test cell through canonical actor path");
    EXPECT_TRUE(stored.not_null());
    EXPECT_TRUE(stored->get_hash() == cell->get_hash());
    session.stop();
  }

  EXPECT_TRUE(load_cell_after_actor_restart(db_path, opts, cell->get_hash()));
  EXPECT_FALSE(path_exists(manifest));

  td::rmrf(root).ignore();
}

// Records every log line while installed, and forwards errors to the default sink.
class CapturingLog final : public td::LogInterface {
 public:
  CapturingLog() : previous_(td::log_interface) {
    td::log_interface = this;
  }
  CapturingLog(const CapturingLog&) = delete;
  CapturingLog& operator=(const CapturingLog&) = delete;
  ~CapturingLog() override {
    td::log_interface = previous_;
  }
  void append(td::CSlice message, int level) override {
    if (level <= VERBOSITY_NAME(ERROR)) {
      td::default_log_interface->append(message, level);
    }
    text_ += message.str();
  }
  const std::string& text() const {
    return text_;
  }

 private:
  td::LogInterface* previous_;
  std::string text_;
};

// The in-memory branch builds its own options and must describe those. It printed the
// V2 options instead, which are never set on that branch: an empty optional read as a
// value, so the line carried whatever bytes were there.
void test_in_memory_start_logs_in_memory_options() {
  std::printf("=== test_in_memory_start_logs_in_memory_options ===\n");
  std::string db_path;
  std::string persistent_state_dir;
  auto root = unique_tmp_root("in-memory-options");
  prepare_temp_roots(root, db_path, persistent_state_dir);

  auto opts = make_options();
  opts.write().set_celldb_in_memory(true);
  auto verbosity = GET_VERBOSITY_LEVEL();
  SET_VERBOSITY_LEVEL(VERBOSITY_NAME(WARNING));
  std::string log;
  {
    CapturingLog capture;
    {
      // A reply proves the actor ran its start-up on the empty DB. The in-memory database
      // keeps no separate reader, so the reader itself is null.
      CellDbActorSession session(db_path, opts);
      auto reader = expect_result_ok(session.get_reader(), "get in-memory CellDb reader");
      EXPECT_TRUE(reader == nullptr);
      session.stop();
    }
    log = capture.text();
  }
  SET_VERBOSITY_LEVEL(verbosity);

  auto line_start = log.find("Using InMemory DynamicBagOfCells");
  if (line_start != std::string::npos) {
    std::printf("captured: %s\n", log.substr(line_start, log.find('\n', line_start) - line_start).c_str());
  }
  EXPECT_TRUE(log.find("Using InMemory DynamicBagOfCells with options InMemory{extra_threads=") != std::string::npos);
  td::rmrf(root).ignore();
}

void test_large_frontier_uses_durable_fallback() {
  const auto dir = unique_tmp_root("wide-import-frontier");
  std::string db_path, tempfile_dir;
  prepare_temp_roots(dir, db_path, tempfile_dir);
  constexpr unsigned cell_count = 65538;
  const std::string payload(48, 'f');
  const auto make_cell = [&](unsigned i) {
    return vm::CellBuilder().store_long(i, 32).store_bytes(payload).finalize();
  };
  // The root points to one leaf, and the other leaves are standalone.
  // The root arrives after enough leaves to trigger the frontier limit.
  // Without the fallback it would take the referenced leaf's pin.
  std::string boc;
  auto store_be = [&](unsigned value, unsigned size) {
    for (unsigned i = size; i > 0; --i) {
      boc.push_back(static_cast<char>((value >> (8 * (i - 1))) & 255));
    }
  };
  store_be(0xb5ee9c72, 4);
  store_be(3, 1);  // cell-index bytes, no index table
  store_be(3, 1);  // offset bytes
  store_be(cell_count, 3);
  store_be(1, 3);  // roots
  store_be(0, 3);  // absent cells
  constexpr unsigned cell_bytes = 2 + 4 + 48;
  store_be(cell_count * cell_bytes + 3, 3);
  store_be(0, 3);  // root index
  for (unsigned cell = 0; cell < cell_count; ++cell) {
    store_be(cell == 0 ? 1 : 0, 1);
    store_be(2 * (cell_bytes - 2), 1);
    store_be(cell, 4);
    boc += payload;
    if (cell == 0) {
      store_be(cell_count - 1, 3);  // the root references the last leaf
    }
  }
  const auto filename = tempfile_dir + "/wide.boc";
  auto fd = expect_result_ok(td::FileFd::open(filename, td::FileFd::Create | td::FileFd::Write), "open wide BoC");
  expect_status_ok(fd.write_all(boc), "write wide BoC");
  fd.close();
  auto child = make_cell(cell_count - 1);
  const auto root_hash =
      vm::CellBuilder().store_long(0, 32).store_bytes(payload).store_ref(child).finalize()->get_hash();
  {
    CellDbActorSession session(db_path, make_options(true));
    session.pause_automatic_gc();
    auto result = expect_result_ok(session.import_file(filename, boc.size(), root_hash), "stage wide BoC");
    EXPECT_TRUE(session.pin_count() == cell_count);
    EXPECT_TRUE(session.refcount(child->get_hash()) == 2);
    auto block = make_test_block_id(1, root_hash);
    auto root = result.hash_only_root;
    expect_result_ok(root->load_cell(), "materialize the wide BoC root before canonical store");
    session.adopt_import(block, std::move(result));
    expect_result_ok(session.store_cell(block, root), "wait for the wide pin journal to be cleaned");
    EXPECT_TRUE(session.pin_count() == 0);
    EXPECT_TRUE(session.refcount(root_hash) == 1);
    EXPECT_TRUE(session.refcount(child->get_hash()) == 1);
    EXPECT_TRUE(session.refcount(make_cell(1)->get_hash()) == 0);
  }
  td::rmrf(dir).ignore();
}

const std::pair<std::string_view, void (*)(bool)> matrix_cases[] = {
    {"shared-raw", [](bool v2) { test_import_preserves_shared_cell(v2, false); }},
    {"shared-boc", [](bool v2) { test_import_preserves_shared_cell(v2, true); }},
    {"adopt-old-shared", [](bool v2) { test_import_adopt_and_gc(v2, true); }},
    {"adopt-diamond", [](bool v2) { test_import_adopt_and_gc(v2, false); }},
    {"wrong-snapshot-root", test_wrong_snapshot_root},
    {"restart-import-pins", test_restart_import_pin_recovery},
    {"overlapping-import-pins", test_overlapping_import_pins},
    {"pin-cleanup-read-failure", test_pin_cleanup_failure_refreshes_reader},
    {"pinned-cell-migration", test_pinned_cells_defer_migration},
    {"ordinary-store-during-rollback", test_ordinary_store_during_rollback},
};

void run_compact_decoder_tests() {
  test_streaming_cell_content_check();
  test_large_streaming_duplicate_decodes_only_root_payload();
  test_compact_streaming_duplicate_preserves_sparse_merkle_levels();
  test_compact_decoder_refuses_invalid_input();
}

void run_compatibility_tests() {
  run_compact_decoder_tests();
  test_large_frontier_uses_durable_fallback();
  test_restart_replays_unadopted_manifest(false);
  test_restart_replays_unadopted_manifest(true);
  test_restart_tolerates_trailing_partial_manifest_record();
  test_restart_skips_adopted_manifest();
  test_restart_unlinks_orphaned_adopted_marker();
  test_restart_unlinks_committed_manifest_without_rollback();
  test_restart_preserves_unmarked_manifest_after_canonical_store();
  test_in_memory_start_logs_in_memory_options();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--compact-decoder") {
    run_compact_decoder_tests();
    return 0;
  }
  if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--compatibility")) {
    run_compatibility_tests();
    if (argc == 1) {
      for (const auto& [name, run] : matrix_cases) {
        std::printf("=== CellDb matrix %.*s V2 ===\n", static_cast<int>(name.size()), name.data());
        run(true);
      }
    }
    return 0;
  }

  const auto selector = std::string_view(argv[1]);
  const auto backend = argc == 3 ? std::string_view(argv[2]) : "v2";
  if (argc <= 3 && selector.starts_with("--") && (backend == "v1" || backend == "v2")) {
    for (const auto& [name, run] : matrix_cases) {
      if (selector.substr(2) == name) {
        run(backend == "v2");
        return 0;
      }
    }
  }
  std::fprintf(stderr, "usage: %s [--compatibility | --compact-decoder | --<case> [v1|v2]]\n", argv[0]);
  return 2;
}
