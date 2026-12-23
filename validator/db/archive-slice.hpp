/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <atomic>
#include <map>

#include "td/db/RocksDb.h"
#include "validator/interfaces/db.h"

#include "catch-up.hpp"
#include "fileref.hpp"
#include "package.hpp"

namespace rocksdb {
class Statistics;
}

namespace tos {

namespace validator {

struct PackageId {
  td::uint32 id;
  bool key;
  bool temp;

  explicit PackageId(td::uint32 id, bool key, bool temp) : id(id), key(key), temp(temp) {
  }

  bool operator<(const PackageId &with) const {
    return id < with.id;
  }
  bool operator==(const PackageId &with) const {
    return id == with.id;
  }

  std::string path() const;
  std::string name() const;

  bool is_empty() const {
    return id == std::numeric_limits<td::uint32>::max();
  }
  static PackageId empty(bool key, bool temp) {
    return PackageId(std::numeric_limits<td::uint32>::max(), key, temp);
  }
};

class PackageStatistics;

struct DbStatistics {
  void init();
  std::string to_string_and_reset();
  size_t pending_package_samples() const;

  std::shared_ptr<PackageStatistics> pack_statistics;
  std::shared_ptr<rocksdb::Statistics> rocksdb_statistics;
};

class PackageWriter : public td::actor::Actor {
 public:
  PackageWriter(std::weak_ptr<Package> package, bool async_mode = false,
                std::shared_ptr<PackageStatistics> statistics = nullptr)
      : package_(std::move(package)), async_mode_(async_mode), statistics_(std::move(statistics)) {
  }

  void tear_down() override;
  void append(std::string filename, td::BufferSlice data, td::Promise<std::pair<td::uint64, td::uint64>> promise);
  void append_multi(std::vector<std::pair<std::string, td::BufferSlice>> files,
                    td::Promise<std::pair<std::vector<td::uint64>, td::uint64>> promise);
  void set_async_mode(bool mode, td::Promise<td::Unit> promise) {
    async_mode_ = mode;
    if (!async_mode_) {
      sync_now();
    }
    promise.set_value(td::Unit());
  }

 private:
  std::weak_ptr<Package> package_;
  bool async_mode_ = false;
  bool sync_pending_ = false;
  std::vector<td::Promise<td::Unit>> sync_waiters_;
  std::shared_ptr<PackageStatistics> statistics_;

  void sync(td::Promise<td::Unit> promise);
  void sync_now();
};

class ArchiveLru;

// The refusal a slice gives to a write when its database was opened as a
// reader (secondary or read-only): a reader never appends to, or syncs, the
// packages of the node it reads.
inline constexpr const char *kArchiveSliceReadOnly = "archive slice is read-only: its database was opened as a reader";

// The refusal a reader gives for a package whose legacy and current file
// names both exist. Merging them is a repair that only the owning node may
// run, so a reader neither repairs nor reads that package. The reader checks
// the files again only when the slice is reopened (the slice is closed and
// queried again, or the reader restarts); its catch-up with the primary does
// not refresh a refused package.
inline constexpr const char *kArchivePackageNeedsRepair =
    "archive package needs repair by the node: both its legacy and its current file names exist; open the database as "
    "primary first, then reopen this reader";

// Process-wide counts of archive slice database opens and closes. A reader
// whose access pattern makes a slice close and reopen shows up here.
td::uint64 archive_slice_opens();
td::uint64 archive_slice_closes();

// Shared by the slices of one archive. Reservations follow the open files,
// independently of the asynchronous LRU and its outstanding close requests.
using ArchiveFileBudget = std::shared_ptr<std::atomic<td::uint64>>;

class ArchiveFileReservation {
 public:
  explicit ArchiveFileReservation(ArchiveFileBudget budget) : budget_(std::move(budget)) {
  }
  ArchiveFileReservation(const ArchiveFileReservation &) = delete;
  ArchiveFileReservation &operator=(const ArchiveFileReservation &) = delete;
  ~ArchiveFileReservation() {
    release();
  }
  bool resize(td::uint64 count);
  void release() {
    if (held_) {
      budget_->fetch_add(held_, std::memory_order_relaxed);
      held_ = 0;
    }
  }

 private:
  ArchiveFileBudget budget_;
  td::uint64 held_ = 0;
};

class ArchiveSlice : public td::actor::Actor {
 public:
  ArchiveSlice(td::uint32 archive_id, bool key_blocks_only, bool temp, bool finalized, td::uint32 shard_split_depth,
               std::string db_root, td::actor::ActorId<ArchiveLru> archive_lru, DbStatistics statistics = {},
               td::DbOpenMode mode = td::DbOpenMode::db_primary, double secondary_catch_up_interval = 1.0,
               ArchiveFileBudget budget = {});

  void tear_down() override;

  void get_archive_id(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, td::Promise<td::uint64> promise);

  void add_handle(BlockHandle handle, td::Promise<td::Unit> promise);
  void update_handle(BlockHandle handle, td::Promise<td::Unit> promise);
  td::actor::Task<> add_block(BlockHandle handle, std::vector<std::pair<FileReference, td::BufferSlice>> files);
  void add_file(BlockHandle handle, FileReference ref_id, td::BufferSlice data, td::Promise<td::Unit> promise);
  void get_handle(BlockIdExt block_id, td::Promise<BlockHandle> promise);
  void get_temp_handle(BlockIdExt block_id, td::Promise<ConstBlockHandle> promise);
  void get_file(ConstBlockHandle handle, FileReference ref_id, td::Promise<td::BufferSlice> promise);
  // As get_file, but an entry larger than `data_limit` is refused with
  // kFileOverReadLimit before its data is read.
  void get_file_limited(ConstBlockHandle handle, FileReference ref_id, td::uint32 data_limit,
                        td::Promise<td::BufferSlice> promise);

  /* from LTDB */
  void get_block_by_unix_time(AccountIdPrefixFull account_id, UnixTime ts, td::Promise<ConstBlockHandle> promise);
  void get_block_by_lt(AccountIdPrefixFull account_id, LogicalTime lt, td::Promise<ConstBlockHandle> promise);
  void get_block_by_seqno(AccountIdPrefixFull account_id, BlockSeqno seqno, td::Promise<ConstBlockHandle> promise);
  void get_block_common(AccountIdPrefixFull account_id,
                        std::function<td::int32(tos_api::db_lt_desc_value &)> compare_desc,
                        std::function<td::int32(tos_api::db_lt_el_value &)> compare, bool exact,
                        td::Promise<ConstBlockHandle> promise);

  void get_max_masterchain_seqno(td::Promise<BlockSeqno> promise);
  void get_min_masterchain_seqno(td::Promise<BlockSeqno> promise);

  void get_slice(td::uint64 archive_id, td::uint64 offset, td::uint32 limit, td::Promise<td::BufferSlice> promise);

  void destroy(td::Promise<td::Unit> promise);
  void truncate(BlockSeqno masterchain_seqno, ConstBlockHandle handle, td::Promise<td::Unit> promise);

  void set_async_mode(bool mode, td::Promise<td::Unit> promise);

  void open_files();
  void close_files();

  void iterate_block_handles(std::function<void(const BlockHandleInterface &)> f);
  void get_temp_max_seqnos(td::Promise<std::map<ShardIdFull, BlockSeqno>> promise);
  void try_catch_up_with_primary(CatchUpMode mode, td::Promise<td::Unit> promise);

 private:
  friend struct ArchivePruneTestAccess;

  td::Status reserve_files(td::uint64 packages);
  td::Status before_query();
  void log_reader_error(const td::Status &error);
  td::Status load_index();
  void do_close();
  template <typename T>
  td::Promise<T> begin_async_query(td::Promise<T> promise);
  void begin_async_query_impl();
  void end_async_query();

  td::Status try_catch_up_with_primary_impl(CatchUpMode mode);

  void begin_transaction();
  void commit_transaction(td::Promise<td::Unit> promise);
  td::actor::Task<> commit_transaction_coro();
  void commit_transaction_now();

  void add_file_cont(size_t idx, FileReference ref_id, td::uint64 offset, td::uint64 size,
                     td::Promise<td::Unit> promise);

  /* ltdb */
  td::BufferSlice get_db_key_lt_desc(ShardIdFull shard);
  td::BufferSlice get_db_key_lt_el(ShardIdFull shard, td::uint32 idx);
  td::BufferSlice get_db_key_block_info(BlockIdExt block_id);

  td::uint32 archive_id_;

  bool key_blocks_only_;
  bool temp_;
  bool finalized_;
  PackageId p_id_;
  std::string db_path_;

  bool destroyed_ = false;
  bool async_mode_ = false;
  bool transaction_started_ = false;
  std::vector<td::Promise<td::Unit>> transaction_commit_waiters_;
  bool transaction_commit_pending_ = false;
  bool sliced_mode_{false};
  td::uint32 slice_size_{100};
  bool shard_separated_{false};
  td::uint32 shard_split_depth_ = 0;
  // A reader opened this index before it had a layout (no "status" key) and
  // so loaded no packages.
  bool index_status_missing_{false};
  // Set once the packages found at the first open have been synced. Until
  // then they may hold writes of an earlier process that never reached disk.
  bool found_packages_synced_{false};

  enum Status { st_closed, st_open, st_want_close } status_ = st_closed;
  size_t active_queries_ = 0;
  std::vector<td::Promise<>> query_finish_waiters_;

  std::string db_root_;
  td::actor::ActorId<ArchiveLru> archive_lru_;
  DbStatistics statistics_;
  ArchiveFileReservation reservation_;
  std::unique_ptr<td::KeyValue> kv_;
  td::DbOpenMode mode_;
  double secondary_catch_up_interval_{1.0};
  td::Timestamp last_catch_up_;
  // One warning per minute per slice, including repeated failed opens.
  td::Timestamp next_reader_warning_;

  struct PackageInfo {
    PackageInfo(std::shared_ptr<Package> package, td::actor::ActorOwn<PackageWriter> writer, BlockSeqno seqno,
                ShardIdFull shard_prefix, std::string path, td::uint32 idx, td::uint32 version,
                bool needs_repair = false)
        : package(std::move(package))
        , writer(std ::move(writer))
        , seqno(seqno)
        , shard_prefix(shard_prefix)
        , path(std::move(path))
        , idx(idx)
        , version(version)
        , needs_repair(needs_repair) {
    }
    std::shared_ptr<Package> package;
    td::actor::ActorOwn<PackageWriter> writer;
    BlockSeqno seqno;
    ShardIdFull shard_prefix;
    std::string path;
    td::uint32 idx;
    td::uint32 version;
    // A reader's placeholder for a package it refused to repair: it holds the
    // package's index position and is never returned to a query.
    bool needs_repair;
  };
  // Packages whose file was opened (and counted as opened); a placeholder
  // for a refused package opens nothing.
  size_t opened_package_count() const;
  td::Result<PackageInfo *> readable_package(PackageInfo *package);
  std::vector<std::unique_ptr<PackageInfo>> packages_;
  std::map<std::pair<BlockSeqno, ShardIdFull>, td::uint32> id_to_package_;

  std::map<ShardIdFull, BlockSeqno> temp_max_seqnos_;
  bool temp_max_seqnos_ready_ = false;

  td::Result<PackageInfo *> choose_package(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, bool force);
  td::Result<PackageInfo *> choose_package(const ConstBlockHandle &handle, bool force);
  bool add_package(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, td::uint64 size, td::uint32 version);
  void truncate_shard(BlockSeqno masterchain_seqno, ShardIdFull shard, td::uint32 cutoff_seqno, Package *pack);
  bool truncate_block(BlockSeqno masterchain_seqno, BlockIdExt block_id, td::uint32 cutoff_seqno, Package *pack);

  void delete_handle(ConstBlockHandle handle);
  void delete_file(FileReference ref_id);
  void move_handle(ConstBlockHandle handle, Package *old_pack, Package *pack);
  void move_file(FileReference ref_id, Package *old_pack, Package *pack);

  BlockSeqno max_masterchain_seqno();
  BlockSeqno min_masterchain_seqno();

  td::Status repair_pack_files(std::string path_new, std::string path_old, td::uint32 version, td::uint64 trunc_size);

  void update_temp_max_seqno(BlockId id);
  void update_temp_max_seqno(FileReference &ref);

  static constexpr td::uint32 default_package_version() {
    return 1;
  }

  static const size_t ESTIMATED_DB_OPEN_FILES = 5;
};

// The open-file limit to apply: the configured one, but at most half of the
// process descriptor limit, so that the archive cannot use up the descriptors
// the rest of the node needs. A configured 0 (no limit) stays 0, and a
// descriptor_limit of 0 means it is not known.
size_t bounded_open_archive_files(size_t configured, td::uint64 descriptor_limit);
// Half of the process descriptor limit, at least 1; 0 if the limit is not known.
td::uint64 archive_descriptor_share(td::uint64 descriptor_limit);

class ArchiveLru : public td::actor::Actor {
 public:
  // Above max_total_files the last evictable slice stays open, but only while
  // the open files fit in descriptor_share (0: not known, no such check).
  explicit ArchiveLru(size_t max_total_files, td::uint64 descriptor_share = 0)
      : max_total_files_(max_total_files), descriptor_share_(descriptor_share) {
    CHECK(max_total_files_ > 0);
  }
  void evict_one();
  void on_query(td::actor::ActorId<ArchiveSlice> slice, PackageId id, size_t files_count);
  void set_permanent_slices(std::vector<PackageId> ids);

 private:
  size_t current_idx_ = 1;
  struct SliceInfo {
    td::actor::ActorId<ArchiveSlice> actor;
    size_t files_count = 0;
    size_t opened_idx = 0;  // 0 - not opened
    bool is_permanent = false;
  };
  std::map<std::tuple<td::uint32, bool, bool>, SliceInfo> slices_;
  std::map<size_t, PackageId> lru_;
  size_t total_files_ = 0;
  size_t max_total_files_ = 0;
  td::uint64 descriptor_share_ = 0;
  std::vector<PackageId> permanent_slices_;

  void enforce_limit();
};

}  // namespace validator

}  // namespace tos
