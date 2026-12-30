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

// The single prefetched masterchain archive of a network archive import: which
// request it serves, and that every file it does not hand over is removed.

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "validator/archive-prefetch.h"
#include "validator/archive-session.h"
#include "validator/net/archive-parallel.h"

using tos::validator::ArchivePrefetchSlot;

namespace {

struct Fixture {
  std::vector<std::string> unlinked;
  ArchivePrefetchSlot slot{[this](const std::string& path) { unlinked.push_back(path); }};
};

struct Captured {
  std::optional<td::Result<std::string>> value;
  td::Promise<std::string> promise() {
    return [this](td::Result<std::string> R) { value.emplace(std::move(R)); };
  }
};

}  // namespace

// A finished prefetch serves the request for its seqno, once.
TEST(ArchivePrefetch, FinishedPrefetchServesMatchingRequest) {
  Fixture f;
  auto gen = f.slot.begin(101);
  ASSERT_TRUE(gen.has_value());
  f.slot.complete(*gen, std::string("/tmp/a.pack"));
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(f.slot.take(101, p));
  ASSERT_TRUE(c.value.has_value());
  ASSERT_TRUE(c.value->is_ok());
  ASSERT_EQ(std::string("/tmp/a.pack"), c.value->ok());
  ASSERT_TRUE(f.slot.empty());
  ASSERT_TRUE(f.unlinked.empty());
  Captured again;
  auto p2 = again.promise();
  ASSERT_TRUE(!f.slot.take(101, p2));
  ASSERT_EQ(1u, f.slot.hits());
}

// A request that arrives while the prefetch is still downloading waits for it.
TEST(ArchivePrefetch, PendingPrefetchServesRequestOnCompletion) {
  Fixture f;
  auto gen = f.slot.begin(201);
  ASSERT_TRUE(gen.has_value());
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(f.slot.take(201, p));
  ASSERT_TRUE(!c.value.has_value());
  ASSERT_EQ(0u, f.slot.hits());
  f.slot.complete(*gen, std::string("/tmp/b.pack"));
  ASSERT_EQ(1u, f.slot.hits());
  ASSERT_TRUE(c.value.has_value());
  ASSERT_EQ(std::string("/tmp/b.pack"), c.value->ok());
  ASSERT_TRUE(f.slot.empty());
  ASSERT_TRUE(f.unlinked.empty());
}

// A request for another seqno is not served; the unusable file is removed and the
// caller downloads itself.
TEST(ArchivePrefetch, MismatchedSeqnoDiscardsFile) {
  Fixture f;
  auto gen = f.slot.begin(301);
  f.slot.complete(*gen, std::string("/tmp/c.pack"));
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(!f.slot.take(250, p));
  ASSERT_TRUE(!c.value.has_value());
  ASSERT_TRUE(f.slot.empty());
  ASSERT_EQ(1u, f.unlinked.size());
  ASSERT_EQ(std::string("/tmp/c.pack"), f.unlinked[0]);
}

// A mismatched request while the prefetch still downloads drops it; the file that
// arrives later belongs to nobody and is removed.
TEST(ArchivePrefetch, LateFileOfDiscardedPrefetchIsRemoved) {
  Fixture f;
  auto gen = f.slot.begin(401);
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(!f.slot.take(399, p));
  ASSERT_TRUE(f.slot.empty());
  f.slot.complete(*gen, std::string("/tmp/d.pack"));
  ASSERT_EQ(1u, f.unlinked.size());
  ASSERT_EQ(std::string("/tmp/d.pack"), f.unlinked[0]);
  ASSERT_TRUE(f.slot.empty());
}

// A failed prefetch does not serve the request: the caller downloads itself.
TEST(ArchivePrefetch, FailedPrefetchFallsBackToDownload) {
  Fixture f;
  auto gen = f.slot.begin(501);
  f.slot.complete(*gen, td::Status::Error("timeout for adnl query get_archive_info"));
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(!f.slot.take(501, p));
  ASSERT_TRUE(!c.value.has_value());
  ASSERT_TRUE(f.slot.empty());
  ASSERT_TRUE(f.unlinked.empty());
}

// A raw waiter without a download fallback still receives the original failure.
TEST(ArchivePrefetch, FailedPendingPrefetchReportsToWaiter) {
  Fixture f;
  auto gen = f.slot.begin(551);
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(f.slot.take(551, p));
  f.slot.complete(*gen, td::Status::Error("remote db not found"));
  ASSERT_TRUE(c.value.has_value());
  ASSERT_TRUE(c.value->is_error());
  ASSERT_EQ(0u, f.slot.hits());
  ASSERT_TRUE(f.slot.empty());
}

// Repeated hints cannot start a second transfer while a discarded file is in flight.
TEST(ArchivePrefetch, OnePrefetchAtATime) {
  Fixture f;
  auto first = f.slot.begin(601);
  ASSERT_TRUE(first.has_value());
  ASSERT_TRUE(!f.slot.begin(601).has_value());
  ASSERT_TRUE(!f.slot.begin(701));
  ASSERT_TRUE(!f.slot.begin(702));
  f.slot.complete(*first, std::string("/tmp/old.pack"));
  auto second = f.slot.begin(701);
  ASSERT_TRUE(second.has_value());
  ASSERT_TRUE(*second != *first);
  ASSERT_EQ(1u, f.unlinked.size());
  ASSERT_EQ(std::string("/tmp/old.pack"), f.unlinked[0]);
  f.slot.complete(*second, std::string("/tmp/new.pack"));
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(f.slot.take(701, p));
  ASSERT_EQ(std::string("/tmp/new.pack"), c.value->ok());
  ASSERT_EQ(1u, f.unlinked.size());
}

// Clearing removes a finished file and fails a waiting request; a running download
// is removed when it completes. The destructor clears too.
TEST(ArchivePrefetch, ClearLeavesNoFile) {
  Fixture f;
  auto gen = f.slot.begin(801);
  f.slot.complete(*gen, std::string("/tmp/e.pack"));
  f.slot.clear();
  ASSERT_EQ(1u, f.unlinked.size());
  ASSERT_TRUE(f.slot.empty());

  auto gen2 = f.slot.begin(802);
  Captured c;
  auto p = c.promise();
  ASSERT_TRUE(f.slot.take(802, p));
  f.slot.clear();
  ASSERT_TRUE(c.value.has_value());
  ASSERT_TRUE(c.value->is_error());
  f.slot.complete(*gen2, std::string("/tmp/f.pack"));
  ASSERT_EQ(2u, f.unlinked.size());
  ASSERT_EQ(std::string("/tmp/f.pack"), f.unlinked[1]);

  std::vector<std::string> removed;
  {
    ArchivePrefetchSlot scoped{[&](const std::string& path) { removed.push_back(path); }};
    auto g = scoped.begin(900);
    scoped.complete(*g, std::string("/tmp/g.pack"));
  }
  ASSERT_EQ(1u, removed.size());
}

TEST(ArchivePrefetch, SecondWaiterDoesNotReplaceFirst) {
  Fixture f;
  auto gen = f.slot.begin(42);
  Captured first, second;
  auto p = first.promise();
  auto q = second.promise();
  ASSERT_TRUE(f.slot.take(42, p));
  ASSERT_TRUE(!f.slot.take(42, q));
  ASSERT_TRUE(q);
  ASSERT_TRUE(!first.value);
  q.set_value(std::string("ordinary"));
  f.slot.complete(*gen, std::string("prefetched"));
  ASSERT_EQ(std::string("prefetched"), first.value->ok());
  ASSERT_EQ(std::string("ordinary"), second.value->ok());
  ASSERT_EQ(1u, f.slot.hits());
}

TEST(ArchivePrefetch, FailedFallbackDoesNotRetryAgain) {
  Fixture f;
  auto gen = f.slot.begin(42);
  Captured out;
  int attempts = 0;
  auto timeout = td::Timestamp::in(60);
  f.slot.request(42, timeout, out.promise(), [&](td::Timestamp deadline, td::Promise<std::string> p) {
    ++attempts;
    ASSERT_EQ(timeout.at(), deadline.at());
    ASSERT_TRUE(f.slot.empty());
    p.set_error(td::Status::Error("ordinary download failed"));
  });
  f.slot.complete(*gen, td::Status::Error("prefetch failed"));
  ASSERT_EQ(1, attempts);
  ASSERT_TRUE(out.value && out.value->is_error());
  ASSERT_EQ(std::string("ordinary download failed"), out.value->error().message().str());
  ASSERT_EQ(0u, f.slot.hits());
}

TEST(ArchivePrefetch, CancelledAndExpiredRequestsDoNotRestart) {
  for (bool cancel : {true, false}) {
    Fixture f;
    auto gen = f.slot.begin(42);
    Captured out;
    int attempts = 0;
    f.slot.request(42, td::Timestamp::in(cancel ? 60 : -1), out.promise(),
                   [&](td::Timestamp, td::Promise<std::string>) { ++attempts; });
    if (cancel) {
      f.slot.clear();
    }
    f.slot.complete(*gen, td::Status::Error("prefetch failed"));
    ASSERT_TRUE(out.value && out.value->is_error());
    ASSERT_EQ(0, attempts);
    ASSERT_EQ(0u, f.slot.hits());
  }
}

TEST(ArchivePrefetch, RetryMismatchKeepsTransferCharged) {
  Fixture f;
  auto slow = f.slot.begin(101);
  int ordinary = 0;
  for (int retry = 0; retry != 32; ++retry) {
    Captured out;
    f.slot.request(51, td::Timestamp::in(60), out.promise(), [&](td::Timestamp, td::Promise<std::string> p) {
      ++ordinary;
      p.set_value("/tmp/ordinary.pack");
    });
    ASSERT_TRUE(out.value && out.value->is_ok());
    ASSERT_TRUE(!f.slot.begin(101));
    ASSERT_TRUE(!f.slot.begin(201));
  }
  ASSERT_EQ(32, ordinary);
  f.slot.complete(*slow, td::Status::Error("discarded prefetch timed out"));
  ASSERT_TRUE(f.slot.begin(201).has_value());
  ASSERT_EQ(0u, f.slot.hits());
  ASSERT_TRUE(f.unlinked.empty());
}

TEST(ArchivePrefetch, OnlyMatchingCompletionReleasesDiscardedTransfer) {
  Fixture f;
  auto old = f.slot.begin(42);
  f.slot.clear();
  f.slot.clear();
  f.slot.complete(*old + 1, td::Status::Error("unrelated callback"));
  ASSERT_TRUE(!f.slot.begin(43));
  f.slot.complete(*old, std::string("/tmp/late.pack"));
  ASSERT_EQ(1u, f.unlinked.size());
  ASSERT_TRUE(f.slot.begin(43).has_value());
}

TEST(ArchivePrefetch, WindowKeepsExactFilesAndChargesDiscardedTransfers) {
  std::vector<std::string> removed;
  tos::validator::ArchivePrefetchWindow window([&](auto& file) { removed.push_back(file); });
  std::vector<td::uint64> ids;
  auto start = [&](auto, auto id) { ids.push_back(id); };
  window.fill(101, 4, start);
  window.fill(101, 4, start);
  ASSERT_EQ(4u, ids.size());
  window.complete(ids[2], std::string("301"));
  window.complete(ids[0], std::string("101"));
  Captured c;
  window.request(101, {}, c.promise(), [](auto, auto) { UNREACHABLE(); });
  ASSERT_EQ("101", c.value->ok());
  window.fill(201, 4, start);
  ASSERT_EQ(5u, ids.size());
  window.fill(250, 4, start);
  ASSERT_EQ(6u, ids.size());
  ASSERT_EQ("301", removed.at(0));
  window.complete(ids[1], std::string("late"));
  ASSERT_EQ("late", removed.at(1));
  window.clear();
  window.complete(ids[5], std::string("late2"));
  ASSERT_EQ("late2", removed.at(2));
  window.fill(0xffffffffu, 4, start);
  ASSERT_EQ(7u, ids.size());
}

TEST(ArchivePrefetch, NodeAndPeerCapsIncludeOutstandingCallbacks) {
  tos::validator::fullnode::ArchiveBudget<int> budget;
  auto other_shard = budget;
  auto first = budget.acquire(1, true);
  auto callback = first;
  auto second = other_shard.acquire(1, true);
  first.reset();
  ASSERT_TRUE(!budget.acquire(1, true));
  auto demand = budget.acquire(1, false);
  ASSERT_TRUE(demand && !budget.acquire(1, false));
  callback.reset();
  ASSERT_EQ(2u, budget.load(1));
  std::vector<std::shared_ptr<void>> transfers;
  for (int i = 2; i <= 5; ++i) {
    transfers.push_back(other_shard.acquire(i, true));
    ASSERT_TRUE(transfers.back() != nullptr);
  }
  ASSERT_TRUE(!budget.acquire(6, true));
  auto reserved = budget.acquire(6, false);
  auto last = other_shard.acquire(7, false);
  ASSERT_TRUE(reserved && last && !budget.acquire(8, false));
  transfers.clear();
  ASSERT_TRUE(budget.acquire(6, true) != nullptr);
}

TEST(ArchivePrefetch, RetryFailedPredictionWhenItBecomesNext) {
  std::vector<td::uint64> ids;
  tos::validator::ArchivePrefetchWindow window([](auto&) {});
  auto start = [&](auto, auto id) { ids.push_back(id); };
  window.fill(100, 2, start);
  window.complete(ids.at(0), std::string("100"));
  window.complete(ids.at(1), td::Status::Error("busy"));
  Captured result;
  window.request(100, {}, result.promise(), [](auto, auto) { UNREACHABLE(); });
  window.fill(200, 2, start);
  ASSERT_EQ(4u, ids.size());
}

TEST(ArchivePrefetch, ReduceLookaheadAfterShortPackage) {
  tos::validator::ArchivePrefetchWindow window([](auto&) {});
  unsigned started = 0;
  auto start = [&](auto, auto id) {
    ++started;
    window.complete(id, std::string("package"));
  };
  window.fill(100, 4, start);
  window.fill(150, 4, start);
  ASSERT_EQ(5u, started);
  window.fill(250, 4, start);
  ASSERT_EQ(7u, started);
}

TEST(ArchivePrefetch, ShardLaneNeedsPreviousWholeShardDemand) {
  tos::validator::ArchiveShardHint hint;
  ASSERT_TRUE(!hint.next(4));
  hint.observe(true);
  ASSERT_TRUE(!hint.next(1));
  hint.observe(false);
  ASSERT_TRUE(!hint.next(2));
  hint.observe(true);
  ASSERT_TRUE(hint.next(2));
  ASSERT_TRUE(!hint.next(2));
}

TEST(ArchivePrefetch, SpreadWholeFilesWhenWindowFits) {
  using tos::validator::fullnode::distribute_archive_files;
  ASSERT_TRUE(distribute_archive_files(4, 4));
  ASSERT_TRUE(!distribute_archive_files(4, 2));
  ASSERT_TRUE(!distribute_archive_files(2, 4));
}

#if defined(__linux__)
TEST(ArchivePrefetch, RejectUnusablePrivateDirectory) {
  namespace fs = std::filesystem;
  auto root = td::mkdtemp(td::get_temporary_dir(), "archive-mode-").move_as_ok();
  auto dir = root + "/archive-download";
  fs::create_directory(dir);
  auto stale = dir + "/tmpXXXXold123";
  std::ofstream(stale) << "old";
  for (auto permissions :
       {fs::perms::owner_read | fs::perms::owner_exec, fs::perms::owner_read | fs::perms::owner_write}) {
    fs::permissions(dir, permissions);
    tos::validator::ArchiveSession session;
    bool started = session.start(root, true);
    fs::permissions(dir, fs::perms::owner_all);
    ASSERT_TRUE(!started);
    ASSERT_TRUE(session.path().empty());
    ASSERT_TRUE(fs::exists(stale));
  }
  fs::remove_all(root);
}

TEST(ArchivePrefetch, RejectLinkedSessionDirectory) {
  namespace fs = std::filesystem;
  auto root = td::mkdtemp(td::get_temporary_dir(), "archive-link-").move_as_ok();
  fs::create_directory_symlink(root, root + "/archive-download");
  tos::validator::ArchiveSession session;
  ASSERT_TRUE(!session.start(root, true));
  fs::remove_all(root);
}

TEST(ArchivePrefetch, SessionReclaimsOnlyPrivateFiles) {
  namespace fs = std::filesystem;
  auto root = td::mkdtemp(td::get_temporary_dir(), "archive-session-").move_as_ok();
  auto dir = root + "/archive-download";
  auto active = dir + "/tmpXXXXabc123";
  auto sentinel = root + "/tmpXXXXabc123";
  std::ofstream(sentinel) << "shared";
  {
    tos::validator::ArchiveSession off;
    ASSERT_TRUE(off.start(root, false));
    ASSERT_TRUE(!fs::exists(dir));
  }
  fs::create_directory(dir);
  fs::permissions(dir, fs::perms::owner_all);
  std::ofstream(active) << "old";
  std::ofstream(dir + "/keep") << "unrelated";
  fs::create_hard_link(sentinel, dir + "/tmpXXXXhard00");
  fs::create_symlink(sentinel, dir + "/tmpXXXXlink00");
  fs::create_directory(dir + "/tmpXXXXsubdir");
  {
    tos::validator::ArchiveSession owner;
    ASSERT_TRUE(owner.start(root, true));
    ASSERT_TRUE(!fs::exists(active));
    ASSERT_TRUE(owner.path() == dir + "/");
    std::ofstream(active) << "new";
    tos::validator::ArchiveSession contender;
    ASSERT_TRUE(!contender.start(root, true));
    ASSERT_TRUE(fs::file_size(active) == 3);
  }
  ASSERT_TRUE(!fs::exists(active));
  std::ofstream(active) << "interrupted";
  {
    tos::validator::ArchiveSession off;
    ASSERT_TRUE(off.start(root, false));
    ASSERT_TRUE(!fs::exists(active));
  }
  ASSERT_TRUE(fs::file_size(sentinel) == 6);
  ASSERT_TRUE(fs::equivalent(sentinel, dir + "/tmpXXXXhard00"));
  ASSERT_TRUE(fs::is_symlink(dir + "/tmpXXXXlink00"));
  ASSERT_TRUE(fs::is_directory(dir + "/tmpXXXXsubdir"));
  ASSERT_TRUE(fs::exists(dir + "/keep"));
  fs::remove_all(root);
}

#endif

TEST(ArchivePrefetch, RetryOrderBoundedUnderChurn) {
  using Order = tos::validator::fullnode::ArchiveRetryOrder<unsigned>;
  Order order;
  for (unsigned n = 1; n <= 4096; ++n) {
    ASSERT_TRUE(order.rank(n) == 0);
    order.record(n);
    order.record(n);
    if (n > Order::capacity) {
      ASSERT_TRUE(order.rank(n - Order::capacity) == 0);
      ASSERT_TRUE(order.rank(n - Order::capacity + 1) == 1);
      ASSERT_TRUE(order.rank(n) == Order::capacity);
    }
  }
  order.record(4095);
  ASSERT_TRUE(order.rank(4095) == Order::capacity);
  ASSERT_TRUE(order.rank(4096) == Order::capacity - 1);
}

// The oldest one goes when there is one more than the history holds.
TEST(ArchivePrefetch, RetryOrderForgetsTheOldestAtItsCapacity) {
  using Order = tos::validator::fullnode::ArchiveRetryOrder<unsigned>;
  static_assert(Order::capacity == 1024);
  Order order;
  for (unsigned n = 1; n <= Order::capacity; ++n) {
    order.record(n);
    // The newest one comes last, so its rank is the size.
    ASSERT_TRUE(order.rank(n) == n);
  }
  ASSERT_TRUE(order.rank(1) == 1);
  for (unsigned n = Order::capacity + 1; n <= 3 * Order::capacity; ++n) {
    order.record(n);
    ASSERT_TRUE(order.rank(n) == Order::capacity);
    ASSERT_TRUE(order.rank(n - Order::capacity) == 0);
    ASSERT_TRUE(order.rank(n - Order::capacity + 1) == 1);
  }
}
