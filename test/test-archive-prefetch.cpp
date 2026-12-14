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

#include <optional>
#include <string>
#include <vector>

#include "td/utils/tests.h"
#include "validator/archive-prefetch.h"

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
