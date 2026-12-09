/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The own-decision log at its ceiling: what it costs in memory and at a restart.
//
// Modes:
//   memory            heap bytes per record of the in-memory index and of an admission's copy
//                     of the decisions, for 100,000 decisions in four profiles (notarize and
//                     finalize per slot, skips only, leader windows only, and the mix a
//                     running chain records). Reported, and bounded.
//   reconcile-scaling the startup check between a session's journal and its log, at 2^15 and
//                     2^17 decisions, with the calls of its hash and of its equality counted:
//                     the count per lookup must stay flat (a growth below 2 for 4 times the
//                     input, where a quadratic check gives about 4).
//   full-restart      a log of exactly 2^20 records (the ceiling) is reloaded through a real
//                     signing ledger and checked against a journal holding every one of its
//                     votes. The wall time of each step and the peak resident memory are
//                     reported; each step has a time budget.
//   retained          the most sessions a ledger lists (kMaxEntries), each with the records of a
//                     production session (250 s at 400 ms: 2,032), reloaded after a restart: the
//                     memory of every retained session at once, and their disk use.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <string>
#include <sys/resource.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(TOS_DECISION_LOG_USE_JEMALLOC)
#include TOS_DECISION_LOG_JEMALLOC_HEADER
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif

#include "td/actor/actor.h"
#include "td/actor/coro_utils.h"
#include "td/utils/logging.h"
#include "td/utils/misc.h"
#include "validator/consensus/signing-ledger.h"
#include "validator/consensus/simplex/journal-reconcile.h"

using namespace tos;
using namespace tos::validator::consensus;
using namespace tos::validator::consensus::signing;

namespace {

[[noreturn]] void fail(const std::string& what) {
  std::fprintf(stderr, "DECISION_LOG_SCALE_FAILED: %s\n", what.c_str());
  std::fflush(stderr);
  std::_Exit(1);
}

void require(bool condition, const std::string& what) {
  if (!condition) {
    fail(what);
  }
}

td::Bits256 candidate_of(std::uint32_t slot) {
  td::Bits256 value = td::Bits256::zero();
  // Distinct per slot, spread over the whole hash like a real candidate hash.
  std::uint64_t x = 0x9e3779b97f4a7c15ULL * (static_cast<std::uint64_t>(slot) + 1);
  for (int i = 0; i < 4; ++i) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    std::memcpy(value.data() + 8 * i, &x, 8);
  }
  return value;
}

enum class Profile { NotarizeFinalize, Skips, LeaderWindows, Mixed };

const char* name_of(Profile profile) {
  switch (profile) {
    case Profile::NotarizeFinalize:
      return "notarize+finalize";
    case Profile::Skips:
      return "skip-only";
    case Profile::LeaderWindows:
      return "leader-window-only";
    case Profile::Mixed:
      return "mixed";
  }
  return "?";
}

// `count` decisions of `profile`, each new to an index in this order.
std::vector<Decision> decisions_of(Profile profile, std::size_t count) {
  std::vector<Decision> out;
  out.reserve(count);
  std::uint32_t slot = 0;
  while (out.size() < count) {
    switch (profile) {
      case Profile::NotarizeFinalize:
        out.push_back({DecisionKind::Notarize, slot, candidate_of(slot)});
        out.push_back({DecisionKind::Finalize, slot, candidate_of(slot)});
        break;
      case Profile::Skips:
        out.push_back({DecisionKind::Skip, slot, td::Bits256::zero()});
        break;
      case Profile::LeaderWindows:
        out.push_back({DecisionKind::LeaderWindow, slot, td::Bits256::zero()});
        break;
      case Profile::Mixed:
        // What a running chain records: a notarize and a finalize per slot, a skip in one
        // slot of 16, and one leader window per 4 slots.
        out.push_back({DecisionKind::Notarize, slot, candidate_of(slot)});
        if (slot % 16 == 15) {
          out.push_back({DecisionKind::Skip, slot, td::Bits256::zero()});
        } else {
          out.push_back({DecisionKind::Finalize, slot, candidate_of(slot)});
        }
        if (slot % 4 == 0) {
          out.push_back({DecisionKind::LeaderWindow, slot / 4, td::Bits256::zero()});
        }
        break;
    }
    ++slot;
  }
  out.resize(count);
  return out;
}

// Allocated heap reported by this executable's allocator, separate from peak RSS and
// reserved pages. Jemalloc allocations are not visible to glibc's mallinfo2.
std::size_t heap_in_use() {
#if defined(TOS_DECISION_LOG_USE_JEMALLOC)
  // Refresh on every sample. Use process-wide statistics because the retained-session
  // fixture also allocates on actor threads; their caches can make these approximate.
  std::uint64_t epoch = 1;
  if (const int error = mallctl("epoch", nullptr, nullptr, &epoch, sizeof(epoch)); error != 0) {
    fail(PSTRING() << "cannot refresh jemalloc statistics: " << std::strerror(error));
  }
  std::size_t allocated = 0;
  std::size_t size = sizeof(allocated);
  if (const int error = mallctl("stats.allocated", &allocated, &size, nullptr, 0); error != 0) {
    fail(PSTRING() << "cannot read jemalloc's allocated heap: " << std::strerror(error));
  }
  require(size == sizeof(allocated), "jemalloc's allocated heap has the expected size");
  return allocated;
#elif defined(__APPLE__)
  // The bytes in use across every malloc zone, as mallinfo2 reports them on glibc.
  malloc_statistics_t stats{};
  malloc_zone_statistics(nullptr, &stats);
  return stats.size_in_use;
#else
  const auto info = mallinfo2();
  return info.uordblks + info.hblkhd;
#endif
}

long peak_rss_kib() {
  struct rusage usage{};
  ::getrusage(RUSAGE_SELF, &usage);
  return usage.ru_maxrss;
}

double seconds_since(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

// ===== memory =====

int run_memory() {
  {
    // The accounting sees both a large (mmap-backed) and many small allocations.
    const auto before = heap_in_use();
    auto large = std::make_unique<std::vector<char>>(std::size_t{64} << 20);
    require(heap_in_use() - before >= (std::size_t{64} << 20), "a 64 MiB allocation is counted");
    large.reset();
    const auto before_small = heap_in_use();
    std::vector<std::unique_ptr<std::array<char, 48>>> small;
    for (int i = 0; i < 10'000; ++i) {
      small.push_back(std::make_unique<std::array<char, 48>>());
    }
    require(heap_in_use() - before_small >= 10'000 * 48, "small allocations are counted");
  }
  constexpr std::size_t kCount = 100'000;
  for (auto profile : {Profile::NotarizeFinalize, Profile::Skips, Profile::LeaderWindows, Profile::Mixed}) {
    const auto decisions = decisions_of(profile, kCount);
    const auto before_index = heap_in_use();
    auto index = std::make_unique<DecisionIndex>();
    for (std::size_t i = 0; i < decisions.size(); ++i) {
      require(index->check(decisions[i]) == Check::New, "every decision of a profile is new");
      index->apply(decisions[i]);
      index->remember_seq(decisions[i], static_cast<std::int64_t>(i));
    }
    const auto index_bytes = heap_in_use() - before_index;
    // An admission's copy is copy-constructed from the loaded decisions: exact capacity.
    std::vector<std::pair<std::int64_t, Decision>> loaded;
    for (std::size_t i = 0; i < decisions.size(); ++i) {
      loaded.emplace_back(static_cast<std::int64_t>(i), decisions[i]);
    }
    const auto before_copy = heap_in_use();
    auto copy = std::make_unique<std::vector<std::pair<std::int64_t, Decision>>>(loaded);
    const auto copy_bytes = heap_in_use() - before_copy;
    // The restart check's lookups, built as journal-reconcile.h builds them: the set of
    // logged decisions and the first-signed map over a journal of the same decisions.
    const auto before_lookup = heap_in_use();
    auto recorded = std::make_unique<std::unordered_set<Decision, DecisionHash>>();
    recorded->reserve(copy->size());
    for (const auto& entry : *copy) {
      recorded->insert(entry.second);
    }
    const auto first = std::make_unique<std::unordered_map<Decision, std::size_t, DecisionHash>>(
        simplex::first_signed_index(decisions, std::vector<bool>(decisions.size(), true)));
    const auto lookup_bytes = heap_in_use() - before_lookup;
    const double index_per = static_cast<double>(index_bytes) / kCount;
    const double copy_per = static_cast<double>(copy_bytes) / kCount;
    const double lookup_per = static_cast<double>(lookup_bytes) / kCount;
    std::printf(
        "memory %s: index %.1f B/record, admission copy %.1f B/record, restart lookups %.1f B/record (%zu records)\n",
        name_of(profile), index_per, copy_per, lookup_per, kCount);
    require(copy_per >= sizeof(std::pair<std::int64_t, Decision>), "the copy's elements are counted");
    // Bounds well above the measured values, so a change in the index's layout is noticed.
    require(index_per < 256, PSTRING() << "the index of " << name_of(profile) << " is " << index_per << " B/record");
    require(copy_per < 128, PSTRING() << "the copy of " << name_of(profile) << " is " << copy_per << " B/record");
    require(lookup_per < 256,
            PSTRING() << "the lookups of " << name_of(profile) << " are " << lookup_per << " B/record");
  }
  std::printf("DECISION_LOG_SCALE_OK memory\n");
  return 0;
}

// ===== reconcile-scaling =====

// The work of the startup check's lookups: calls of the decision hash and of the decision
// equality. A hashed check makes a bounded number of each per lookup, whatever the machine
// and its load; a scan in place of a lookup, or a hash that crowds decisions into few
// buckets, makes a number that grows with the input.
struct LookupWork {
  std::uint64_t hashes = 0;
  std::uint64_t comparisons = 0;
};

LookupWork g_lookup_work;

// The production hash and equality, counted. Like DecisionHash, the hash is not noexcept, so
// a container treats both alike when it decides whether to store hash codes.
struct CountingHash {
  std::size_t operator()(const Decision& decision) const {
    ++g_lookup_work.hashes;
    return DecisionHash{}(decision);
  }
};

struct CountingEqual {
  bool operator()(const Decision& left, const Decision& right) const {
    ++g_lookup_work.comparisons;
    return left == right;
  }
};

// The startup check as Simplex's database runs it, over `count` decisions: every journal vote
// must be logged, then every logged vote decision gets the bytes of its first signed journal
// entry. Four lookups per decision; returns the work of all of them.
LookupWork reconcile_work(std::size_t count) {
  const auto journal = decisions_of(Profile::NotarizeFinalize, count);
  std::vector<std::pair<std::int64_t, Decision>> logged;
  logged.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    logged.emplace_back(static_cast<std::int64_t>(i), journal[i]);
  }
  const std::vector<bool> signed_entry(count, true);
  g_lookup_work = {};
  require(!simplex::first_unlogged<CountingHash, CountingEqual>(journal, logged).has_value(),
          "every journal vote is logged");
  const auto first = simplex::first_signed_index<CountingHash, CountingEqual>(journal, signed_entry);
  std::size_t restored = 0;
  for (const auto& [seq, decision] : logged) {
    if (auto found = first.find(decision); found != first.end()) {
      restored += found->second == static_cast<std::size_t>(seq) ? 1 : 0;
    }
  }
  require(restored == logged.size(), "every logged vote finds its own journal entry");
  return g_lookup_work;
}

int run_reconcile_scaling() {
  // The check's answers first, on small inputs.
  {
    const auto decisions = decisions_of(Profile::Mixed, 64);
    std::vector<std::pair<std::int64_t, Decision>> logged;
    for (std::size_t i = 0; i < decisions.size(); ++i) {
      logged.emplace_back(static_cast<std::int64_t>(i), decisions[i]);
    }
    std::vector<Decision> journal = {decisions[3], decisions[1], decisions[3]};
    require(!simplex::first_unlogged(journal, logged).has_value(), "logged votes, in any order and repeated");
    journal.push_back({DecisionKind::Notarize, 1000, candidate_of(1000)});
    journal.push_back({DecisionKind::Skip, 1001, td::Bits256::zero()});
    require(simplex::first_unlogged(journal, logged) == std::optional<std::size_t>{3},
            "the first journal vote the log lacks is named");
    // Equality is the whole decision: the same slot with another candidate is not logged.
    require(simplex::first_unlogged({{DecisionKind::Notarize, decisions[0].slot, candidate_of(999)}}, logged) ==
                std::optional<std::size_t>{0},
            "another candidate in a logged slot is not logged");
    require(simplex::first_unlogged({}, logged) == std::nullopt, "an empty journal is consistent");
    // The first signed entry in journal order, skipping unsigned ones.
    const std::vector<Decision> entries = {decisions[0], decisions[0], decisions[0], decisions[1]};
    const auto first = simplex::first_signed_index(entries, {false, true, true, false});
    require(first.size() == 1 && first.at(decisions[0]) == 1, "the first signed entry is chosen");
  }
  // Counts, not durations: they are the same on every run of one build, so a busy machine
  // cannot move them. A duration at these sizes is a few milliseconds and its growth on a
  // loaded machine says more about the machine than about the check.
  constexpr std::size_t kSmall = std::size_t{1} << 15;
  constexpr std::size_t kLarge = std::size_t{1} << 17;
  constexpr std::size_t kLookupsPerDecision = 4;
  const auto small = reconcile_work(kSmall);
  const auto large = reconcile_work(kLarge);
  const auto per_lookup = [](const LookupWork& work, std::size_t count) {
    return static_cast<double>(work.hashes + work.comparisons) / static_cast<double>(kLookupsPerDecision * count);
  };
  const double small_per = per_lookup(small, kSmall);
  const double large_per = per_lookup(large, kLarge);
  const double growth = large_per / std::max(small_per, 1e-9);
  // stderr: a failure exits without flushing stdout, and the numbers are the evidence.
  std::fprintf(stderr,
               "reconcile 2^15: %llu hashes, %llu comparisons (%.3f per lookup), 2^17: %llu hashes, %llu comparisons "
               "(%.3f per lookup), growth %.3f (linear 1, quadratic 4)\n",
               static_cast<unsigned long long>(small.hashes), static_cast<unsigned long long>(small.comparisons),
               small_per, static_cast<unsigned long long>(large.hashes),
               static_cast<unsigned long long>(large.comparisons), large_per, growth);
  // The counts describe the check only while it goes through the counted hash: every lookup
  // of a hashed check hashes its decision at least once.
  require(small.hashes >= kLookupsPerDecision * kSmall && large.hashes >= kLookupsPerDecision * kLarge,
          "the startup check does not hash every lookup, so its work is not counted");
  require(growth < 2.0, PSTRING() << "the startup check grows faster than linearly: the work per lookup grew by "
                                  << growth << " for 4 times the input");
  std::printf("DECISION_LOG_SCALE_OK reconcile-scaling\n");
  return 0;
}

// ===== full-restart =====

class Driver : public td::actor::Actor {
 public:
  td::actor::Task<> run() {
    auto result = co_await run_inner().wrap();
    if (result.is_error()) {
      fail("harness: " + result.error().to_string());
    }
    std::printf("DECISION_LOG_SCALE_OK full-restart\n");
    std::fflush(stdout);
    std::_Exit(0);
  }

 private:
  td::actor::Task<> run_inner() {
    const td::Bits256 validator = candidate_of(7);
    const td::Bits256 session = candidate_of(8);
    std::string pattern = "/tmp/tos-decision-log-scale-XXXXXX";
    require(::mkdtemp(pattern.data()) != nullptr, "mkdtemp");
    const auto dir = pattern + "/signing-ledger";
    require(create_ledger(dir, validator).is_ok(), "create a ledger");
    const ShardIdFull mc{masterchainId, shardIdAll};
    {
      // The session is listed and its log bound, then the log is filled to the ceiling in
      // place: the same file, so its binding holds.
      auto ledger = td::actor::create_actor<SigningLedger>("first", dir);
      auto admission =
          co_await td::actor::ask(ledger.get(), &SigningLedger::admit, validator, session, mc, 1, IdentityHistory{});
      require(!admission->fenced, "the session is admitted");
    }
    const auto decisions = decisions_of(Profile::Mixed, kMaxLogRecords);
    {
      const auto start = std::chrono::steady_clock::now();
      std::string bytes;
      bytes.reserve(kMaxLogBytes);
      auto chain = chain_start(session);
      for (std::size_t i = 0; i < decisions.size(); ++i) {
        std::array<unsigned char, 16> next{};
        bytes += encode_record(decisions[i], static_cast<std::int64_t>(i), chain, next);
        chain = next;
      }
      const auto path = dir + "/log." + session.to_hex();
      const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
      require(fd >= 0, "open the log");
      require(::pwrite(fd, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()), "fill the log");
      require(::fsync(fd) == 0, "flush the log");
      ::close(fd);
      std::printf("full-restart: wrote %zu records (%zu bytes) in %.2f s\n", decisions.size(), bytes.size(),
                  seconds_since(start));
    }
    const long rss_before = peak_rss_kib();
    auto ledger = td::actor::create_actor<SigningLedger>("restart", dir);
    const auto load_start = std::chrono::steady_clock::now();
    auto admission =
        co_await td::actor::ask(ledger.get(), &SigningLedger::admit, validator, session, mc, 1, IdentityHistory{});
    const double load_seconds = seconds_since(load_start);
    require(!admission->fenced && admission->decisions.size() == kMaxLogRecords, "a log at the ceiling reloads");
    require(co_await td::actor::ask(admission->log, &SessionDecisionLog::durable_records) == kMaxLogRecords,
            "the reloaded log holds the ceiling");
    const long rss_after_load = peak_rss_kib();

    // The journal: every vote of the log, in log order, each with its signature kept.
    std::vector<Decision> journal;
    for (const auto& decision : decisions) {
      if (decision.kind != DecisionKind::LeaderWindow) {
        journal.push_back(decision);
      }
    }
    const std::vector<bool> signed_entry(journal.size(), true);
    const auto check_start = std::chrono::steady_clock::now();
    require(!simplex::first_unlogged(journal, admission->decisions).has_value(), "every journal vote is logged");
    const auto first = simplex::first_signed_index(journal, signed_entry);
    std::size_t restored = 0;
    for (const auto& [seq, decision] : admission->decisions) {
      if (decision.kind == DecisionKind::LeaderWindow) {
        continue;
      }
      restored += first.contains(decision) ? 1 : 0;
    }
    const double check_seconds = seconds_since(check_start);
    require(restored == journal.size(), "every logged vote finds its journal entry");
    const long rss_after_check = peak_rss_kib();
    std::printf(
        "full-restart: %zu records, %zu journal votes; load+admit %.2f s, journal check %.2f s; "
        "peak RSS %ld KiB before, %ld KiB after load (+%ld), %ld KiB after the check (+%ld)\n",
        static_cast<std::size_t>(kMaxLogRecords), journal.size(), load_seconds, check_seconds, rss_before,
        rss_after_load, rss_after_load - rss_before, rss_after_check, rss_after_check - rss_before);
    // Budgets far above the linear cost, far below a quadratic one (about 10^12 steps).
    require(load_seconds < 60.0, PSTRING() << "reloading a full log took " << load_seconds << " s");
    require(check_seconds < 20.0, PSTRING() << "the journal check of a full log took " << check_seconds << " s");
    co_return td::Unit{};
  }
};

// The bytes of a log of `decisions` for `session`.
std::string log_bytes(const td::Bits256& session, const std::vector<Decision>& decisions) {
  std::string bytes;
  bytes.reserve(decisions.size() * kRecordBytes);
  auto chain = chain_start(session);
  for (std::size_t i = 0; i < decisions.size(); ++i) {
    std::array<unsigned char, 16> next{};
    bytes += encode_record(decisions[i], static_cast<std::int64_t>(i), chain, next);
    chain = next;
  }
  return bytes;
}

class RetainedDriver : public td::actor::Actor {
 public:
  td::actor::Task<> run() {
    auto result = co_await run_inner().wrap();
    if (result.is_error()) {
      fail("harness: " + result.error().to_string());
    }
    std::printf("DECISION_LOG_SCALE_OK retained\n");
    std::fflush(stdout);
    std::_Exit(0);
  }

 private:
  td::actor::Task<> run_inner() {
    constexpr std::size_t kProductionRecords = 3 * 625 + 157;
    const auto capacity = estimate_session_records(250, 400, 4);
    require(capacity.estimate == kProductionRecords, "the production estimate");
    const td::Bits256 validator = candidate_of(9);
    std::string pattern = "/tmp/tos-decision-log-retained-XXXXXX";
    require(::mkdtemp(pattern.data()) != nullptr, "mkdtemp");
    const auto dir = pattern + "/signing-ledger";
    require(create_ledger(dir, validator).is_ok(), "create a ledger");
    const ShardIdFull mc{masterchainId, shardIdAll};
    std::vector<td::Bits256> sessions;
    for (std::size_t i = 0; i < kMaxEntries; ++i) {
      sessions.push_back(candidate_of(static_cast<std::uint32_t>(1'000'000 + i)));
    }
    const auto decisions = decisions_of(Profile::Mixed, kProductionRecords);
    {
      auto ledger = td::actor::create_actor<SigningLedger>("first", dir);
      for (const auto& session : sessions) {
        auto admission =
            co_await td::actor::ask(ledger.get(), &SigningLedger::admit, validator, session, mc, 1, IdentityHistory{});
        require(!admission->fenced, "a retained session is admitted");
      }
    }
    std::size_t disk = 0;
    for (const auto& session : sessions) {
      const auto bytes = log_bytes(session, decisions);
      const int fd = ::open((dir + "/log." + session.to_hex()).c_str(), O_WRONLY | O_CLOEXEC);
      require(fd >= 0, "open a retained log");
      require(::pwrite(fd, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()), "fill a log");
      ::close(fd);
      disk += bytes.size();
    }
    const long rss_before = peak_rss_kib();
    const auto heap_before = heap_in_use();
    const auto start = std::chrono::steady_clock::now();
    auto ledger = td::actor::create_actor<SigningLedger>("restart", dir);
    std::vector<std::shared_ptr<const Admission>> admissions;
    for (const auto& session : sessions) {
      auto admission =
          co_await td::actor::ask(ledger.get(), &SigningLedger::admit, validator, session, mc, 1, IdentityHistory{});
      require(!admission->fenced && admission->decisions.size() == kProductionRecords, "a retained log reloads");
      admissions.push_back(std::move(admission));
    }
    const double seconds = seconds_since(start);
    const auto heap = heap_in_use() - heap_before;
    const long rss = peak_rss_kib() - rss_before;
    std::printf(
        "retained: %zu sessions x %zu records; disk %zu bytes; reload %.2f s; heap +%zu bytes (%.1f B/record), peak "
        "RSS +%ld KiB\n",
        sessions.size(), kProductionRecords, disk, seconds, heap,
        static_cast<double>(heap) / static_cast<double>(sessions.size() * kProductionRecords), rss);
    co_return td::Unit{};
  }
};

template <class D>
int run_driver() {
  td::actor::Scheduler scheduler({2});
  td::actor::ActorOwn<D> driver;
  scheduler.run_in_context([&] {
    driver = td::actor::create_actor<D>("decision-log-scale-driver");
    td::actor::ask(driver, &D::run).detach();
  });
  while (scheduler.run(1)) {
  }
  return 1;
}

}  // namespace

int main(int argc, char** argv) {
  SET_VERBOSITY_LEVEL(verbosity_ERROR);
  const std::string mode = argc > 1 ? argv[1] : "";
  if (mode == "memory") {
    return run_memory();
  }
  if (mode == "reconcile-scaling") {
    return run_reconcile_scaling();
  }
  if (mode == "full-restart") {
    return run_driver<Driver>();
  }
  if (mode == "retained") {
    // One open log per retained session.
    struct rlimit files{};
    ::getrlimit(RLIMIT_NOFILE, &files);
    files.rlim_cur = files.rlim_max;
    ::setrlimit(RLIMIT_NOFILE, &files);
    return run_driver<RetainedDriver>();
  }
  std::fprintf(stderr, "usage: %s memory|reconcile-scaling|full-restart|retained\n", argv[0]);
  return 2;
}
