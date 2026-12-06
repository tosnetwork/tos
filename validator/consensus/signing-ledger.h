/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

// The validator's own-decision log: the durable authority for what this node has decided to
// sign in each consensus session, kept apart from the session database.
//
// Every vote this node signs, and every leader window it produces candidates in, is first
// recorded here. A decision that conflicts with one already recorded is refused, so after
// any loss or rollback of a session's database the node can still only sign decisions it
// may already have signed, never a different one. Signing the same decision again is
// permitted: two signatures over one vote are one vote to every peer.
//
// Layout, under <db_root>/consensus/signing-ledger/:
//   ledger           the header: the validator it belongs to, the identity of this
//                    directory, the floor and one entry per admitted session. Replaced
//                    atomically.
//   log.<session>    one append-only file of fixed-size, hash-chained decision records per
//                    admitted session. Each record is durable before it is acknowledged.
//
// The header and each log are bound to the inode and birth time of what they were created
// as, so a copied or recreated file is not mistaken for the one this node wrote. A log
// and the session journal also check each other at startup: a signed vote in the journal
// with no decision in the log means the log lost it, and the session is fenced. Only a
// consistent rollback of both, preserving inode numbers and birth times, escapes these
// checks; that is outside what a local record can detect.
//
// Without a trusted ledger the node's earlier signing is unknown: a pending ledger replaces
// it, every session is fenced until the fence block, and afterwards only sessions above the
// fence sign (see "Unknown signing history" below).
//
// Every validator records its decisions here, on every network; there is no option to turn
// it off. An observer, which holds no consensus key, has none.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "td/actor/actor.h"
#include "td/actor/coro_task.h"
#include "td/utils/Status.h"
#include "tos/tos-types.h"

namespace tos::validator::consensus::signing {

// ===== Decisions and the conflict rules =====

enum class DecisionKind : std::uint8_t { Notarize = 1, Finalize = 2, Skip = 3, LeaderWindow = 4 };

// One thing this node may sign. `slot` is the referenced slot of a vote, or the window
// ordinal (start slot / slots per leader window) of a leader window. `candidate` is the
// candidate hash of a notarize or finalize vote and zero otherwise.
struct Decision {
  DecisionKind kind = DecisionKind::Skip;
  std::uint32_t slot = 0;
  td::Bits256 candidate = td::Bits256::zero();

  bool operator==(const Decision& other) const {
    return kind == other.kind && slot == other.slot && candidate == other.candidate;
  }
};

std::string to_string(const Decision& decision);

// For hashed lookups of decisions.
struct DecisionHash {
  std::size_t operator()(const Decision& decision) const;
};

enum class Check { New, Same, Conflict };

// What this node has decided, per slot, and the rules the protocol reports as misbehaviour
// when one validator signs both of two votes in one slot:
//   notarize(A) and notarize(B), B != A
//   finalize(A) and finalize(B), B != A
//   notarize(A) and finalize(B), B != A
//   finalize and skip
// A skip beside a notarize is allowed, and a decision equal to one already made is the
// same decision. A leader window is decided at most once.
class DecisionIndex {
 public:
  Check check(const Decision& decision) const;
  // Precondition: check(decision) == Check::New.
  void apply(const Decision& decision);
  // The sequence number a decision equal to this one was recorded under.
  std::optional<std::int64_t> seq_of(const Decision& decision) const;
  void remember_seq(const Decision& decision, std::int64_t seq);
  std::size_t size() const {
    return count_;
  }

 private:
  struct Slot {
    std::optional<td::Bits256> notarize;
    std::optional<td::Bits256> finalize;
    bool skip = false;
  };
  std::map<std::uint32_t, Slot> slots_;
  std::set<std::uint32_t> leader_windows_;
  std::vector<std::pair<Decision, std::int64_t>> seqs_;
  std::size_t count_ = 0;
};

// ===== Limits =====

inline constexpr std::size_t kRecordBytes = 64;
// The ceiling of one session's log: 2^20 records, 64 MiB. A session that reaches it signs
// nothing more (fail closed). A WARNING is logged when a log reaches half of it and again at
// three quarters, and a session whose normal-progress estimate exceeds it is refused at
// admission (see estimate_session_records).
inline constexpr std::size_t kMaxLogRecords = std::size_t{1} << 20;
inline constexpr std::size_t kMaxLogBytes = kMaxLogRecords * kRecordBytes;
inline constexpr std::size_t kMaxHeaderBytes = 64 * 1024;
inline constexpr std::size_t kMaxEntries = 1024;
inline constexpr std::size_t kMaxSetAside = 4;

// ===== Normal-progress estimate of a session's records =====
//
// Per slot the log admits at most one notarize, one finalize and one skip, and one record
// per leader window. While the chain makes progress, a session lives about its catchain
// lifetime and reaches about lifetime / target_rate slots, so it records at most
//   3 * ceil(lifetime_ms / target_rate_ms) + ceil(slots / slots_per_leader_window).
// This is an estimate, not a bound: a stall can keep a session alive past its lifetime,
// and then only the ceiling and its warnings apply.

enum class CapacityVerdict { Fits, Warn, Refuse };

struct SessionCapacity {
  CapacityVerdict verdict = CapacityVerdict::Refuse;
  std::uint64_t estimate = 0;
  // Why it warns or refuses, with the parameters; empty when it fits.
  std::string reason;
};

// Refuses a zero target rate, a zero leader window size and any overflow; refuses an
// estimate above `ceiling`; warns above half of it. All arithmetic is checked.
SessionCapacity estimate_session_records(std::uint64_t lifetime_seconds, std::int64_t target_rate_ms,
                                         std::uint32_t slots_per_leader_window, std::size_t ceiling = kMaxLogRecords);

// ===== Durable file operations, replaceable by tests that inject failures =====

class FileOps {
 public:
  virtual ~FileOps() = default;
  virtual long pwrite(int fd, const void* data, std::size_t size, long offset);
  virtual int fdatasync(int fd);
  virtual int fsync(int fd);
  virtual int ftruncate(int fd, long length);
  // Writes `bytes` to <dir>/<name> through a temporary name, flushes it, renames it into
  // place and flushes the directory. Either the old or the new file is there afterwards.
  virtual td::Status replace_file(const std::string& dir, const std::string& name, const std::string& bytes);
};

std::shared_ptr<FileOps> default_file_ops();

// The identity of a file or directory as created: its inode and birth time. A copy, a
// restore or a recreation gets a different birth time even when the inode is reused.
struct Binding {
  std::uint64_t ino = 0;
  std::int64_t btime_sec = 0;
  std::uint32_t btime_nsec = 0;

  bool empty() const {
    return ino == 0 && btime_sec == 0 && btime_nsec == 0;
  }
  bool operator==(const Binding& other) const {
    return ino == other.ino && btime_sec == other.btime_sec && btime_nsec == other.btime_nsec;
  }
};

// The binding of `path`, or an error when the filesystem does not report a birth time.
td::Result<Binding> binding_of(const std::string& path);
td::Result<Binding> binding_of_fd(int fd);

// ===== The per-session log =====

// One loaded log: its decisions in order, how far it verifies, and its chain head.
struct LoadedLog {
  std::vector<std::pair<std::int64_t, Decision>> decisions;
  std::size_t verified_bytes = 0;
  std::array<unsigned char, 16> chain{};
  bool torn_tail = false;
};

// Reads and verifies the log open at `fd` for `session`. A partial last record is reported
// as a torn tail and excluded; a bad record anywhere else, a broken chain, a decision that
// conflicts with an earlier one, or a log above the limits is an error.
// `max_records` is the ceiling, lowered only by tests.
td::Result<LoadedLog> load_log(int fd, const td::Bits256& session, std::size_t max_records = kMaxLogRecords);

// The chain value a log for `session` starts from.
std::array<unsigned char, 16> chain_start(const td::Bits256& session);

std::string encode_record(const Decision& decision, std::int64_t seq, const std::array<unsigned char, 16>& previous,
                          std::array<unsigned char, 16>& next);

enum class ReserveResult { Reserved, AlreadyDecided, Conflict, Failed };

struct Reservation {
  ReserveResult result = ReserveResult::Failed;
  std::int64_t seq = 0;
};

// Serializes every reservation of one session from its check to its acknowledgement: a
// request waits until the one before it has been written, flushed and applied, so two
// conflicting requests can never both pass the check.
class SessionDecisionLog : public td::actor::Actor {
 public:
  // Suspends a reservation after its check and before its write, for tests that must hold
  // persistence between the two. Null in production.
  using WriteGate = std::function<td::actor::StartedTask<>(const Decision&)>;

  // `max_records` is the ceiling, lowered only by tests; it is clamped to [1, kMaxLogRecords].
  SessionDecisionLog(td::Bits256 session, int fd, LoadedLog loaded, std::shared_ptr<FileOps> ops,
                     std::shared_ptr<std::atomic<bool>> stopped, WriteGate gate,
                     std::size_t max_records = kMaxLogRecords);
  ~SessionDecisionLog() override;

  td::actor::Task<Reservation> reserve(Decision decision);

  // For tests and diagnostics: how many records are durable.
  td::actor::Task<std::size_t> durable_records();
  // For tests and diagnostics: how many of the 50 % and 75 % marks the log has warned at.
  td::actor::Task<int> fill_warnings();

 private:
  using ReservationPromise = decltype(td::actor::StartedTask<Reservation>::make_bridge().second);
  struct Pending {
    Decision decision;
    ReservationPromise promise;
  };

  td::actor::Task<> drain();
  td::actor::Task<Reservation> handle(const Decision& decision);
  bool recover();
  // Logs the 50 % and 75 % warnings, each once, when the log has reached them.
  void warn_on_fill();

  td::Bits256 session_;
  std::size_t max_records_;
  bool warned_half_ = false;
  bool warned_three_quarters_ = false;
  int fd_;
  DecisionIndex index_;
  std::int64_t next_seq_ = 0;
  std::size_t verified_bytes_ = 0;
  std::array<unsigned char, 16> chain_{};
  std::shared_ptr<FileOps> ops_;
  std::shared_ptr<std::atomic<bool>> stopped_;
  WriteGate gate_;
  std::deque<Pending> queue_;
  bool draining_ = false;
  bool failed_ = false;
};

// What a validator group gets for one session: either admission to sign, with the decisions
// already recorded and the log to record new ones in, or a fence and its reason.
struct Admission {
  bool fenced = true;
  std::string reason;
  td::Bits256 session = td::Bits256::zero();
  std::vector<std::pair<std::int64_t, Decision>> decisions;
  td::actor::ActorId<SessionDecisionLog> log;
  // Set when the session's log can no longer record anything; nothing is signed after.
  std::shared_ptr<std::atomic<bool>> stopped;

  // Set on a fence whose cause is that this node's earlier signing is unknown (a pending
  // history), for the operator hint a node at genesis logs.
  bool history_unknown = false;

  bool signing_stopped() const {
    return fenced || (stopped && stopped->load(std::memory_order_acquire));
  }
  bool leader_window_recorded(std::uint32_t window) const;

  static std::shared_ptr<const Admission> fence(td::Bits256 session, std::string reason);
};

// The admission a validator group signs under: `admission`, or a fence when none was given.
// A validator group is never built without one, so a missing admission is a fault on the
// building side and must not mean "sign without a record".
std::shared_ptr<const Admission> admission_for_validator_group(std::shared_ptr<const Admission> admission,
                                                               td::Bits256 session);

// ===== The header and the ledger =====

struct HeaderEntry {
  td::Bits256 session = td::Bits256::zero();
  Binding log;  // empty until the log file exists and is bound
};

// ===== Unknown signing history =====
//
// A ledger created where none could be trusted (none was there, or the one there was
// copied, replaced or damaged) cannot know what the identity signed before this process
// held its key. It starts pending and fences every session until the fence block M.
//
// t0 is per identity: the wall-clock time, rounded up to a second, at which this process
// took custody of the identity's consensus key and its binding to the validator id (the
// later of the two). Custody that is added, rebound or re-added later resets it; the
// identity's earlier signer stopped before this process held the key (the no-second-signer
// assumption), so nothing it signed can be in a session built after M.
//
// M is the first masterchain block this process applies after t0 was set with
// gen_utime >= t0 + kHistoryMarginSeconds and a catchain counter for every shard lineage
// (at most kMaxFenceEntries of them). The process records M per identity whether or not a
// ledger exists yet, so a validator-elect whose node has run long enough is admitted in its
// first session; the pending ledger created at its first admission is established from it
// directly.
//
// Why 91 s. Assume (i) this host's clock is within 30 s of true time, (ii) every honest
// validator's clock is within 30 s of true time, (iii) an honest validator refuses a block
// whose gen_utime is more than 30 s ahead of its clock, and (iv) more than two thirds of
// the weight is honest. The process read t0 at true time T0 >= t0 - 30 (i). M was accepted
// by an honest quorum, so gen_utime(M) <= true production time + 60 (ii, iii), and M was
// produced at true time >= gen_utime(M) - 60 >= t0 + 31 > T0. The extra second absorbs the
// rounding of t0 (up) and of gen_utime (whole seconds). If an assumption fails, M may
// predate the earlier signer's last signature; time sync is a requirement of the log.
//
// The ledger then records, for every shard lineage at M, its catchain counter, and from
// then on fences every session whose lineage is related to an entry with a counter at most
// kFenceCounterMargin above it. M must give a lineage for every workchain its configuration
// has started (active, enabled at or before gen_utime(M)): the masterchain collator adds
// such a workchain to the shard configuration of the block it builds, so every collated
// block has one, but the zerostate does not, and masterchain block 0 is never M.
//
// A session of a lineage no entry relates to, a workchain absent at M included, stays
// fenced: the ledger cannot show that the identity did not sign it elsewhere after M. A
// restart keeps an established fence, so a validator signs in a workchain created after its
// M only once, with the node stopped, this identity's ledger directory is moved aside, which
// takes a new t0 and M; other identities' ledgers stay in place.

inline constexpr std::uint32_t kHistoryMarginSeconds = 91;
// The largest counter a session built before M can carry, above the counter its lineage has
// at M:
//   masterchain: the current session is the configuration's cc_seqno; the tentative next
//     set's session is +1;
//   a split child not yet in the configuration reads its parent's counter (the ancestor
//     branch of get_shard_cc_seqno); its tentative next is +1;
//   a merge: the merged shard's counter is max(a, b) + 1, and its tentative next max + 2.
// So every session buildable before M on a lineage related to an entry carries at most
// entry + 2.
inline constexpr std::uint32_t kFenceCounterMargin = 2;
inline constexpr std::size_t kMaxFenceEntries = 256;
// What get_shard_cc_seqno answers when it cannot derive a counter.
inline constexpr std::uint32_t kCounterSentinel = ~0U;

enum class History : std::uint8_t {
  // Everything this node signed is in this ledger: it was created where the node had
  // never signed (the genesis ceremony, a test).
  Complete = 0,
  // Created over an unknown history; waiting for the fence block. Nothing is admitted.
  Pending = 1,
  // The fence block was applied; sessions are admitted only above the fence.
  Established = 2,
};

struct FenceEntry {
  std::int32_t workchain = 0;
  std::uint64_t shard = 0;
  std::uint32_t cc = 0;

  bool operator==(const FenceEntry& other) const = default;
};

// How the fence relates to the session of `shard` with catchain counter `cc`. Only Above
// signs; the others say why the session is fenced.
enum class FenceVerdict : std::uint8_t {
  // Above every related entry by more than kFenceCounterMargin.
  Above = 0,
  // At or below a related entry + kFenceCounterMargin, or a sentinel counter.
  AtOrBelow = 1,
  // Its workchain has entries, none related to its lineage.
  UnrelatedLineage = 2,
  // The stored fence has no entry in its workchain, as for a workchain created after the
  // fence block or a fence taken where the workchain had no lineage yet.
  AbsentWorkchain = 3,
};

// The bound is computed in 64 bits, so an entry near the top of the counter range fences
// everything above it rather than wrapping.
FenceVerdict fence_verdict(const std::vector<FenceEntry>& fence, ShardIdFull shard, std::uint32_t cc);

// Whether the fence keeps the session of `shard` with catchain counter `cc` from signing.
// Fails closed: anything but FenceVerdict::Above is fenced.
bool fenced_by_history(const std::vector<FenceEntry>& fence, ShardIdFull shard, std::uint32_t cc);

// A masterchain block offered as the fence block M: its id, its generation time and the
// catchain counter of every shard lineage at it, the masterchain included.
struct FenceBlock {
  BlockIdExt block;
  std::uint32_t gen_utime = 0;
  std::vector<FenceEntry> lineages;
  // The workchains, other than the masterchain, that the block's configuration has started:
  // active, and enabled at or before gen_utime. Not recorded; checked against `lineages`.
  std::vector<std::int32_t> started_workchains = {};
};

// Why `block` cannot be the fence block of a history waiting from `t0`; nullopt when it can.
// It can when it is not masterchain block 0, was generated at t0 + kHistoryMarginSeconds or
// later, gives a counter for each of between one and kMaxFenceEntries lineages, one of them
// the masterchain, and has a lineage in every started workchain.
std::optional<std::string> fence_block_refusal(const FenceBlock& block, std::uint64_t t0);

// The workchains in `started`, other than the masterchain and each once, that `fence` has no
// entry for. fence_verdict answers AbsentWorkchain for every session of each of them.
// The first kMaxStartedWorkchains of `started`, in a vector allocated for no more: what the
// ledger is told, so that neither the manager's last note nor the ledger's copy holds more.
std::vector<std::int32_t> bounded_started_workchains(const std::vector<std::int32_t>& started);

std::vector<std::int32_t> workchains_missing_from_fence(const std::vector<FenceEntry>& fence,
                                                        const std::vector<std::int32_t>& started);

// A custody time as t0 is kept: unix seconds, rounded up. A later t0 only ever fences more.
std::uint64_t custody_time(double unix_seconds);

// What this process knows of one validator identity's history: when it took custody of the
// identity (t0), and the fence block it has applied since, if any.
struct IdentityHistory {
  std::uint64_t t0 = 0;
  std::optional<FenceBlock> fence_block;
};

struct Header {
  td::Bits256 validator = td::Bits256::zero();
  Binding dir;
  std::optional<BlockIdExt> floor;
  History history = History::Complete;
  // The start time the pending history waits from (unix seconds, rounded up).
  std::uint64_t t0 = 0;
  std::vector<FenceEntry> fence;
  std::vector<HeaderEntry> entries;
};

std::string encode_header(const Header& header);
td::Result<Header> decode_header(td::Slice bytes);

std::string ledger_dir(const std::string& db_root);
// Retained ledgers for deliberate identity rebindings, in addition to the original one.
// They are never deleted automatically; refuse another identity once this bound is reached.
inline constexpr std::size_t kMaxIdentityLedgers = 4;

// Creates a complete ledger for `validator` in an empty `dir`: one that asserts the node
// has never signed. Only what knows that, the genesis ceremony or a test, may call this.
// `floor`, when given, is the block the ledger's history starts at (the zerostate).
td::Status create_ledger(const std::string& dir, const td::Bits256& validator,
                         std::shared_ptr<FileOps> ops = default_file_ops(),
                         std::optional<BlockIdExt> floor = std::nullopt);

enum class LedgerStatus { Trusted, Absent, Untrusted };

inline constexpr std::size_t kMaxStartedWorkchains = kMaxFenceEntries;
inline constexpr std::size_t kMaxGapErrorsPerCheck = 16;

class SigningLedger : public td::actor::Actor {
 public:
  // `clock` reads unix seconds, for tests of the start time; null reads the system clock.
  // `max_log_records` is each session log's ceiling, lowered only by tests.
  SigningLedger(std::string dir, std::shared_ptr<FileOps> ops = default_file_ops(),
                SessionDecisionLog::WriteGate gate = nullptr, std::function<double()> clock = nullptr,
                std::optional<td::Bits256> validator = std::nullopt, std::size_t max_log_records = kMaxLogRecords);

  void start_up() override;

  // The admission for `session` of `shard` with catchain counter `cc`, signed by
  // `validator`, whose history in this process is `history`. Repeated calls for one
  // admitted session in one process return the same log. Where no ledger could be trusted,
  // the first call creates a pending one, waiting from the later of `history.t0` and this
  // actor's start, and established at once from `history.fence_block` when that qualifies.
  // A pending ledger of this validator is established the same way.
  td::actor::Task<std::shared_ptr<const Admission>> admit(td::Bits256 validator, td::Bits256 session, ShardIdFull shard,
                                                          std::uint32_t cc, IdentityHistory history);

  // Offers `block` as the fence block of `validator`'s pending history, for an identity whose
  // custody in this process began at `t0`. The block must qualify against the later of `t0`
  // and the t0 the ledger stored. Answers whether the history is settled (complete or
  // established) afterwards; a ledger of another validator, or none, answers false.
  td::actor::Task<bool> offer_fence_block(td::Bits256 validator, std::uint64_t t0, FenceBlock block);

  td::actor::Task<History> history();
  // The workchains the configuration of the last applied masterchain block has started, as
  // bounded_started_workchains cut them, and how many there are in all. Each that an
  // established fence has no entry for, and so fences for good, is logged as an ERROR
  // naming this ledger, when the started workchains change and when a fence is
  // established; a ledger left with a gap is so reported once the node applies its first
  // masterchain block, but a fence established while a session is offered is reported
  // only then. A gap is logged again only after it was gone, or for a new fence. One
  // check logs at most kMaxGapErrorsPerCheck gaps one by one and the rest as a count; a
  // list that was cut is logged as an ERROR. Answers once the check is done, so that the
  // manager keeps at most one note in flight.
  td::actor::Task<> note_started_workchains(std::vector<std::int32_t> started, std::size_t total);
  // The gaps reported for the current fence: empty unless the ledger is trusted and
  // established.
  td::actor::Task<std::vector<std::int32_t>> fence_gaps();
  // The earliest custody time a fence may use, including a pending ledger from a previous
  // process and this actor's start. Read before the manager chooses its first fence block.
  td::actor::Task<std::uint64_t> history_start(td::Bits256 validator, std::uint64_t custody);

  // Forgets sessions that can no longer be recreated, and raises the floor to `floor`, in
  // one header write; their logs are deleted only after it.
  td::actor::Task<> prune(std::vector<td::Bits256> sessions, BlockIdExt floor);

  td::actor::Task<std::optional<BlockIdExt>> floor();
  td::actor::Task<LedgerStatus> status();
  // Why the ledger on disk is not trusted; empty when it is.
  td::actor::Task<std::string> untrusted_reason();

 private:
  void load_header();
  td::Status check_identity_capacity() const;
  td::Status write_header();
  std::string log_path(const td::Bits256& session) const;
  std::shared_ptr<const Admission> admit_now(const td::Bits256& validator, const td::Bits256& session,
                                             ShardIdFull shard, std::uint32_t cc, const IdentityHistory& history);
  // Replaces an absent or untrusted ledger with a pending one for `validator`, waiting from
  // the later of `history.t0` and this actor's start.
  td::Status start_unknown_history(const td::Bits256& validator, const IdentityHistory& history);
  // Establishes the pending history at `block`, which the caller has checked qualifies; one
  // header write, undone in memory when it fails.
  td::Status establish(const FenceBlock& block);
  // Logs each started workchain the established fence has no entry for and that is not
  // reported yet, and records the current gaps.
  void report_fence_gaps();

  std::string dir_;
  std::string original_dir_;
  std::optional<td::Bits256> bound_validator_;
  std::shared_ptr<FileOps> ops_;
  SessionDecisionLog::WriteGate gate_;
  std::function<double()> clock_;
  std::size_t max_log_records_;
  // This actor's start, rounded up: no t0 recorded by this process is earlier.
  std::uint64_t started_at_ = 0;
  LedgerStatus status_ = LedgerStatus::Absent;
  std::string untrusted_reason_;
  Header header_;
  std::map<td::Bits256, std::shared_ptr<const Admission>> admitted_;
  std::map<td::Bits256, td::actor::ActorOwn<SessionDecisionLog>> logs_;
  // As the manager last noted them, and the gaps already logged for the current fence; each
  // at most one entry per workchain of the masterchain configuration.
  std::vector<std::int32_t> started_workchains_;
  std::vector<std::int32_t> reported_gaps_;
};

}  // namespace tos::validator::consensus::signing
