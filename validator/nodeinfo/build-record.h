/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// The node build record: a validator's self-reported build, for display only.
//
// This header is the whole of the record's logic that does not touch the
// network: the value type and its 112-byte encoding, the acceptance rules as a
// pure function, and the bounded cache of accepted records. It depends on no
// overlay, actor or chain-state type, so it can be tested alone and used by a
// read interface. The specification is doc/node-build-record.md.
//
// A record says only that the holder of a validator's transport key reported
// these values. It proves neither the build nor anything about the validator's
// behaviour, it is not post-quantum secure, and nothing may act on it.

#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "crypto/common/bitstring.h"
#include "crypto/pq/pq-launch-limits.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/int_types.h"

namespace tos::nodeinfo {

// ─── Wire layout ────────────────────────────────────────────────────────
// constructor 4 | network 32 | validator_id 32 | issued_at 4 | client 4 |
// commit 32 (20 bytes of commit id, then 12 zero bytes) | supported_version 4
inline constexpr std::size_t kRecordSize = 112;
inline constexpr std::size_t kCommitSize = 20;
inline constexpr std::size_t kCommitPaddingSize = 12;
inline constexpr std::size_t kNetworkOffset = 4;
inline constexpr std::size_t kValidatorIdOffset = 36;
inline constexpr std::size_t kIssuedAtOffset = 68;
inline constexpr std::size_t kClientOffset = 72;
inline constexpr std::size_t kCommitOffset = 76;
inline constexpr std::size_t kCommitPaddingOffset = kCommitOffset + kCommitSize;
inline constexpr std::size_t kSupportedVersionOffset = 108;

// ─── Rule constants ─────────────────────────────────────────────────────
// A record is accepted while the receiver's clock and `issued_at` differ by at
// most this many seconds, in either direction.
inline constexpr td::int64 kMaxClockDifference = 60;
// A stored record is fresh up to and including `issued_at` plus this many
// seconds, and stale from the next second on.
inline constexpr td::int64 kFreshSeconds = 1800;
// The only signature length the dedicated entry may report.
inline constexpr std::size_t kSignatureSize = 64;
// Seats the cache holds: the previous, current and next validator sets, each
// at the protocol's ceiling on the size of a set. The cache never grows past
// it; members that do not fit are counted and the cache is marked incomplete.
inline constexpr std::size_t kCacheCapacity = 3 * tos::pq::launch_limits::max_total_validators;

// Registered values of `client`. Any other value is accepted and shown as a
// number.
inline constexpr td::int32 kClientCpp = 1;
inline constexpr td::int32 kClientRust = 2;

using CommitId = std::array<td::uint8, kCommitSize>;

// A record whose fields are all within their ranges. `issued_at` is 1 to
// 2^31-1 and `supported_version` is 0 to 2^31-1; a negative value of either
// has no meaning and is refused on both encoding and decoding. `client` is any
// 32-bit value. An all-zero `commit` means the build does not know its commit.
struct BuildRecord {
  td::Bits256 network = td::Bits256::zero();
  td::Bits256 validator_id = td::Bits256::zero();
  td::int32 issued_at{0};
  td::int32 client{0};
  CommitId commit{};
  td::int32 supported_version{0};

  bool commit_known() const;
  bool operator==(const BuildRecord &other) const = default;
};

// The outcome of looking at one payload: accepted, or the first rule it broke.
// The names are part of the contract: they label counters and appear in the
// stored vectors. Add values only at the end.
enum class Verdict : td::uint8 {
  accept = 0,
  // Rule 1: the facts of the entry the payload arrived through.
  not_simple_broadcast,
  source_key_not_ed25519,
  bad_signature_length,
  nonzero_flags,
  // Rule 2: the shape of the payload.
  bad_length,
  bad_constructor,
  // Rule 3: (validator_id, sender) is not a member pair of any of the three sets.
  unknown_member_pair,
  // Rule 4.
  wrong_network,
  // Rule 5: field ranges.
  nonzero_commit_padding,
  issued_at_out_of_range,
  supported_version_out_of_range,
  // Rule 6: the receiver's clock is more than kMaxClockDifference past, or
  // short of, `issued_at`.
  issued_at_too_old,
  issued_at_too_new,
  // Rule 7: not strictly newer than the record already held for the pair.
  not_newer,
};
inline constexpr std::size_t kVerdictCount = 15;

// The stable name of a verdict, or an empty slice for a value outside the enum.
td::Slice verdict_name(Verdict verdict);
std::optional<Verdict> verdict_from_name(td::Slice name);

// The 112 bytes of a record. Refuses a record whose `issued_at` or
// `supported_version` is outside its range, so nothing this build encodes is
// refused by its own decoder.
td::Result<std::string> encode_build_record(const BuildRecord &record);

struct Decoded {
  // accept, or one of the rule 2 and rule 5 verdicts.
  Verdict verdict{Verdict::bad_length};
  // Meaningful only when verdict is accept.
  BuildRecord record;
};
// Rules 2 and 5 alone: the checks that need nothing but the bytes. Encoding
// the record of an accepted payload gives back the payload, byte for byte.
Decoded decode_build_record(td::Slice payload);

// Whether a payload has a record's length and constructor, and nothing more:
// the two comparisons that tell a record from any other payload.
bool has_build_record_shape(td::Slice payload);

// ─── Acceptance ─────────────────────────────────────────────────────────

// What the dedicated simple-broadcast entry knows about the delivery. The
// entry runs after the overlay verified the broadcast signature with the
// sender's full public key; these are the properties of that verification the
// record relies on, because the verifier is chosen by key type.
struct EntryFacts {
  bool simple_broadcast{false};
  bool source_key_ed25519{false};
  std::size_t signature_length{0};
  td::uint32 flags{0};
};

// A seat: the validator's stable identity together with the short id of its
// transport key. The same transport key may sit on different seats in
// different sets, so neither half identifies a seat alone.
struct MemberPair {
  td::Bits256 validator_id = td::Bits256::zero();
  td::Bits256 adnl_id = td::Bits256::zero();

  bool operator==(const MemberPair &other) const = default;
  bool operator<(const MemberPair &other) const;
};

struct Member {
  MemberPair pair;
  td::uint64 weight{0};

  bool operator==(const Member &other) const = default;
};

// The receiver's own knowledge. The three sets are the members of
// ConfigParam 32, 34 and 36 and stay separate.
struct LocalView {
  td::Bits256 zero_state_file_hash = td::Bits256::zero();
  td::int64 now{0};
  std::span<const Member> previous;
  std::span<const Member> current;
  std::span<const Member> next;
};

struct Acceptance {
  Verdict verdict{Verdict::not_simple_broadcast};
  // Meaningful only when verdict is accept.
  BuildRecord record;
};

// The acceptance rules, in order; the first one broken is the verdict. Reads
// nothing but its arguments and changes nothing. `stored_issued_at` is the
// `issued_at` of the record already held for (payload's validator_id, sender),
// if there is one.
Acceptance check_build_record(const EntryFacts &entry, const td::Bits256 &sender_adnl_id, td::Slice payload,
                              const LocalView &view, std::optional<td::int32> stored_issued_at);

// ─── Cache ──────────────────────────────────────────────────────────────

enum class SetKind : td::uint8 { current, next };
enum class SeatState : td::uint8 { fresh, stale, none };
td::Slice seat_state_name(SeatState state);

struct StoredRecord {
  BuildRecord record;
  td::int64 received_at{0};

  bool operator==(const StoredRecord &other) const = default;
};

// fresh while now <= issued_at + kFreshSeconds, stale after.
SeatState record_state(const BuildRecord &record, td::int64 now);

struct Seat {
  Member member;
  SeatState state{SeatState::none};
  // Absent exactly when state is none. A stale seat keeps the last record seen.
  std::optional<StoredRecord> record;
};

struct MemberSets {
  std::vector<Member> current;
  // Absent while the next set is not decided, which is not the same as empty.
  std::optional<std::vector<Member>> next;
  std::vector<Member> previous;
  // Members the node's sets hold that are not listed above because the reader
  // of the sets could not name their seat. They have no seat here, so every
  // count taken over the lists is short by them.
  std::size_t unlisted{0};
};

// Accepted records, one per seat of the three sets, bounded by kCacheCapacity.
// Not thread safe; the owner serializes access.
class BuildRecordCache {
 public:
  explicit BuildRecordCache(const td::Bits256 &zero_state_file_hash);

  // Replaces the sets. Seats are admitted in the order current, next,
  // previous; a pair listed twice in one set counts once. Pairs that do not
  // fit are left out, counted and reported through incomplete(), and so are
  // the members the caller could not list. Records of pairs no longer in any
  // admitted set are dropped.
  void set_members(const MemberSets &sets);

  // Applies the acceptance rules against the admitted seats and, on accept,
  // stores the record under (validator_id, sender). A member that was left out
  // for lack of room is not a seat here and its record is refused as
  // unknown_member_pair.
  Verdict offer(const EntryFacts &entry, const td::Bits256 &sender_adnl_id, td::Slice payload, td::int64 now);

  // Every admitted member of one set, in the set's order, with its state at
  // `now`. Absent for the next set while it is not decided.
  std::optional<std::vector<Seat>> seats(SetKind kind, td::int64 now) const;

  const StoredRecord *find(const MemberPair &pair) const;
  std::size_t record_count() const {
    return records_.size();
  }
  std::size_t seat_count() const {
    return seat_count_;
  }
  static constexpr std::size_t capacity() {
    return kCacheCapacity;
  }
  // Distinct pairs of the latest sets that were left out for lack of room.
  std::size_t left_out() const {
    return left_out_;
  }
  // Members of the latest sets that their reader could not list as seats.
  std::size_t unlisted() const {
    return unlisted_;
  }
  // The seats are not all the members of the latest sets, for either reason.
  bool incomplete() const {
    return left_out_ != 0 || unlisted_ != 0;
  }
  const td::Bits256 &zero_state_file_hash() const {
    return zero_state_file_hash_;
  }

 private:
  td::Bits256 zero_state_file_hash_;
  std::vector<Member> previous_;
  std::vector<Member> current_;
  std::vector<Member> next_;
  bool has_next_{false};
  std::size_t seat_count_{0};
  std::size_t left_out_{0};
  std::size_t unlisted_{0};
  std::map<MemberPair, StoredRecord> records_;
};

// ─── Summary of one set ─────────────────────────────────────────────────

struct Tally {
  td::uint32 seats{0};
  td::uint64 weight{0};

  bool operator==(const Tally &other) const = default;
};

struct BuildKey {
  td::int32 client{0};
  CommitId commit{};

  auto operator<=>(const BuildKey &other) const = default;
};

// Seats and weight of one set. A seat is counted in exactly one of `none`,
// `stale` and one version; a fresh seat is also counted under its build. A
// seat that is not fresh adds to no version and to no build.
struct Histogram {
  Tally total;
  Tally none;
  Tally stale;
  std::map<td::int32, Tally> by_supported_version;
  std::map<BuildKey, Tally> by_build;
};

// An error if a count or a weight sum does not fit its type.
td::Result<Histogram> summarize(std::span<const Seat> seats);

// ─── A reading of the whole cache ───────────────────────────────────────

// A reader of the cache is told how long the node has had its sets only as
// far as it needs to know: in whole minutes, and no further than the time in
// which every validator sends once. The moment the node started is not told.
inline constexpr td::int32 kWarmSecondsStep = 60;
inline constexpr td::int32 kWarmSecondsCap = 660;

// The seconds from `since` to `now`, rounded down to a whole step and capped;
// 0 if the clock went back.
constexpr td::int32 warm_seconds(td::int64 since, td::int64 now) {
  if (now <= since) {
    return 0;
  }
  // The subtraction is done only where it cannot overflow.
  if (since < 0 || now - since >= kWarmSecondsCap) {
    return kWarmSecondsCap;
  }
  const auto elapsed = static_cast<td::int32>(now - since);
  return elapsed - elapsed % kWarmSecondsStep;
}

// What one node holds at one clock value, for a read interface. It is the
// node's own view: nothing in it is proven by a block, and the records in it
// are what validators reported about themselves.
struct CacheReading {
  // The network the cache is for.
  td::Bits256 zero_state_file_hash = td::Bits256::zero();
  // The clock value every state below was computed at.
  td::int64 now{0};
  // The validator sets have been read at least once. It says nothing about
  // whether the node is in sync or how long it has been listening.
  bool warm{false};
  // How long ago the sets were first read, as `warm_seconds` states it;
  // absent while cold.
  std::optional<td::int32> warm_seconds;
  // The masterchain seqno of the key block the sets were last read from; 0
  // is the zero state. Absent while cold, and when the sets were given
  // without a key block.
  std::optional<td::uint32> sets_seqno;
  std::size_t left_out{0};
  std::size_t unlisted{0};
  // The seats of the current set in the set's order; empty while cold.
  std::vector<Seat> current;
  // Absent while cold and while the next set is not decided.
  std::optional<std::vector<Seat>> next;

  bool incomplete() const {
    return left_out != 0 || unlisted != 0;
  }
};

}  // namespace tos::nodeinfo
