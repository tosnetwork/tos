/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <algorithm>
#include <cstring>
#include <limits>
#include <set>

#include "auto/tl/tos_api.h"

#include "build-record.h"

namespace tos::nodeinfo {
namespace {

// The constructor id is the schema's, never a second copy of it.
constexpr td::int32 kConstructor = tos::tos_api::nodeinfo_buildRecord::ID;

static_assert(kCommitSize + kCommitPaddingSize == 32);
static_assert(kSupportedVersionOffset + 4 == kRecordSize);

struct NamedVerdict {
  Verdict verdict;
  td::Slice name;
};

const std::array<NamedVerdict, kVerdictCount> kVerdictNames{{
    {Verdict::accept, "accept"},
    {Verdict::not_simple_broadcast, "not_simple_broadcast"},
    {Verdict::source_key_not_ed25519, "source_key_not_ed25519"},
    {Verdict::bad_signature_length, "bad_signature_length"},
    {Verdict::nonzero_flags, "nonzero_flags"},
    {Verdict::bad_length, "bad_length"},
    {Verdict::bad_constructor, "bad_constructor"},
    {Verdict::unknown_member_pair, "unknown_member_pair"},
    {Verdict::wrong_network, "wrong_network"},
    {Verdict::nonzero_commit_padding, "nonzero_commit_padding"},
    {Verdict::issued_at_out_of_range, "issued_at_out_of_range"},
    {Verdict::supported_version_out_of_range, "supported_version_out_of_range"},
    {Verdict::issued_at_too_old, "issued_at_too_old"},
    {Verdict::issued_at_too_new, "issued_at_too_new"},
    {Verdict::not_newer, "not_newer"},
}};

td::int32 read_int(td::Slice payload, std::size_t offset) {
  const auto *p = payload.ubegin() + offset;
  const td::uint32 value = static_cast<td::uint32>(p[0]) | (static_cast<td::uint32>(p[1]) << 8) |
                           (static_cast<td::uint32>(p[2]) << 16) | (static_cast<td::uint32>(p[3]) << 24);
  return static_cast<td::int32>(value);
}

void write_int(std::string &out, std::size_t offset, td::int32 signed_value) {
  const auto value = static_cast<td::uint32>(signed_value);
  out[offset] = static_cast<char>(value & 0xff);
  out[offset + 1] = static_cast<char>((value >> 8) & 0xff);
  out[offset + 2] = static_cast<char>((value >> 16) & 0xff);
  out[offset + 3] = static_cast<char>((value >> 24) & 0xff);
}

td::Bits256 read_bits256(td::Slice payload, std::size_t offset) {
  td::Bits256 value;
  std::memcpy(value.data(), payload.ubegin() + offset, 32);
  return value;
}

// Rule 2. On accept the payload is exactly kRecordSize bytes, so every fixed
// offset below it is in range.
Verdict check_shape(td::Slice payload) {
  if (payload.size() != kRecordSize) {
    return Verdict::bad_length;
  }
  if (read_int(payload, 0) != kConstructor) {
    return Verdict::bad_constructor;
  }
  return Verdict::accept;
}

// Rule 5, for a payload that passed rule 2.
Verdict check_ranges(td::Slice payload) {
  const auto *padding = payload.ubegin() + kCommitPaddingOffset;
  if (std::any_of(padding, padding + kCommitPaddingSize, [](td::uint8 byte) { return byte != 0; })) {
    return Verdict::nonzero_commit_padding;
  }
  if (read_int(payload, kIssuedAtOffset) < 1) {
    return Verdict::issued_at_out_of_range;
  }
  if (read_int(payload, kSupportedVersionOffset) < 0) {
    return Verdict::supported_version_out_of_range;
  }
  return Verdict::accept;
}

// The fields of a payload that passed rules 2 and 5.
BuildRecord read_record(td::Slice payload) {
  BuildRecord record;
  record.network = read_bits256(payload, kNetworkOffset);
  record.validator_id = read_bits256(payload, kValidatorIdOffset);
  record.issued_at = read_int(payload, kIssuedAtOffset);
  record.client = read_int(payload, kClientOffset);
  std::memcpy(record.commit.data(), payload.ubegin() + kCommitOffset, kCommitSize);
  record.supported_version = read_int(payload, kSupportedVersionOffset);
  return record;
}

bool is_member_pair(std::span<const Member> members, const MemberPair &pair) {
  return std::any_of(members.begin(), members.end(), [&](const Member &member) { return member.pair == pair; });
}

bool add_seat(Tally &tally, td::uint64 weight) {
  if (tally.seats == std::numeric_limits<td::uint32>::max() ||
      weight > std::numeric_limits<td::uint64>::max() - tally.weight) {
    return false;
  }
  tally.seats += 1;
  tally.weight += weight;
  return true;
}

}  // namespace

bool BuildRecord::commit_known() const {
  return std::any_of(commit.begin(), commit.end(), [](td::uint8 byte) { return byte != 0; });
}

bool MemberPair::operator<(const MemberPair &other) const {
  const int by_validator = validator_id.compare(other.validator_id);
  if (by_validator != 0) {
    return by_validator < 0;
  }
  return adnl_id.compare(other.adnl_id) < 0;
}

td::Slice verdict_name(Verdict verdict) {
  for (const auto &entry : kVerdictNames) {
    if (entry.verdict == verdict) {
      return entry.name;
    }
  }
  return {};
}

std::optional<Verdict> verdict_from_name(td::Slice name) {
  for (const auto &entry : kVerdictNames) {
    if (entry.name == name) {
      return entry.verdict;
    }
  }
  return std::nullopt;
}

td::Slice seat_state_name(SeatState state) {
  switch (state) {
    case SeatState::fresh:
      return "fresh";
    case SeatState::stale:
      return "stale";
    case SeatState::none:
      return "none";
  }
  return {};
}

td::Result<std::string> encode_build_record(const BuildRecord &record) {
  if (record.issued_at < 1) {
    return td::Status::Error("build record: issued_at is outside 1..2^31-1");
  }
  if (record.supported_version < 0) {
    return td::Status::Error("build record: supported_version is outside 0..2^31-1");
  }
  std::string out(kRecordSize, '\0');
  write_int(out, 0, kConstructor);
  std::memcpy(out.data() + kNetworkOffset, record.network.data(), 32);
  std::memcpy(out.data() + kValidatorIdOffset, record.validator_id.data(), 32);
  write_int(out, kIssuedAtOffset, record.issued_at);
  write_int(out, kClientOffset, record.client);
  // The 12 bytes after the commit id stay zero.
  std::memcpy(out.data() + kCommitOffset, record.commit.data(), kCommitSize);
  write_int(out, kSupportedVersionOffset, record.supported_version);
  return out;
}

bool has_build_record_shape(td::Slice payload) {
  return check_shape(payload) == Verdict::accept;
}

Decoded decode_build_record(td::Slice payload) {
  Decoded decoded;
  decoded.verdict = check_shape(payload);
  if (decoded.verdict != Verdict::accept) {
    return decoded;
  }
  decoded.verdict = check_ranges(payload);
  if (decoded.verdict != Verdict::accept) {
    return decoded;
  }
  decoded.record = read_record(payload);
  return decoded;
}

Acceptance check_build_record(const EntryFacts &entry, const td::Bits256 &sender_adnl_id, td::Slice payload,
                              const LocalView &view, std::optional<td::int32> stored_issued_at) {
  const auto refuse = [](Verdict verdict) {
    Acceptance refused;
    refused.verdict = verdict;
    return refused;
  };

  // Rule 1.
  if (!entry.simple_broadcast) {
    return refuse(Verdict::not_simple_broadcast);
  }
  if (!entry.source_key_ed25519) {
    return refuse(Verdict::source_key_not_ed25519);
  }
  if (entry.signature_length != kSignatureSize) {
    return refuse(Verdict::bad_signature_length);
  }
  if (entry.flags != 0) {
    return refuse(Verdict::nonzero_flags);
  }

  // Rule 2.
  if (auto shape = check_shape(payload); shape != Verdict::accept) {
    return refuse(shape);
  }

  // Rule 3. Both halves have to belong to the same member of the same set: a
  // validator id from one member and a transport key from another is no seat.
  const MemberPair pair{read_bits256(payload, kValidatorIdOffset), sender_adnl_id};
  if (!is_member_pair(view.previous, pair) && !is_member_pair(view.current, pair) && !is_member_pair(view.next, pair)) {
    return refuse(Verdict::unknown_member_pair);
  }

  // Rule 4.
  if (read_bits256(payload, kNetworkOffset) != view.zero_state_file_hash) {
    return refuse(Verdict::wrong_network);
  }

  // Rule 5.
  if (auto ranges = check_ranges(payload); ranges != Verdict::accept) {
    return refuse(ranges);
  }

  // Rule 6. issued_at is 1..2^31-1 here, so neither bound can leave int64.
  const td::int64 issued_at = read_int(payload, kIssuedAtOffset);
  if (view.now > issued_at + kMaxClockDifference) {
    return refuse(Verdict::issued_at_too_old);
  }
  if (view.now < issued_at - kMaxClockDifference) {
    return refuse(Verdict::issued_at_too_new);
  }

  // Rule 7.
  if (stored_issued_at.has_value() && issued_at <= static_cast<td::int64>(*stored_issued_at)) {
    return refuse(Verdict::not_newer);
  }

  Acceptance accepted;
  accepted.verdict = Verdict::accept;
  accepted.record = read_record(payload);
  return accepted;
}

SeatState record_state(const BuildRecord &record, td::int64 now) {
  // issued_at is a 32-bit value, so the sum cannot leave int64.
  const td::int64 fresh_until = static_cast<td::int64>(record.issued_at) + kFreshSeconds;
  return now <= fresh_until ? SeatState::fresh : SeatState::stale;
}

BuildRecordCache::BuildRecordCache(const td::Bits256 &zero_state_file_hash)
    : zero_state_file_hash_(zero_state_file_hash) {
}

void BuildRecordCache::set_members(const MemberSets &sets) {
  std::set<MemberPair> admitted;
  std::set<MemberPair> refused;

  // One set at a time, in the order the caller gives them. A pair already
  // admitted through an earlier set takes no further room.
  const auto admit = [&](const std::vector<Member> &members) {
    std::vector<Member> kept;
    std::set<MemberPair> in_this_set;
    for (const auto &member : members) {
      if (!in_this_set.insert(member.pair).second) {
        continue;
      }
      if (!admitted.contains(member.pair)) {
        if (admitted.size() >= kCacheCapacity) {
          refused.insert(member.pair);
          continue;
        }
        admitted.insert(member.pair);
      }
      kept.push_back(member);
    }
    return kept;
  };

  current_ = admit(sets.current);
  has_next_ = sets.next.has_value();
  next_ = has_next_ ? admit(*sets.next) : std::vector<Member>{};
  previous_ = admit(sets.previous);
  seat_count_ = admitted.size();
  left_out_ = refused.size();
  unlisted_ = sets.unlisted;

  std::erase_if(records_, [&](const auto &entry) { return !admitted.contains(entry.first); });
}

const StoredRecord *BuildRecordCache::find(const MemberPair &pair) const {
  auto it = records_.find(pair);
  return it == records_.end() ? nullptr : &it->second;
}

Verdict BuildRecordCache::offer(const EntryFacts &entry, const td::Bits256 &sender_adnl_id, td::Slice payload,
                                td::int64 now) {
  // The stored record is looked up under the pair the payload claims. A
  // payload of another length names no pair and is refused by rule 1 or 2.
  std::optional<td::int32> stored_issued_at;
  if (payload.size() == kRecordSize) {
    if (const auto *stored = find(MemberPair{read_bits256(payload, kValidatorIdOffset), sender_adnl_id})) {
      stored_issued_at = stored->record.issued_at;
    }
  }

  LocalView view;
  view.zero_state_file_hash = zero_state_file_hash_;
  view.now = now;
  view.previous = previous_;
  view.current = current_;
  view.next = next_;
  auto acceptance = check_build_record(entry, sender_adnl_id, payload, view, stored_issued_at);
  if (acceptance.verdict != Verdict::accept) {
    return acceptance.verdict;
  }

  // Rule 3 held against the admitted seats, so the pair is one of at most
  // kCacheCapacity keys and this cannot add a key outside them.
  const MemberPair pair{acceptance.record.validator_id, sender_adnl_id};
  records_.insert_or_assign(pair, StoredRecord{acceptance.record, now});
  return Verdict::accept;
}

std::optional<std::vector<Seat>> BuildRecordCache::seats(SetKind kind, td::int64 now) const {
  if (kind == SetKind::next && !has_next_) {
    return std::nullopt;
  }
  const auto &members = kind == SetKind::current ? current_ : next_;
  std::vector<Seat> result;
  result.reserve(members.size());
  for (const auto &member : members) {
    Seat seat;
    seat.member = member;
    if (const auto *stored = find(member.pair)) {
      seat.state = record_state(stored->record, now);
      seat.record = *stored;
    }
    result.push_back(std::move(seat));
  }
  return result;
}

td::Result<Histogram> summarize(std::span<const Seat> seats) {
  Histogram histogram;
  for (const auto &seat : seats) {
    const auto weight = seat.member.weight;
    bool fits = add_seat(histogram.total, weight);
    // A seat without a record is `none` whatever its state field says, so a
    // malformed seat can never reach a version or a build.
    if (seat.state == SeatState::none || !seat.record.has_value()) {
      fits = fits && add_seat(histogram.none, weight);
    } else if (seat.state == SeatState::stale) {
      fits = fits && add_seat(histogram.stale, weight);
    } else {
      const auto &record = seat.record->record;
      fits = fits && add_seat(histogram.by_supported_version[record.supported_version], weight) &&
             add_seat(histogram.by_build[BuildKey{record.client, record.commit}], weight);
    }
    if (!fits) {
      return td::Status::Error("build record summary: a seat count or a weight sum does not fit");
    }
  }
  return histogram;
}

}  // namespace tos::nodeinfo
