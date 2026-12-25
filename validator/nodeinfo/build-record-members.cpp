/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include "block/validator-session-members.h"

#include "build-record-members.h"

namespace tos::nodeinfo {

std::vector<Member> members_from_descriptors(const std::vector<tos::ValidatorDescr> &descriptors) {
  std::vector<Member> members;
  members.reserve(descriptors.size());
  for (const auto &descriptor : descriptors) {
    // Only a classical descriptor may leave its transport identity implicit.
    // Asking for the identity of a post-quantum one without an address is a
    // programming error there, so it is answered here instead.
    if (descriptor.is_pq() && descriptor.addr.is_zero()) {
      continue;
    }
    // A descriptor is given as a validator set exports it, with its stable
    // identity settled. One that has none names no seat a record could be
    // for, so it is left out rather than listed under the zero identity.
    if (descriptor.validator_id.value.is_zero()) {
      continue;
    }
    Member member;
    member.pair.validator_id = descriptor.validator_id.value;
    member.pair.adnl_id = block::validator_adnl_identity(descriptor);
    member.weight = descriptor.weight;
    members.push_back(member);
  }
  return members;
}

MemberSets member_sets_from(const td::Ref<block::ValidatorSet> &previous, const td::Ref<block::ValidatorSet> &current,
                            const td::Ref<block::ValidatorSet> &next) {
  MemberSets sets;
  // A descriptor that names no seat is not listed; it is counted, so that a
  // list shorter than its set is never taken for the whole set.
  const auto read = [&sets](const td::Ref<block::ValidatorSet> &set) {
    const auto descriptors = set->export_vector();
    auto members = members_from_descriptors(descriptors);
    sets.unlisted += descriptors.size() - members.size();
    return members;
  };
  if (previous.not_null()) {
    sets.previous = read(previous);
  }
  if (current.not_null()) {
    sets.current = read(current);
  }
  if (next.not_null()) {
    sets.next = read(next);
  }
  return sets;
}

}  // namespace tos::nodeinfo
