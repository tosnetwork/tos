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
  if (previous.not_null()) {
    sets.previous = members_from_descriptors(previous->export_vector());
  }
  if (current.not_null()) {
    sets.current = members_from_descriptors(current->export_vector());
  }
  if (next.not_null()) {
    sets.next = members_from_descriptors(next->export_vector());
  }
  return sets;
}

}  // namespace tos::nodeinfo
