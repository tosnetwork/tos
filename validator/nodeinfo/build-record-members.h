/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// From the node's validator sets to the seats of the build-record cache.
//
// A seat pairs the two identities the node already uses: the stable validator
// id that the block-production interface reports, and the transport identity
// that authorizes a validator's broadcasts.

#include <vector>

#include "block/validator-set.h"
#include "tos/tos-types.h"

#include "build-record.h"

namespace tos::nodeinfo {

// One seat per descriptor, in the descriptors' order. A post-quantum
// descriptor without a transport address names no sender and is left out.
// The descriptors are taken as a validator set exports them: one whose
// stable identity is unset names no seat and is left out as well.
std::vector<Member> members_from_descriptors(const std::vector<tos::ValidatorDescr> &descriptors);

// The sets of ConfigParam 32, 34 and 36 as the configuration returns them; a
// null reference is a set the configuration does not hold. Members of a set
// that are left out of its list are counted in `unlisted`.
MemberSets member_sets_from(const td::Ref<block::ValidatorSet> &previous, const td::Ref<block::ValidatorSet> &current,
                            const td::Ref<block::ValidatorSet> &next);

}  // namespace tos::nodeinfo
