/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

#include <algorithm>
#include <map>
#include <set>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "block/validator-session-members.h"

namespace tos::validator {

using ValidatorAdnlRefCounts = std::map<adnl::AdnlNodeIdShort, std::size_t>;

struct FastSyncValidatorTransportAuthority {
  std::vector<PublicKeyHash> roots;
  std::vector<adnl::AdnlNodeIdShort> validator_adnl_ids;
};

// Overlay membership is an Ed25519 transport authority. A post-quantum
// consensus key, stable validator identity, and historical permanent key are
// deliberately outside this namespace.
inline PublicKeyHash validator_transport_root(const ValidatorDescr &descr) {
  return PublicKeyHash{block::validator_adnl_identity(descr)};
}

// A seat this node holds: the validator's stable identity together with the
// transport key the same descriptor registers. Neither half is enough alone:
// one transport key may serve different validators in different sets.
struct LocalValidatorSeat {
  ValidatorId validator_id;
  adnl::AdnlNodeIdShort adnl_id;
};

// The seats of one validator set that this node holds: the descriptors that
// carry the PQ identity and the consensus key actually held by this node and
// whose transport key is configured here. Other descriptors that name the
// same transport key are not this node's, and other configured ADNL keys do
// not confer validator roles.
inline std::vector<LocalValidatorSeat> local_pq_validator_seats(const std::vector<ValidatorDescr> &validators,
                                                                ValidatorId validator_id, ConsensusKeyId held_key,
                                                                const std::set<PublicKeyHash> &configured_adnl_ids) {
  std::vector<LocalValidatorSeat> result;
  for (const auto &descr : validators) {
    if (!descr.is_pq() || descr.validator_id != validator_id || descr.key_id != held_key) {
      continue;
    }
    auto root = validator_transport_root(descr);
    if (!root.is_zero() && configured_adnl_ids.contains(root)) {
      result.push_back(LocalValidatorSeat{descr.validator_id, adnl::AdnlNodeIdShort{root}});
    }
  }
  return result;
}

// Register only transport keys of the PQ identity and consensus key actually
// held by this node. Other configured ADNL keys do not confer validator roles.
inline std::set<adnl::AdnlNodeIdShort> local_pq_validator_adnl_ids(const std::vector<ValidatorDescr> &validators,
                                                                   ValidatorId validator_id, ConsensusKeyId held_key,
                                                                   const std::set<PublicKeyHash> &configured_adnl_ids) {
  std::set<adnl::AdnlNodeIdShort> result;
  for (const auto &seat : local_pq_validator_seats(validators, validator_id, held_key, configured_adnl_ids)) {
    result.insert(seat.adnl_id);
  }
  return result;
}

inline bool add_validator_adnl_reference(ValidatorAdnlRefCounts &ids, adnl::AdnlNodeIdShort id) {
  return ++ids[id] == 1;
}

inline bool del_validator_adnl_reference(ValidatorAdnlRefCounts &ids, adnl::AdnlNodeIdShort id) {
  auto it = ids.find(id);
  if (it == ids.end()) {
    return false;
  }
  if (--it->second == 0) {
    ids.erase(it);
    return true;
  }
  return false;
}

inline std::vector<PublicKeyHash> canonical_validator_transport_roots(std::vector<PublicKeyHash> roots) {
  std::sort(roots.begin(), roots.end());
  roots.erase(std::unique(roots.begin(), roots.end()), roots.end());
  return roots;
}

// Fast-sync overlays authorize certificates and direct validator membership from
// the same descriptor field. Keeping this extraction in one production helper is
// what makes a wrong namespace (validator_id, consensus key, or permanent key)
// observable as a behavioral failure rather than two internally consistent lists.
inline FastSyncValidatorTransportAuthority fast_sync_validator_transport_authority(
    const std::vector<ValidatorDescr> &validators) {
  FastSyncValidatorTransportAuthority result;
  result.roots.reserve(validators.size());
  result.validator_adnl_ids.reserve(validators.size());
  for (const auto &validator : validators) {
    auto root = validator_transport_root(validator);
    result.roots.push_back(root);
    result.validator_adnl_ids.emplace_back(root);
  }
  result.roots = canonical_validator_transport_roots(std::move(result.roots));
  std::sort(result.validator_adnl_ids.begin(), result.validator_adnl_ids.end());
  result.validator_adnl_ids.erase(std::unique(result.validator_adnl_ids.begin(), result.validator_adnl_ids.end()),
                                  result.validator_adnl_ids.end());
  return result;
}

inline PublicKeyHash select_validator_transport_signer(const std::vector<PublicKeyHash> &roots,
                                                       const ValidatorAdnlRefCounts &local_ids) {
  for (const auto &root : roots) {
    if (local_ids.contains(adnl::AdnlNodeIdShort{root})) {
      return root;
    }
  }
  // An observer without one of the authorized ADNL private keys remains an
  // operational full node, but cannot issue a membership certificate.
  return PublicKeyHash::zero();
}

inline std::set<adnl::AdnlNodeIdShort> validator_adnl_id_set(const ValidatorAdnlRefCounts &ids) {
  std::set<adnl::AdnlNodeIdShort> result;
  for (const auto &[id, _] : ids) {
    result.insert(id);
  }
  return result;
}

}  // namespace tos::validator
