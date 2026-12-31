/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "keys/keys.hpp"
#include "validator/certificate-sender-gate.h"
#include "validator/validator-transport-authority.h"

namespace {

[[noreturn]] void fail(const std::string &message) {
  std::cerr << "TRANSPORT_AUTHORITY_FAILURE: " << message << '\n';
  std::exit(1);
}

void require(bool condition, const std::string &message) {
  if (!condition) {
    fail(message);
  }
}

td::Bits256 fill(unsigned char value) {
  td::Bits256 result;
  std::memset(result.data(), value, result.as_slice().size());
  return result;
}

}  // namespace

int main() {
  auto transport_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto rotated_transport_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto permanent_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto other_validator_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto recipient_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
  auto transport_id = tos::adnl::AdnlNodeIdShort{transport_key.compute_short_id()};
  auto recipient_id = tos::adnl::AdnlNodeIdShort{recipient_key.compute_short_id()};

  const auto validator_id = tos::ValidatorId{fill(0x41)};
  const auto key_id_before = tos::ConsensusKeyId{fill(0x51)};
  const auto key_id_after = tos::ConsensusKeyId{fill(0x52)};
  require(validator_id.value != key_id_before.value && validator_id.value != transport_id.bits256_value() &&
              key_id_before.value != transport_id.bits256_value(),
          "fixture identities are not distinct");

  tos::ValidatorDescr before{
      validator_id, 1, key_id_before, std::string(1312, '\x11'), 10, transport_id.bits256_value()};
  tos::ValidatorDescr after{validator_id, 1, key_id_after, std::string(1312, '\x22'), 10, transport_id.bits256_value()};
  const std::set<tos::PublicKeyHash> configured_adnl{transport_id.pubkey_hash()};
  auto pq_local = tos::validator::local_pq_validator_adnl_ids({before}, validator_id, key_id_before, configured_adnl);
  require(pq_local == std::set{transport_id}, "PQ-only custody did not register its transport identity");
  require(tos::validator::local_pq_validator_adnl_ids({before}, validator_id, key_id_after, configured_adnl).empty(),
          "rotated consensus key registered an identity whose custody is not held");
  require(tos::validator::local_pq_validator_adnl_ids({before}, tos::ValidatorId{fill(0x42)}, key_id_before,
                                                      configured_adnl)
              .empty(),
          "another validator identity registered this node's transport key");
  require(tos::validator::local_pq_validator_adnl_ids({before}, validator_id, key_id_before, {}).empty(),
          "missing configured ADNL key registered validator transport authority");
  // The members of the internal overlays, sorted and each of them once: the ADNL ids, not the validator ids or
  // the keys.
  const auto other_id = tos::adnl::AdnlNodeIdShort{other_validator_key.compute_short_id()};
  tos::ValidatorDescr next_validator{tos::ValidatorId{fill(0x43)}, 1,  tos::ConsensusKeyId{fill(0x53)},
                                     std::string(1312, '\x33'),    10, other_id.bits256_value()};
  require(tos::validator::fast_sync_validator_adnl_ids({before}) == std::vector{transport_id},
          "fast-sync validator membership did not use the explicit ADNL identity");
  auto both = std::vector{transport_id, other_id};
  std::sort(both.begin(), both.end());
  require(tos::validator::fast_sync_validator_adnl_ids({before, next_validator, after}) == both &&
              tos::validator::fast_sync_validator_adnl_ids({next_validator, before}) == both,
          "fast-sync validator membership is not a sorted list without repetitions");
  require(tos::validator::fast_sync_validator_adnl_ids({}).empty(), "an empty set has fast-sync members");

  const auto roots =
      tos::validator::canonical_validator_transport_roots({tos::validator::validator_transport_root(before)});
  require(roots == std::vector{transport_id.pubkey_hash()},
          "post-quantum descriptor did not authorize its explicit ADNL identity");

  tos::validator::ValidatorAdnlRefCounts local_validator_adnl_ids;
  for (auto id : pq_local) {
    require(tos::validator::add_validator_adnl_reference(local_validator_adnl_ids, id),
            "PQ-only startup registration was not the first reference");
  }
  // Who signs the certificates of the public shard overlays.
  const auto signer = [&](const std::vector<tos::PublicKeyHash> &from) {
    return tos::validator::select_validator_transport_signer(tos::validator::canonical_validator_transport_roots(from),
                                                             local_validator_adnl_ids);
  };
  require(signer(roots) == transport_id.pubkey_hash(), "the held validator ADNL key was not selected as signer");
  require(signer({tos::PublicKeyHash{validator_id.value}}).is_zero(), "validator_id is a transport authority");
  require(signer({tos::PublicKeyHash{key_id_before.value}}).is_zero(), "a consensus key is a transport authority");
  require(signer({permanent_key.compute_short_id()}).is_zero(), "an unrelated permanent key is a transport authority");
  require(signer({other_id.pubkey_hash()}).is_zero(), "another validator's ADNL key was selected as signer");
  tos::validator::ValidatorAdnlRefCounts old_permanent_source;
  tos::validator::add_validator_adnl_reference(old_permanent_source,
                                               tos::adnl::AdnlNodeIdShort{permanent_key.compute_short_id()});
  require(tos::validator::select_validator_transport_signer(roots, old_permanent_source).is_zero(),
          "a legacy permanent key was selected under ADNL roots");
  std::cout << "CERTIFICATE_SIGNER: only the held validator ADNL key is selected\n";

  auto roots_after_consensus_rotation =
      tos::validator::canonical_validator_transport_roots({tos::validator::validator_transport_root(after)});
  require(roots_after_consensus_rotation == roots, "consensus-key rotation changed transport authority");

  tos::ValidatorDescr after_adnl_rotation{validator_id, 1,
                                          key_id_after, std::string(1312, '\x22'),
                                          10,           rotated_transport_key.compute_short_id().bits256_value()};
  auto roots_after_adnl_rotation = tos::validator::canonical_validator_transport_roots(
      {tos::validator::validator_transport_root(after_adnl_rotation)});
  require(signer(roots_after_adnl_rotation).is_zero(), "the old transport key survived an ADNL authority rotation");

  require(!tos::validator::add_validator_adnl_reference(local_validator_adnl_ids, transport_id),
          "overlapping window did not increment the existing reference");
  require(local_validator_adnl_ids.at(transport_id) == 2, "overlapping windows did not retain two references");
  require(!tos::validator::del_validator_adnl_reference(local_validator_adnl_ids, transport_id),
          "first runtime delete removed an overlapping ADNL identity");
  require(
      tos::validator::select_validator_transport_signer(roots, local_validator_adnl_ids) == transport_id.pubkey_hash(),
      "one surviving window did not preserve the transport signer");
  require(tos::validator::del_validator_adnl_reference(local_validator_adnl_ids, transport_id),
          "expiry of the last window did not remove the ADNL identity");
  require(tos::validator::select_validator_transport_signer(roots, local_validator_adnl_ids).is_zero(),
          "node without a local transport key still selected a certificate signer");
  std::cout << "REGISTRY_LIFECYCLE: startup/add/delete/expiry/overlap/no-key all enforced\n";

  // Certificates are taken only from a validator transport identity of the previous, current or
  // next set; a validator_id, consensus key or any other ADNL id is dropped.
  std::set<tos::adnl::AdnlNodeIdShort> senders;
  tos::validator::add_validator_transport_senders(senders, {before});
  tos::validator::add_validator_transport_senders(senders, {next_validator});
  require(senders == std::set{transport_id, other_id},
          "validator sender set is not the transport identities of the given sets");
  for (auto src : {recipient_id, tos::adnl::AdnlNodeIdShort{permanent_key.compute_short_id()},
                   tos::adnl::AdnlNodeIdShort{validator_id.value}, tos::adnl::AdnlNodeIdShort{key_id_before.value}}) {
    require(!tos::validator::shard_overlay_certificate_sender_allowed(src, true, {}, senders),
            "certificate pushed by a non-validator ADNL id was not dropped");
  }
  // Once the sets no longer list a validator, its pushes are dropped too.
  std::set<tos::adnl::AdnlNodeIdShort> rotated;
  tos::validator::add_validator_transport_senders(rotated, {after_adnl_rotation});
  require(!tos::validator::shard_overlay_certificate_sender_allowed(transport_id, true, {}, rotated),
          "certificate from a former validator transport identity was accepted after rotation");

  const std::set<tos::adnl::AdnlNodeIdShort> configured{recipient_id};
  require(tos::validator::shard_overlay_certificate_sender_allowed(transport_id, true, configured, senders) &&
              !tos::validator::shard_overlay_certificate_sender_allowed(recipient_id, true, configured, senders),
          "accept-from-any-validator mode did not require a validator transport identity");
  require(tos::validator::shard_overlay_certificate_sender_allowed(recipient_id, false, configured, senders) &&
              !tos::validator::shard_overlay_certificate_sender_allowed(transport_id, false, configured, senders),
          "configured-sender mode did not require a configured sender");
  std::cout << "CERTIFICATE_SENDER_GATE: only validator transport identities reach the import checks\n";
  return 0;
}
