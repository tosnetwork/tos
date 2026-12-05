/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "crypto/block/pq-signature-limits.h"

#include "block-signature-carrier-common.h"

namespace {

[[noreturn]] void fail(const char* text) {
  std::fprintf(stderr, "%s\n", text);
  std::exit(1);
}

enum class ExternalVerdict { accepted, oversize, invalid_signature };

template <class Verify>
ExternalVerdict model_byte_gate_before_verifier(td::Slice bytes, Verify&& verify) {
  if (!block::pq::pq_block_signatures_accepts_serialized_size(bytes.size())) {
    return ExternalVerdict::oversize;
  }
  return verify(bytes) ? ExternalVerdict::accepted : ExternalVerdict::invalid_signature;
}

}  // namespace

int main() {
  using namespace block_signature_carrier_test;

  const auto signatures400 = make_signatures(400, false);
  const auto root400 = signature_set_cell(signatures400);
  const auto boc400 = boc(root400);
  if (boc400.size() != 1020996) {
    fail("PROPERTY_A_CANONICAL_SIZE_FAILED: canonical 400-signer BOC size drifted");
  }
  if (!block::pq::pq_block_signatures_accepts_serialized_size(boc400.size())) {
    fail("PROPERTY_A_400_FIT_FAILED: canonical 400-signer BOC does not fit the frozen persisted envelope");
  }

  auto signatures87 = make_signatures(400, false);
  for (std::size_t i = 0; i < signatures87.size(); ++i) {
    signatures87[i].suite = static_cast<td::uint16>(tos::pq::PQAlgorithmId::mldsa87);
    signatures87[i].signature = patterned_signature(i, tos::pq::mldsa87_signature_bytes);
  }
  if (finality_broadcast_tl(signatures87).size() != block::pq::pq_block_finality_broadcast_mldsa87_max_bytes) {
    fail("MLDSA87_FINALITY_CAPACITY_FAILED: measured TL size differs from cache admission budget");
  }
  const auto node87 = block::BlockSignatureSet::fetch_node_checked(node_signature_set(signatures87));
  const auto lite87 = block::BlockSignatureSet::fetch_lite_checked(lite_signature_set(signatures87));
  for (const auto* parsed : {&node87, &lite87}) {
    if (parsed->is_error()) {
      fail("MLDSA87_WIRE_DECODE_FAILED: the route refused a structural ML-DSA-87 signature set");
    }
    const auto signatures = parsed->ok()->export_pq_signatures();
    if (signatures.is_error() || signatures.ok().size() != signatures87.size() ||
        signatures.ok().back().algorithm_id != tos::pq::PQAlgorithmId::mldsa87 ||
        signatures.ok().back().signature.as_slice() != signatures87.back().signature.as_slice()) {
      fail("MLDSA87_WIRE_DECODE_FAILED: the route did not preserve the last signature");
    }
  }
  const auto boc87 = boc(signature_set_cell(signatures87));
  if (!block::pq::pq_block_signatures_accepts_serialized_size(boc87.size())) {
    fail("MLDSA87_PERSISTED_CAPACITY_FAILED: canonical 400-signer BOC exceeds envelope");
  }
  std::printf("MLDSA87_CARRIER_BOUND_OK boc400=%zu node400=%zu\n", boc87.size(),
              block::pq::pq_block_finality_broadcast_mldsa87_max_bytes);

  // An undeclared dictionary entry must be rejected before reading its value.
  vm::Dictionary unexpected_entry{16};
  vm::CellBuilder invalid_pair;
  invalid_pair.store_long(0, 1);
  vm::CellBuilder invalid_set;
  invalid_set.store_long(0x13, 8).store_long(validator_set_hash, 32).store_long(catchain_seqno, 32);
  invalid_set.store_long(0, 32).store_long(0, 64);
  if (!unexpected_entry.set_builder(td::BitArray<16>::zero(), invalid_pair) ||
      !invalid_set.store_maybe_ref(unexpected_entry.get_root_cell())) {
    fail("could not construct the undeclared signature dictionary entry");
  }
  invalid_set.store_bits(session_id().cbits(), 256).store_long(slot, 32);
  invalid_set.store_ref(vm::load_cell_slice(root400).prefetch_ref(1));
  tos::ValidatorWeight weight = 0;
  auto extra_entry = block::BlockSignatureSet::fetch(invalid_set.finalize_novm(), weight);
  if (extra_entry.is_ok() || extra_entry.error().message() != "pq signatures: dictionary extra entry") {
    fail("BLOCK_SIGNATURE_COUNT_ORDER_FAILED: decoded an undeclared dictionary value before refusing its count");
  }

  // The production serializer itself owns the structural count gate.
  const auto signatures401 = make_signatures(401, false);
  const auto rejected401 = try_signature_set_cell(signatures401);
  if (rejected401.is_ok() || block::pq::pq_block_signatures_accepts_signer_count(signatures401.size())) {
    fail("PROPERTY_B_401_REFUSAL_FAILED: production serializer accepted 401 signers");
  }

  // The cell parser enforces the same byte bound before traversing its dictionary.
  // This test-only raw-byte model remains until an external byte parser exists.
  td::BufferSlice hostile(block::pq::pq_block_signatures_hard_max_bytes + 1);
  std::memset(hostile.data(), 0xa5, hostile.size());
  std::size_t verification_calls = 0;
  const auto verdict = model_byte_gate_before_verifier(hostile.as_slice(), [&](td::Slice) {
    ++verification_calls;
    return false;  // malformed ML-DSA bytes would fail if this were reached
  });
  if (verdict != ExternalVerdict::oversize || verification_calls != 0) {
    fail("PROPERTY_C_TEST_MODEL_ORDER_FAILED: test-only size predicate did not run before test-only verifier probe");
  }

  const auto first = boc(root400);
  const auto second = boc(root400);
  if (first.as_slice() != second.as_slice()) {
    fail("PROPERTY_D_DETERMINISTIC_SERIALIZATION_FAILED: identical C++ input produced different BOC bytes");
  }
  td::Bits256 serialized_hash;
  td::sha256(first.as_slice(), serialized_hash.as_slice());
  if (serialized_hash.to_hex() != "0C05E72DD2095B0B3497CEF3422DFBC65B42891BB011C75E769AC245FA0B9B63") {
    fail("PROPERTY_D_DETERMINISTIC_SERIALIZATION_FAILED: canonical 400-signer BOC changed across runs");
  }

  std::printf("BLOCK_SIGNATURE_CARRIER_BOUND_OK hard_max=%zu boc400=%zu headroom=%zu sha256=%s\n",
              block::pq::pq_block_signatures_hard_max_bytes, boc400.size(),
              block::pq::pq_block_signatures_hard_max_bytes - boc400.size(), serialized_hash.to_hex().c_str());
  return 0;
}
