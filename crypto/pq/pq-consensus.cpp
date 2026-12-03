/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <memory>
#include <openssl/evp.h>

#include "pq-consensus.h"

namespace tos::pq {

VerifyResult verify_consensus_signature(PQAlgorithmId algorithm, std::string_view message, std::string_view context,
                                        std::string_view signature, std::string_view public_key) noexcept {
  switch (algorithm) {
    case PQAlgorithmId::mldsa44:
      return verify_mldsa44(message, context, signature, public_key);
    case PQAlgorithmId::mldsa87:
      return verify_mldsa87(message, context, signature, public_key);
    default:
      return VerifyResult::malformed_input;
  }
}

namespace {
std::size_t suite_public_key_bytes(PQAlgorithmId a) noexcept {
  switch (a) {
    case PQAlgorithmId::mldsa44:
      return mldsa44_public_key_bytes;
    case PQAlgorithmId::mldsa87:
      return mldsa87_public_key_bytes;
    default:
      return 0;
  }
}
std::size_t suite_signature_bytes(PQAlgorithmId a) noexcept {
  return a == PQAlgorithmId::mldsa44 ? mldsa44_signature_bytes : 0;
}
}  // namespace

std::optional<std::array<std::uint8_t, 32>> derive_key_id(PQAlgorithmId algorithm_id, std::string_view public_key) {
  // Fail closed before hashing: an unknown algorithm, or a public key that is not
  // exactly the suite length, must not be able to produce an identity at all.
  const auto expected = suite_public_key_bytes(algorithm_id);
  if (expected == 0 || public_key.size() != expected) {
    return std::nullopt;
  }
  // The SHA256_* context functions are deprecated; EVP is the supported interface and
  // digests the same preimage to the same bytes, which the exact key-id vector proves.
  // Every step is checked: an identity derived from a failed hash would be an identity
  // nothing stands behind.
  const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), &EVP_MD_CTX_free};
  if (!ctx) {
    return std::nullopt;
  }
  const auto id = static_cast<std::uint16_t>(algorithm_id);
  const unsigned char id_le[2] = {static_cast<unsigned char>(id & 0xff), static_cast<unsigned char>((id >> 8) & 0xff)};
  std::array<std::uint8_t, 32> out{};
  unsigned int out_len = 0;
  if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), key_id_domain.data(), key_id_domain.size()) != 1 ||
      EVP_DigestUpdate(ctx.get(), id_le, sizeof id_le) != 1 ||
      EVP_DigestUpdate(ctx.get(), public_key.data(), public_key.size()) != 1 ||
      EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1 || out_len != out.size()) {
    return std::nullopt;
  }
  return out;
}

bool valid_public_key(PQAlgorithmId algorithm_id, std::string_view public_key) noexcept {
  if (!is_admitted(algorithm_id))
    return false;
  const auto expect = suite_public_key_bytes(algorithm_id);
  return expect != 0 && public_key.size() == expect;
}

bool valid_signature(PQAlgorithmId algorithm_id, std::string_view signature) noexcept {
  if (!is_admitted(algorithm_id))
    return false;
  const auto expect = suite_signature_bytes(algorithm_id);
  return expect != 0 && signature.size() == expect;
}

}  // namespace tos::pq
