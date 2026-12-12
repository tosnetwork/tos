/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <array>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <vector>

#include "mldsa44.h"
#include "mldsa65.h"
#include "mldsa87.h"
#include "mldsa_native.h"
#include "slh_dsa.h"
#include "slhdsa128s.h"
#include "wallet-pq-signer.h"

extern "C" {
decltype(tos_wallet_pq_native_keypair_internal) tos_wallet_pq87_native_keypair_internal;
decltype(tos_wallet_pq_native_signature_internal) tos_wallet_pq87_native_signature_internal;
decltype(tos_wallet_pq_native_keypair_internal) tos_wallet_pq65_native_keypair_internal;
decltype(tos_wallet_pq_native_signature_internal) tos_wallet_pq65_native_signature_internal;
}

namespace tos::pq {
namespace {
static_assert(MLDSA65_SECRETKEYBYTES <= MLDSA87_SECRETKEYBYTES);
static_assert(MLDSA65_PUBLICKEYBYTES <= MLDSA87_PUBLICKEYBYTES);
static_assert(MLDSA65_BYTES <= MLDSA87_BYTES);

template <std::size_t N>
struct Wiped {
  std::array<std::uint8_t, N> bytes{};
  ~Wiped() {
    OPENSSL_cleanse(bytes.data(), bytes.size());
  }
};

struct MldsaWalletSuite {
  std::size_t key_bytes;
  std::size_t signature_bytes;
  decltype(&tos_wallet_pq_native_keypair_internal) keypair;
  decltype(&tos_wallet_pq_native_signature_internal) sign;
  decltype(&verify_mldsa44) verify;
};

const MldsaWalletSuite* mldsa_suite(WalletPQRole role) {
  static constexpr MldsaWalletSuite suite44{mldsa44_public_key_bytes, mldsa44_signature_bytes,
                                            tos_wallet_pq_native_keypair_internal,
                                            tos_wallet_pq_native_signature_internal, verify_mldsa44};
  static constexpr MldsaWalletSuite suite65{mldsa65_public_key_bytes, mldsa65_signature_bytes,
                                            tos_wallet_pq65_native_keypair_internal,
                                            tos_wallet_pq65_native_signature_internal, verify_mldsa65};
  static constexpr MldsaWalletSuite suite87{mldsa87_public_key_bytes, mldsa87_signature_bytes,
                                            tos_wallet_pq87_native_keypair_internal,
                                            tos_wallet_pq87_native_signature_internal, verify_mldsa87};
  switch (role) {
    case WalletPQRole::primary:
      return &suite44;
    case WalletPQRole::primary65:
      return &suite65;
    case WalletPQRole::primary87:
      return &suite87;
    case WalletPQRole::rescue:
      return nullptr;
  }
  return nullptr;
}

std::string_view context(WalletPQRole role, WalletPQPurpose purpose) {
  if (role == WalletPQRole::primary65) {
    return purpose == WalletPQPurpose::self_pay ? "TOS-QSP-MLDSA65-v3" : "";
  }
  if (role == WalletPQRole::primary87) {
    return purpose == WalletPQPurpose::self_pay ? "TOS-QSP-MLDSA87-v2" : "";
  }
  if (role != WalletPQRole::primary && role != WalletPQRole::rescue)
    return {};
  switch (purpose) {
    case WalletPQPurpose::auth:
      return role == WalletPQRole::primary ? "TOS-AUTH-V2-ML-DSA-44-v1" : "TOS-AUTH-SLH-DSA-SHA2-128S-v1";
    case WalletPQPurpose::pop:
      return "TOS-RESCUE-POP-v1";
    case WalletPQPurpose::preparation:
      return role == WalletPQRole::rescue ? "TOS-RESCUE-FEE-PREP-v1" : "";
    case WalletPQPurpose::self_pay_v2_rescue:
      return role == WalletPQRole::rescue ? "TOS-QSP-SLH128S-v2" : "";
    case WalletPQPurpose::self_pay_v3_rescue:
      return role == WalletPQRole::rescue ? "TOS-QSP-SLH128S-v3" : "";
    case WalletPQPurpose::self_pay:
      return role == WalletPQRole::primary ? "TOS-QSP-MLDSA44-v1" : "TOS-QSP-SLH128S-v1";
  }
  return {};
}
std::string_view view(const std::uint8_t* data, std::size_t size) {
  return {reinterpret_cast<const char*>(data), size};
}
}  // namespace
struct WalletPQSigner::Secret {
  Wiped<MLDSA87_SECRETKEYBYTES> mldsa;
  Wiped<64> slh;
};
WalletPQSigner::WalletPQSigner() = default;
WalletPQSigner::WalletPQSigner(WalletPQSigner&&) noexcept = default;
WalletPQSigner& WalletPQSigner::operator=(WalletPQSigner&&) noexcept = default;
WalletPQSigner::~WalletPQSigner() = default;

std::optional<WalletPQSigner> WalletPQSigner::generate(WalletPQRole role) {
  const int size = mldsa_suite(role) ? 32 : role == WalletPQRole::rescue ? 48 : 0;
  if (size == 0) {
    return std::nullopt;
  }
  Wiped<48> seed;
  if (RAND_priv_bytes(seed.bytes.data(), size) != 1)
    return std::nullopt;
  return from_seed(role, view(seed.bytes.data(), static_cast<std::size_t>(size)));
}
std::optional<WalletPQSigner> WalletPQSigner::from_seed(WalletPQRole role, std::string_view seed) {
  const auto* suite = mldsa_suite(role);
  if ((!suite && role != WalletPQRole::rescue) || seed.size() != (suite ? 32 : 48))
    return std::nullopt;
  WalletPQSigner result;
  result.role_ = role;
  result.secret_ = std::make_unique<Secret>();
  auto bytes = reinterpret_cast<const std::uint8_t*>(seed.data());
  if (suite) {
    std::array<std::uint8_t, MLDSA87_PUBLICKEYBYTES> pk{};
    if (suite->keypair(pk.data(), result.secret_->mldsa.bytes.data(), bytes) != 0)
      return std::nullopt;
    result.public_key_.assign(view(pk.data(), suite->key_bytes));
  } else {
    std::array<std::uint8_t, 32> pk{};
    if (slh_keygen_internal(result.secret_->slh.bytes.data(), pk.data(), bytes, bytes + 16, bytes + 32,
                            &slh_dsa_sha2_128s) != 0)
      return std::nullopt;
    result.public_key_.assign(view(pk.data(), pk.size()));
  }
  return std::optional<WalletPQSigner>(std::move(result));
}
std::optional<std::string> WalletPQSigner::sign(WalletPQPurpose purpose, std::string_view digest) const {
  const auto ctx = context(role_, purpose);
  if (!secret_ || digest.size() != 32 || ctx.empty())
    return std::nullopt;
  Wiped<32> random;
  const int random_size = role_ == WalletPQRole::rescue ? 16 : 32;
  if (RAND_priv_bytes(random.bytes.data(), random_size) != 1)
    return std::nullopt;
  auto message = reinterpret_cast<const std::uint8_t*>(digest.data());
  std::string result;
  VerifyResult verified;
  if (const auto* suite = mldsa_suite(role_)) {
    std::vector<std::uint8_t> prefix{0, static_cast<std::uint8_t>(ctx.size())};
    prefix.insert(prefix.end(), ctx.begin(), ctx.end());
    std::array<std::uint8_t, MLDSA87_BYTES> signature{};
    if (suite->sign(signature.data(), message, digest.size(), prefix.data(), prefix.size(), random.bytes.data(),
                    secret_->mldsa.bytes.data(), 0) != 0)
      return std::nullopt;
    result.assign(view(signature.data(), suite->signature_bytes));
    verified = suite->verify(digest, ctx, result, public_key_);
  } else {
    std::array<std::uint8_t, 7856> signature{};
    if (slh_sign(signature.data(), message, digest.size(), reinterpret_cast<const std::uint8_t*>(ctx.data()),
                 ctx.size(), secret_->slh.bytes.data(), random.bytes.data(), &slh_dsa_sha2_128s) != signature.size())
      return std::nullopt;
    result.assign(view(signature.data(), signature.size()));
    verified = verify_slhdsa128s(digest, ctx, result, public_key_);
  }
  if (verified != VerifyResult::valid)
    return std::nullopt;
  return result;
}
}  // namespace tos::pq
