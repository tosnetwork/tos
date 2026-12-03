/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

#include "mldsa44.h"

namespace tos::pq {
inline constexpr std::size_t mldsa87_public_key_bytes = 2592;
inline constexpr std::size_t mldsa87_signature_bytes = 4627;

VerifyResult verify_mldsa87(std::string_view message, std::string_view context, std::string_view signature,
                            std::string_view public_key) noexcept;
}  // namespace tos::pq
