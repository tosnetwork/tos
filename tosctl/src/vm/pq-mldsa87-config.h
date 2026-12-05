/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only */
/* Use the consensus VM's verify-only portable configuration, with Rust-prefixed symbols. */
#include "../../../crypto/pq/mldsa87-config.h"
#undef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_NAMESPACE_PREFIX tos_rust_mldsa87_native
