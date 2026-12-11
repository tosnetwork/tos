/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once
/* Sign+keygen-enabled ML-DSA-65 backend for the validator CONSENSUS signer only.
   Distinct namespace from the node's verify-only backend (tos_mldsa65_native) and
   other signers, so this backend is never linked into the consensus
   verify path or the ADNL keyring. */
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX tos_pq_cs65_native
#define MLD_CONFIG_NO_RANDOMIZED_API
