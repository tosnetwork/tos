/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#ifndef TOS_PQ_CONTRACTS_TEST_CONFIG_H
#define TOS_PQ_CONTRACTS_TEST_CONFIG_H
/* TEST ONLY. No production node/VM target links this build. */
/* One executable per parameter set; CMakeLists.txt sets another one than 44. */
#ifndef PQ_SIGNER_PARAMETER_SET
#define PQ_SIGNER_PARAMETER_SET 44
#endif
#define MLD_CONFIG_PARAMETER_SET PQ_SIGNER_PARAMETER_SET
#define MLD_CONFIG_NAMESPACE_PREFIX tos_pq_contracts_test
#define MLD_CONFIG_NO_RANDOMIZED_API
#endif
