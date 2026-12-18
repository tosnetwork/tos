/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once
namespace vm {
class OpcodeTable;
inline constexpr unsigned pq_mldsa44_opcode = 0xf93100;
inline constexpr int pq_mldsa44_min_version = 16;
// ML-DSA-44 verifies about as fast as Ed25519, so it is charged exactly as the Ed25519
// check is: through VmState::register_chksgn_call(), sharing its per-transaction counter,
// free allowance and price. The key and signature bytes are paid by ordinary cell-load gas.
inline constexpr long long pq_mldsa44_byte_gas = 0;
// Falcon-512 padded verification; enabled at the genesis version. Tariff is a prototype value.
inline constexpr unsigned pq_falcon512_opcode = 0xf93101;
inline constexpr int pq_falcon512_min_version = 16;
inline constexpr long long pq_falcon512_base_gas = 20000;
inline constexpr long long pq_falcon512_byte_gas = 1;
// Generic instruction: message context signature public_key suite -> bool.
// Suite 1 = ML-DSA-44 and suite 2 = Falcon-512 padded behave as F93100/F93101 (suite 2 shares
// F93101's version gate); suite 3 is the SLH-DSA rescue root; suite 4 is the rescue fee gate's
// one-level HSS/LMS verifier; suites 5 and 6 are Pure ML-DSA-65 and ML-DSA-87 from version 17.
inline constexpr unsigned pq_suite_opcode = 0xf93102;
// Fee admission: hash:uint256 leaf:uint20 signature key -> bool. Enabled at the genesis version.
// Same H20/W4 compute tariff; implicit 32-byte message and empty context.
inline constexpr unsigned pq_lms_fee_hash_opcode = 0xf93103;
inline constexpr int pq_lms_fee_hash_min_version = 16;
inline constexpr int pq_suite_min_version = 16;
inline constexpr int pq_suite_mldsa44 = 1;
inline constexpr int pq_suite_falcon512 = 2;
inline constexpr int pq_suite_slhdsa128s = 3;
inline constexpr int pq_suite_lms_fee = 4;
inline constexpr int pq_suite_mldsa65 = 5;
inline constexpr int pq_suite_mldsa87 = 6;
// Charge before verification, even for an invalid signature or warm operand cells.
// This initial tariff requires calibration before public deployment of suite 6.
inline constexpr long long pq_mldsa87_base_gas = 12000;
inline constexpr long long pq_mldsa87_message_byte_gas = 1;
// Two thirds of the ML-DSA-87 charge. The nominal verification tariffs of suites 1, 5 and 6,
// before suite 1's free-check allowance and operand charges, are 4,000, 8,000 and 12,000 (1:2:3).
// Measured verification times are about 1:1.6:2.6 (107, 172 and 283 us for a 64-byte message on
// a development host), leaving ML-DSA-65 about 24% above the nominal ML-DSA-44 rate.
// Re-measure the ratio on minimum validator hardware before activation.
inline constexpr long long pq_mldsa65_base_gas = 8000;
inline constexpr long long pq_mldsa65_message_byte_gas = 1;
// Rescue root, Pure SLH-DSA-SHA2-128s. Charged flat before verification so that false and true
// results cost the same. One verification of an adversarially chosen signature takes about
// 210-360 us with SHA-NI (required on validators); 4,500 plus the cold loads of the 65 operand
// cells (about 6,500) prices it near the Ed25519 rate. The bytes are paid by those cell loads.
// Repeated verification of already loaded cells would cost only reload gas, so a top-level
// execution and all of its child VMs share at most pq_slhdsa128s_max_per_execution attempts
// (VmState::register_slh_attempt).
inline constexpr long long pq_slhdsa128s_base_gas = 4500;
// From global version 17 the base charge is 9,000, set from measurement against the paid
// ML-DSA-44 check; the acceptance calibration at this charge is still to be run. Earlier
// versions keep the charge above.
inline constexpr int pq_slhdsa128s_v17_min_version = 17;
inline constexpr long long pq_slhdsa128s_v17_base_gas = 9000;
inline constexpr long long pq_slhdsa128s_byte_gas = 0;
inline constexpr unsigned pq_slhdsa128s_max_per_execution = 1;
// Interpreter-rate pricing: about 0.12-0.14 us per SHA-256 compression with SHA-NI, at about
// 48 ns per gas for ordinary instructions on the measuring host, gives ~3 gas per compression.
inline constexpr long long pq_lms_fee_base_gas = 500;
inline constexpr long long pq_lms_fee_gas_per_compression = 3;
// The bytes are already paid for twice over: every chain cell costs a cell load, and every byte
// that is hashed is inside a counted compression. A per-byte charge would bill them a third time.
inline constexpr long long pq_lms_fee_byte_gas = 0;
void register_pq_ops(OpcodeTable& table);
}  // namespace vm
