#!/usr/bin/env python3
"""Removes each guard of the post-quantum contracts in turn and requires a test to fail.

usage: mutations.py --build <build-dir> --signer <test-pq-contracts-sign> [--case NAME]...

A guard that no test notices is either untested or unreachable; both are findings. Each
mutation edits one source file, runs the suite that covers it, and restores the file
whatever happens. A mutation whose text is not found exactly once is itself an error, so
the list cannot silently drift from the sources.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FUNC_LIB = ROOT / "crypto/smartcont/pq-quorum-signatures.fc"
TOL_LIB = ROOT / "crypto/smartcont/tol-stdlib/pq-quorum-signatures.tol"
# Build-consistency checks fail on any change to the compiled source, so they are not
# evidence that a mutant's removed guard was noticed.
CONSISTENCY_TESTS = {
    "test_deploy_script_embeds_this_build",
    "test_pinned_vectors_are_this_build",
    "test_scripts_deploy_and_register_through_the_pool",
}
WALLET = ROOT / "crypto/smartcont/pq-highload-wallet-code.fc"
REGISTRY = ROOT / "crypto/smartcont/validator-registry.fc"
HIGHLOAD = ("test_pq_highload.py", ())
QUORUM_FUNC = ("test_pq_quorum.py", ("--harness", str(HERE / "pq-quorum-harness.fc")))
QUORUM_TOL = ("test_pq_quorum.py", ("--harness", str(HERE / "pq-quorum-harness.tol")))
REGISTRY_SUITE = ("test_validator_registry.py", ())
RELAYS_SUITE = ("test_registry_relays.py", ())

# (name, file, old text, replacement, suite)
MUTATIONS = [
    (
        "func-count-early-stop",
        FUNC_LIB,
        "    throw_if(pq_quorum::error::wrong_signature_count, count > quorum);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-count-exact",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::wrong_signature_count, count == quorum);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-membership-before-verification",
        FUNC_LIB,
        "    pq_quorum::signer_key(config, id);\n    pq_quorum::entry_signature(entry);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-verification",
        FUNC_LIB,
        "    throw_unless(pq_quorum::error::invalid_signature,\n                 pq_check_mldsa44(",
        "    (pq_check_mldsa44(",
        QUORUM_FUNC,
    ),
    (
        "func-signature-wrapper",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::malformed_signature, stored.preload_uint(32) == pq::mldsa44_signature_bytes);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-key-id-match",
        FUNC_LIB,
        "    throw_unless(pq_quorum::error::key_id_mismatch,\n                 pq::key_id(pq::algorithm::mldsa44, pq_quorum::entry_key(entry)) == id);\n",
        "    pq_quorum::entry_key(entry);\n",
        QUORUM_FUNC,
    ),
    (
        "func-entry-shape",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::invalid_config, (entry.slice_bits() == 0) & (entry.slice_refs() == 1));\n",
        "",
        QUORUM_FUNC,
    ),
    ("func-max-quorum", FUNC_LIB, " & (quorum <= pq_quorum::max_quorum)", "", QUORUM_FUNC),
    ("func-quorum-reachable", FUNC_LIB, " & (quorum <= verifier_count)", "", QUORUM_FUNC),
    (
        "func-duplicate-verifier",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::duplicate_verifier, added);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-expiry",
        FUNC_LIB,
        "  throw_if(pq_quorum::error::expired, now() > valid_until);\n",
        "",
        QUORUM_FUNC,
    ),
    ("func-hash-binds-nonce", FUNC_LIB, "      .store_uint(nonce, 64)\n", "", QUORUM_FUNC),
    (
        "func-context",
        FUNC_LIB,
        'begin_cell().store_slice("TOS-PQ-QUORUM-v1")',
        'begin_cell().store_slice("TOS-PQ-QUORUM-v2")',
        QUORUM_FUNC,
    ),
    (
        "func-request-config-range",
        FUNC_LIB,
        "  [_, int verifier_count, int quorum] = config;\n  pq_quorum::require_valid_config(verifier_count, quorum);\n",
        "  [_, int verifier_count, int quorum] = config;\n",
        QUORUM_FUNC,
    ),
    (
        "func-target-size",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::invalid_target, (target.slice_bits() == 267) & (target.slice_refs() == 0));\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-added-bound",
        FUNC_LIB,
        "  pq_quorum::require_valid_config(count + 1, quorum);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-removed-keeps-quorum",
        FUNC_LIB,
        "  pq_quorum::require_valid_config(count - 1, quorum);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "func-removed-member",
        FUNC_LIB,
        "  throw_unless(pq_quorum::error::unknown_signer, removed);\n",
        "",
        QUORUM_FUNC,
    ),
    (
        "tol-request-config-range",
        TOL_LIB,
        "    pqQuorumRequireValidConfig(self.verifierCount, self.quorum);\n\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-added-bound",
        TOL_LIB,
        "    pqQuorumRequireValidConfig(self.verifierCount + 1, self.quorum);\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-removed-keeps-quorum",
        TOL_LIB,
        "    pqQuorumRequireValidConfig(self.verifierCount - 1, self.quorum);\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-removed-member",
        TOL_LIB,
        "    if (!next.uDictDelete(PQ_QUORUM_KEY_BITS, keyId)) {\n        throw PQ_QUORUM_THROW_UNKNOWN_SIGNER;\n    }\n",
        "    next.uDictDelete(PQ_QUORUM_KEY_BITS, keyId);\n",
        QUORUM_TOL,
    ),
    (
        "tol-key-chunk-boundary",
        TOL_LIB,
        "            if (bytes != PQ_QUORUM_CHUNK_BYTES) {\n                throw PQ_QUORUM_THROW_MALFORMED_KEY;\n            }\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-key-length",
        TOL_LIB,
        "    if (declared != PQ_QUORUM_KEY_BYTES) {\n        throw PQ_QUORUM_THROW_KEY_LENGTH;\n    }\n",
        "",
        QUORUM_TOL,
    ),
    (
        "wallet-relayer-workchain",
        WALLET,
        "  throw_unless(error::wrong_workchain, relayer_workchain == basechain);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-own-workchain",
        WALLET,
        "  (int my_workchain, _) = parse_std_addr(my_address());\n  throw_unless(error::wrong_workchain, my_workchain == basechain);\n\n",
        "\n",
        HIGHLOAD,
    ),
    (
        "wallet-network",
        WALLET,
        "  throw_unless(error::wrong_network, r~load_int(32) == pq::global_id());\n",
        "  r~load_int(32);\n",
        HIGHLOAD,
    ),
    (
        "wallet-address",
        WALLET,
        "  throw_unless(error::wrong_wallet, equal_slice_bits(r~load_msg_addr(), my_address()));\n",
        "  r~load_msg_addr();\n",
        HIGHLOAD,
    ),
    (
        "wallet-subwallet",
        WALLET,
        "  throw_unless(error::wrong_subwallet, r~load_uint(SUBWALLET_ID_BITS) == subwallet_id);\n",
        "  r~load_uint(SUBWALLET_ID_BITS);\n",
        HIGHLOAD,
    ),
    (
        "wallet-timeout",
        WALLET,
        "  throw_unless(error::wrong_timeout, r~load_uint(TIMEOUT_BITS) == timeout);\n",
        "  r~load_uint(TIMEOUT_BITS);\n",
        HIGHLOAD,
    ),
    (
        "wallet-replay-check",
        WALLET,
        "  guard~replay_guard::check(query_id, created_at);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-action-bound",
        WALLET,
        "    throw_if(error::invalid_action, count > max_actions);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-send-only",
        WALLET,
        "    throw_unless(error::invalid_action, node~load_uint(32) == action::send_msg);\n",
        "    node~load_uint(32);\n",
        HIGHLOAD,
    ),
    (
        "wallet-mode-mask-reserved-bits",
        WALLET,
        "    throw_unless(error::invalid_mode, (mode & SEND_MODES_ALLOWED) == mode);\n",
        "    throw_if(error::invalid_mode, mode & (32 | 64));\n",
        HIGHLOAD,
    ),
    (
        "wallet-mode-mask-destroy",
        WALLET,
        "const int SEND_MODES_ALLOWED = 0x83;",
        "const int SEND_MODES_ALLOWED = 0xa3;",
        HIGHLOAD,
    ),
    (
        "wallet-mode-mask-carry-inbound",
        WALLET,
        "const int SEND_MODES_ALLOWED = 0x83;",
        "const int SEND_MODES_ALLOWED = 0xc3;",
        HIGHLOAD,
    ),
    (
        "wallet-message-not-bounced",
        WALLET,
        "  throw_if(error::invalid_message, flags & 1);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-message-source",
        WALLET,
        "  throw_unless(error::invalid_message, m~load_uint(2) == 0); ;; src: addr_none",
        "  m~load_msg_addr(); ;; src",
        HIGHLOAD,
    ),
    (
        "wallet-message-no-init",
        WALLET,
        "  throw_if(error::invalid_message, m~load_uint(1)); ;; no StateInit",
        "  m~load_uint(1); ;; no StateInit",
        HIGHLOAD,
    ),
    (
        "wallet-message-body-consumed",
        WALLET,
        "    m~load_ref();\n    m.end_parse();\n",
        "    m~load_ref();\n",
        HIGHLOAD,
    ),
    (
        "wallet-list-terminator",
        WALLET,
        "  node.end_parse(); ;; the empty terminator\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-batch-not-empty",
        WALLET,
        "  throw_unless(error::invalid_action, count > 0);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-funding",
        WALLET,
        "  throw_unless(error::insufficient_value, msg_value >= required_value(count));\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-signature-length",
        WALLET,
        "  throw_unless(error::bad_submission, stored.preload_uint(32) == pq::mldsa44_signature_bytes);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-verification",
        WALLET,
        "  throw_unless(error::invalid_signature, pq_check_mldsa44(message, context, stored.preload_ref(), key));\n",
        "  pq_check_mldsa44(message, context, stored.preload_ref(), key);\n",
        HIGHLOAD,
    ),
    (
        "wallet-record",
        WALLET,
        "  guard~replay_guard::record(query_id);\n",
        "",
        HIGHLOAD,
    ),
    (
        "wallet-refund",
        WALLET,
        "      .end_cell(), SEND_MODE_CARRY_INBOUND_VALUE | SEND_MODE_IGNORE_ERRORS);\n",
        "      .end_cell(), SEND_MODE_CARRY_INBOUND_VALUE | SEND_MODE_IGNORE_ERRORS | 128);\n",
        HIGHLOAD,
    ),
    (
        "wallet-forced-ignore-errors",
        WALLET,
        "    send_raw_message(outbound, mode | SEND_MODE_IGNORE_ERRORS);\n",
        "    send_raw_message(outbound, mode);\n",
        HIGHLOAD,
    ),
    (
        "tol-count-early-stop",
        TOL_LIB,
        "        if (count > self.quorum) {\n            throw PQ_QUORUM_THROW_WRONG_SIGNATURE_COUNT;\n        }\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-count-exact",
        TOL_LIB,
        "    if (count != self.quorum) {\n        throw PQ_QUORUM_THROW_WRONG_SIGNATURE_COUNT;\n    }\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-membership-before-verification",
        TOL_LIB,
        "        self.signerKey(id!);\n        pqQuorumEntrySignature(entry!);\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-verification",
        TOL_LIB,
        "            throw PQ_QUORUM_THROW_INVALID_SIGNATURE;\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-signature-wrapper",
        TOL_LIB,
        "    if (stored.preloadUint(32) != PQ_QUORUM_SIGNATURE_BYTES) {\n        throw PQ_QUORUM_THROW_MALFORMED_SIGNATURE;\n    }\n",
        "",
        QUORUM_TOL,
    ),
    (
        "tol-key-id-match",
        TOL_LIB,
        "        if (pqQuorumKeyId(pqQuorumEntryKey(entry!)) != id!) {\n            throw PQ_QUORUM_THROW_KEY_ID_MISMATCH;\n        }\n",
        "        pqQuorumEntryKey(entry!);\n",
        QUORUM_TOL,
    ),
    (
        "tol-entry-shape",
        TOL_LIB,
        "    if (entry.remainingBitsCount() != 0 || entry.remainingRefsCount() != 1) {\n        throw PQ_QUORUM_THROW_INVALID_CONFIG;\n    }\n",
        "",
        QUORUM_TOL,
    ),
    ("tol-max-quorum", TOL_LIB, "\n        || quorum > PQ_QUORUM_MAX_QUORUM", "", QUORUM_TOL),
    ("tol-quorum-reachable", TOL_LIB, " || quorum > verifierCount", "", QUORUM_TOL),
    (
        "tol-duplicate-verifier",
        TOL_LIB,
        "        throw PQ_QUORUM_THROW_DUPLICATE_VERIFIER;\n",
        "",
        QUORUM_TOL,
    ),
    ("tol-expiry", TOL_LIB, "        throw PQ_QUORUM_THROW_EXPIRED;\n", "", QUORUM_TOL),
    ("tol-hash-binds-nonce", TOL_LIB, "        .storeUint(nonce, 64)\n", "", QUORUM_TOL),
    (
        "tol-context",
        TOL_LIB,
        "0x544f532d50512d51554f52554d2d7631",
        "0x544f532d50512d51554f52554d2d7632",
        QUORUM_TOL,
    ),
    (
        "registry-bounced",
        REGISTRY,
        "  if (flags & MSG_FLAG_BOUNCED) {\n    return (); ;; this contract sends nothing bounceable, so there is nothing to restore\n  }\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-deposit",
        REGISTRY,
        "  if (in_msg_body.slice_empty?()) {\n    return (); ;; a deposit towards the storage rent\n  }\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-least-value",
        REGISTRY,
        "  throw_unless(error::value_too_low, msg_value >= required_value(gas::without_sweep));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-operation",
        REGISTRY,
        "    throw_unless(error::bad_op, (op == op::register) | (op == op::set_relay_address));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-body-consumed",
        REGISTRY,
        "  in_msg_body.end_parse();\n  check_address(ipv4, port);\n\n  int is_staking_account",
        "  check_address(ipv4, port);\n\n  int is_staking_account",
        REGISTRY_SUITE,
    ),
    (
        "registry-address-and-port",
        REGISTRY,
        "  throw_unless(error::bad_address, (ipv4 == 0) == (port == 0));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-sender-workchain",
        REGISTRY,
        "  throw_unless(error::sender_workchain, sender_workchain == masterchain);\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-operator-names-itself",
        REGISTRY,
        "  throw_unless(error::operator_not_sender, is_staking_account | (new_operator == sender));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-data-tag",
        REGISTRY,
        "  throw_unless(error::bad_data, ds~load_uint(8) == data_tag);\n",
        "  ds~load_uint(8);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-data-consumed",
        REGISTRY,
        "  ds.end_parse();\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-row-operator",
        REGISTRY,
        "    throw_unless(error::not_authorized, is_staking_account | (current_operator == sender));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-row-opened-by-account",
        REGISTRY,
        "    throw_unless(error::not_authorized, is_staking_account);\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-staking-account-rights",
        REGISTRY,
        "is_staking_account | (current_operator == sender)",
        "current_operator == sender",
        REGISTRY_SUITE,
    ),
    (
        "registry-elected",
        REGISTRY,
        "      throw_unless(error::not_elected, is_member?(param::next_validators, validator_id));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-elected-now",
        REGISTRY,
        "    ifnot (is_member?(param::current_validators, validator_id)) {",
        "    ifnot (0) {",
        REGISTRY_SUITE,
    ),
    (
        "registry-elected-next",
        REGISTRY,
        "throw_unless(error::not_elected, is_member?(param::next_validators, validator_id))",
        "throw(error::not_elected)",
        REGISTRY_SUITE,
    ),
    (
        "registry-validator-set-tag",
        REGISTRY,
        "  throw_unless(error::bad_validator_set, vs~load_uint(8) == validators_ext_tag);\n",
        "  vs~load_uint(8);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-sweep-value",
        REGISTRY,
        "      throw_unless(error::value_too_low_for_sweep, msg_value >= required_value(gas::with_sweep));\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-table-full",
        REGISTRY,
        "      throw_unless(error::table_full, count < max_rows);\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-table-size",
        REGISTRY,
        "const int max_rows = 64;",
        "const int max_rows = 65;",
        REGISTRY_SUITE,
    ),
    (
        "registry-sweep-current",
        REGISTRY,
        "  (cell kept, int count) = keep_members(rows, new_dict(), 0, param::current_validators);\n",
        "  (cell kept, int count) = (new_dict(), 0);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-sweep-next",
        REGISTRY,
        "  (kept, count) = keep_members(rows, kept, count, param::next_validators);\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-sweep-previous",
        REGISTRY,
        "  return keep_members(rows, kept, count, param::previous_validators);\n",
        "  return (kept, count);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-sweep-counts-once",
        REGISTRY,
        "        count -= added;\n",
        "        count += 1;\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-row-counted",
        REGISTRY,
        "    count += 1;\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-gas-without-sweep",
        REGISTRY,
        "const int gas::without_sweep = 60000;",
        "const int gas::without_sweep = 6000;",
        REGISTRY_SUITE,
    ),
    (
        "registry-gas-with-sweep",
        REGISTRY,
        "const int gas::with_sweep = 500000;",
        "const int gas::with_sweep = 300000;",
        REGISTRY_SUITE,
    ),
    (
        "registry-rent-reserved",
        REGISTRY,
        "  raw_reserve(max(0, own_balance() - msg_value), RESERVE_AT_MOST);\n",
        "",
        REGISTRY_SUITE,
    ),
    (
        "registry-refund-carries-the-rest",
        REGISTRY,
        "SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS",
        "SEND_MODE_IGNORE_ERRORS",
        REGISTRY_SUITE,
    ),
    (
        "registry-refund-not-bounceable",
        REGISTRY,
        ".store_uint(0x10, 6)",
        ".store_uint(0x18, 6)",
        REGISTRY_SUITE,
    ),
    (
        "registry-row-written-before-failure",
        REGISTRY,
        "  save_data(salt, count, rows, relays);\n",
        "  save_data(salt, count, rows, relays);\n  commit();\n  throw(1);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-no-gas-from-balance",
        REGISTRY,
        "  slice sender_address = cs~load_msg_addr();\n",
        "  slice sender_address = cs~load_msg_addr();\n  accept_message();\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-code-is-fixed",
        REGISTRY,
        "  slice sender_address = cs~load_msg_addr();\n",
        "  slice sender_address = cs~load_msg_addr();\n  set_code(in_msg_full);\n",
        REGISTRY_SUITE,
    ),
    (
        "registry-no-external-entry",
        REGISTRY,
        ";; (-1, ipv4, port, operator), or four zeros",
        "() recv_external(slice in_msg) impure {\n}\n\n;; (-1, ipv4, port, operator), or four zeros",
        REGISTRY_SUITE,
    ),
    (
        "relay-addition-threshold",
        REGISTRY,
        "relay_operator ? 3 * weight > 2 * total",
        "relay_operator ? 3 * weight >= 2 * total",
        RELAYS_SUITE,
    ),
    (
        "relay-removal-threshold",
        REGISTRY,
        ": 2 * weight > total);",
        ": 2 * weight >= total);",
        RELAYS_SUITE,
    ),
    (
        "relay-position-taken-from-the-set",
        REGISTRY,
        "      throw_unless(error::no_such_validator, present);\n",
        "      ifnot (present) {\n        return (total, total);\n      }\n",
        RELAYS_SUITE,
    ),
    (
        "relay-signature-checked",
        REGISTRY,
        "      throw_unless(error::bad_signature, pq::verify_validator_signature(algorithm_id,",
        "      throw_unless(error::bad_signature, 1 | pq::verify_validator_signature(algorithm_id,",
        RELAYS_SUITE,
    ),
    (
        "relay-signed-in-another-set",
        REGISTRY,
        "pq::config_vote_preimage(signed_set, validator_id,",
        "pq::config_vote_preimage(config_param(param::current_validators).cell_hash(), validator_id,",
        RELAYS_SUITE,
    ),
    (
        "relay-signed-at-another-position",
        REGISTRY,
        "validator_id, signed_idx, change_hash)",
        "validator_id, position, change_hash)",
        RELAYS_SUITE,
    ),
    (
        "relay-present-weight",
        REGISTRY,
        "      weight += descriptor.skip_bits(256).preload_uint(64);\n",
        "      weight += total / 6 + 1;\n",
        RELAYS_SUITE,
    ),
    (
        "relay-descriptor-tag",
        REGISTRY,
        "      throw_unless(error::bad_validator_set, descriptor~load_uint(8) == pq::descriptor_tag);\n",
        "      descriptor~load_uint(8);\n",
        RELAYS_SUITE,
    ),
    (
        "relay-older-file",
        REGISTRY,
        "    throw_unless(error::superseded, created_at > changed_at);\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-file-of-the-same-second",
        REGISTRY,
        "created_at > changed_at);",
        "created_at >= changed_at);",
        RELAYS_SUITE,
    ),
    (
        "relay-file-of-the-future",
        REGISTRY,
        "(created_at > now()) | expired?(created_at)",
        "expired?(created_at)",
        RELAYS_SUITE,
    ),
    (
        "relay-expired-file",
        REGISTRY,
        "(created_at > now()) | expired?(created_at)",
        "created_at > now()",
        RELAYS_SUITE,
    ),
    (
        "relay-last-second",
        REGISTRY,
        "return created_at + relay_change_lifetime <= now();",
        "return created_at + relay_change_lifetime < now();",
        RELAYS_SUITE,
    ),
    (
        "relay-forgotten-early",
        REGISTRY,
        "      } elseif (expired?(changed_at)) {\n",
        "      } elseif (expired?(changed_at - 1)) {\n",
        RELAYS_SUITE,
    ),
    (
        "relay-forgotten-to-make-room",
        REGISTRY,
        "      } elseif (expired?(changed_at)) {\n",
        "      } elseif (expired?(changed_at) | (in_use + removed >= max_relay_rows)) {\n",
        RELAYS_SUITE,
    ),
    (
        "relay-never-forgotten",
        REGISTRY,
        "        relays~udict_delete?(256, id);\n",
        "        removed += 1;\n",
        RELAYS_SUITE,
    ),
    (
        "relay-relays-in-use",
        REGISTRY,
        "(in_use <= max_relays) & (in_use",
        "(in_use",
        RELAYS_SUITE,
    ),
    (
        "relay-relay-rows",
        REGISTRY,
        "(in_use <= max_relays) & (in_use + removed <= max_relay_rows)",
        "in_use <= max_relays",
        RELAYS_SUITE,
    ),
    (
        "relay-limits-before-signatures",
        REGISTRY,
        "  relays = clean_relays(relays);\n\n  (int weight, int total) = signed_weight(change.cell_hash(), signatures, msg_value);\n",
        "  (int weight, int total) = signed_weight(change.cell_hash(), signatures, msg_value);\n  relays = clean_relays(relays);\n",
        RELAYS_SUITE,
    ),
    (
        "relay-file-tag",
        REGISTRY,
        "  throw_unless(error::bad_relay_change, cs~load_uint(32) == tag::relay_change);\n",
        "  cs~load_uint(32);\n",
        RELAYS_SUITE,
    ),
    (
        "relay-file-for-this-registry",
        REGISTRY,
        "  throw_unless(error::other_registry, cs~load_uint(256) == self);\n",
        "  cs~load_uint(256);\n",
        RELAYS_SUITE,
    ),
    (
        "relay-relay-id",
        REGISTRY,
        "  throw_unless(error::bad_relay_change, adnl_id);\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-removal-without-address",
        REGISTRY,
        "  throw_unless(error::bad_relay_change, relay_operator | (ipv4 == 0));\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-file-consumed",
        REGISTRY,
        "  int port = cs~load_uint(16);\n  cs.end_parse();\n",
        "  int port = cs~load_uint(16);\n",
        RELAYS_SUITE,
    ),
    (
        "relay-signature-entry-consumed",
        REGISTRY,
        "      entry.end_parse();\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-stored-bytes-consumed",
        REGISTRY,
        "  cell bytes = cs~load_ref();\n  cs.end_parse();\n",
        "  cell bytes = cs~load_ref();\n",
        RELAYS_SUITE,
    ),
    (
        "relay-submission-consumed",
        REGISTRY,
        "  cell signatures = in_msg_body~load_dict();\n  in_msg_body.end_parse();\n",
        "  cell signatures = in_msg_body~load_dict();\n",
        RELAYS_SUITE,
    ),
    (
        "relay-relay-change-value",
        REGISTRY,
        "  throw_unless(error::value_too_low, msg_value >= required_value(gas::relay_change));\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-gas-of-the-worst-list",
        REGISTRY,
        "const int gas::relay_change = 420000;\n",
        "const int gas::relay_change = 380000;\n",
        RELAYS_SUITE,
    ),
    (
        "relay-value-of-each-signature",
        REGISTRY,
        "      throw_unless(error::value_too_low, msg_value >= required_value(gas));\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-gas-of-a-wide-signature",
        REGISTRY,
        "? gas::wide_signature : gas::signature;",
        "? gas::signature : gas::signature;",
        RELAYS_SUITE,
    ),
    (
        "relay-relay-operator-only",
        REGISTRY,
        "  throw_unless(error::not_authorized, relay_operator & (relay_operator == sender));\n",
        "",
        RELAYS_SUITE,
    ),
    (
        "relay-removed-relay-has-no-operator",
        REGISTRY,
        "relay_operator & (relay_operator == sender)",
        "relay_operator == sender",
        RELAYS_SUITE,
    ),
    (
        "relay-move-of-a-listed-relay",
        REGISTRY,
        "  throw_unless(error::not_authorized, has_row);\n  (_, _, int relay_operator",
        "  ifnot (has_row) {\n    return relays;\n  }\n  (_, _, int relay_operator",
        RELAYS_SUITE,
    ),
    (
        "relay-move-keeps-the-time",
        REGISTRY,
        "pack_relay(ipv4, port, relay_operator, changed_at));\n  return relays;",
        "pack_relay(ipv4, port, relay_operator, now()));\n  return relays;",
        RELAYS_SUITE,
    ),
    (
        "relay-move-consumed",
        REGISTRY,
        "  in_msg_body.end_parse();\n  check_address(ipv4, port);\n  (slice row, int has_row) = relays",
        "  check_address(ipv4, port);\n  (slice row, int has_row) = relays",
        RELAYS_SUITE,
    ),
]


def run_suite(suite, args):
    """Runs a suite and returns its structured outcome: tests run, failures, errors."""
    script, extra = suite
    with tempfile.TemporaryDirectory() as tmp:
        results = Path(tmp) / "results.json"
        command = [
            sys.executable,
            str(HERE / script),
            "--build",
            args.build,
            "--signer",
            args.signer,
            "--results",
            str(results),
            *extra,
        ]
        run = subprocess.run(command, capture_output=True, text=True, env=os.environ)
        if not results.exists():
            return {
                "testsRun": 0,
                "failures": [],
                "errors": ["suite did not report"],
                "log": run.stderr[-2000:],
            }
        outcome = json.loads(results.read_text())
        outcome["log"] = run.stderr[-2000:]
        return outcome


def passes(outcome):
    return outcome["testsRun"] > 0 and not outcome["failures"] and not outcome["errors"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    parser.add_argument("--signer", required=True)
    parser.add_argument("--case", action="append", dest="selected")
    args = parser.parse_args()

    selected = [m for m in MUTATIONS if not args.selected or m[0] in args.selected]
    suites = sorted({m[4] for m in selected})
    for suite in suites:
        baseline = run_suite(suite, args)
        if not passes(baseline):
            raise SystemExit(f"baseline of {suite[0]} {suite[1]} does not pass:\n{baseline['log']}")

    survivors, broken = [], []
    for name, path, old, new, suite in selected:
        original = path.read_text()
        if original.count(old) != 1:
            raise SystemExit(
                f"{name}: mutation text found {original.count(old)} times, expected once"
            )
        try:
            path.write_text(original.replace(old, new))
            outcome = run_suite(suite, args)
        finally:
            path.write_text(original)
        # Killed means the suite ran and an assertion failed, with no test breaking: a mutant
        # that breaks the build, the harness or a test's setup says nothing about the guard.
        evidence = [t.rsplit(".", 1)[-1] for t in outcome["failures"]]
        evidence = [t for t in evidence if t not in CONSISTENCY_TESTS]
        if outcome["testsRun"] > 0 and evidence and not outcome["errors"]:
            verdict = f"killed by {', '.join(evidence)}"
        elif outcome["testsRun"] > 0 and not evidence and not outcome["errors"]:
            verdict = "SURVIVED"
            survivors.append(name)
        else:
            verdict = f"BROKEN (run {outcome['testsRun']}, errors {outcome['errors']})"
            broken.append(name)
        print(f"{name}: {verdict}", flush=True)

    for suite in suites:
        if not passes(run_suite(suite, args)):
            raise SystemExit(
                f"{suite[0]} {suite[1]} no longer passes after the sources were restored"
            )
    if survivors or broken:
        raise SystemExit(f"surviving mutants: {survivors}; mutants that broke the suite: {broken}")
    print(
        f"all {len(selected)} mutants killed by assertions; sources restored; baselines pass before and after"
    )


if __name__ == "__main__":
    main()
