/*
 * Copyright (c) 2025-2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

// The hard structural size a post-quantum Simplex protocol message may reach, and the
// per-peer transport allowance that must carry it once framed.
//
// A single ML-DSA-44 signature is 2420 bytes, so one signed vote (~2472 B) already
// exceeds the current direct-message carrier: `Overlays::max_message_size() ==
// adnl::Adnl::get_mtu() - 36`, and `adnl::Adnl::get_mtu()` is 1024 (adnl/adnl.h), so the
// limit is 988 bytes. (This is not `AdnlNetworkManager::get_mtu()`, a different 1440-byte
// network-datagram constant.) The post-quantum conversion raises the consensus peer stream allowance to carry
// these; this header is the one place the ceiling is written, so the transport guard, the
// inbound size check and the tests cannot silently disagree.
//
// This is a HARD STRUCTURAL bound, not the launch policy. Launch policy may choose a smaller
// `max_certificate_bytes` / validator count inside it, but nothing may exceed this
// envelope without a protocol change. Measured exactly by
// `test/pq-native/simplex-carrier-measure.cpp` (cert400 = 972856 B) and derived below from
// the structural signer ceiling so it cannot drift from the encoding.

#include <cstddef>

#include "crypto/pq/mldsa87.h"
#include "crypto/pq/pq-consensus.h"

namespace tos::validator::consensus::simplex {

// The largest supported signature is ML-DSA-87. A boxed voteSignature
// contains an 8-byte constructor/index prefix and a TL bytes value with a
// 4-byte length prefix. TL pads the value to a multiple of four bytes.
constexpr std::size_t vote_signature_bytes(std::size_t signature_bytes) {
  return 4 + 4 + 4 + ((signature_bytes + 3) & ~std::size_t{3});
}
inline constexpr std::size_t kVoteSignatureMaxBytes = vote_signature_bytes(tos::pq::mldsa87_signature_bytes);
// Certificate constructor, largest boxed unsigned vote, signature-set constructor and vector count.
inline constexpr std::size_t kCertificateFrameBytes = 4 + 44 + 4 + 4;
inline constexpr std::size_t kMaxCertificateSigners = tos::pq::PQConsensusLimits{}.max_certificate_signers;

// Reserve space for 400 ML-DSA-87 signatures (1,856,056 bytes with the certificate frame).
// The ingress gate applies this limit before parsing.
inline constexpr std::size_t simplex_protocol_hard_max_bytes = 2'000'000;

static_assert(kCertificateFrameBytes + kMaxCertificateSigners * kVoteSignatureMaxBytes <=
                  simplex_protocol_hard_max_bytes,
              "the frozen Simplex carrier hard max no longer covers a certificate at the structural signer ceiling; "
              "re-measure and raise it deliberately, and re-size the peer-MTU allowance");

// Framing added below the inner message on the direct path, each layer read from source
// so the peer allowance covers what the transport actually checks its limit against:
//   - `overlay.message` prepends a 4-byte ctor id + 32-byte overlay id = 36 bytes (this
//     is the 36 `Overlays::max_message_size()` already subtracts).
//   - the selected AdnlSenderEx then wraps that whole buffer once more, and its inbound
//     stream/transfer limit is checked against the wrapped size:
//       QUIC  `quic.message data:bytes`        = 4 ctor + 4 length             =  8 B
//       RLDP2 `rldp.message id:int256 data`    = 4 ctor + 32 id + 4 length     = 40 B
//     The consensus path uses the QUIC sender, but the allowance covers the larger RLDP
//     wrapper so either transport fits; a 4-byte alignment margin absorbs padding.
inline constexpr std::size_t kOverlayMessagePrefixBytes = 36;
inline constexpr std::size_t kTransportWrapperMaxBytes = 40;  // max(quic.message 8, rldp.message 40)
inline constexpr std::size_t kTransportAlignmentBytes = 4;

// The bounded per-peer transport allowance the QUIC/ADNL guard installs for consensus
// peers. It is checked against the fully wrapped stream (inner + overlay + transport
// wrapper), so it must cover all of them, not just the inner message.
inline constexpr std::size_t simplex_carrier_peer_mtu_bytes =
    simplex_protocol_hard_max_bytes + kOverlayMessagePrefixBytes + kTransportWrapperMaxBytes + kTransportAlignmentBytes;

// The inbound gate: an inner Simplex protocol message above the hard max is rejected
// before parsing, independently of the transport stream cap.
inline constexpr bool simplex_carrier_accepts(std::size_t inner_message_bytes) {
  return inner_message_bytes <= simplex_protocol_hard_max_bytes;
}

}  // namespace tos::validator::consensus::simplex
