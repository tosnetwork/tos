# Overlay node receive policy

## Single node description

`overlay.node` is the only node description used by peer exchange, public DHT
discovery and the overlay discovery cache. It carries the public key, overlay
ID, flags, timestamp, signature and membership certificate. Its signed preimage
always includes flags, including when they are zero. Public nodes carry the
empty membership certificate; semiprivate overlays validate their certificates.

| Flag | Meaning |
| --- | --- |
| `1` (`DoNotReceiveBroadcasts`) | Refuse ordinary and Plumtree broadcasts. |
| `2` (`DoNotReceivePlumtreeBroadcasts`) | Refuse Plumtree data and IHAVE; ordinary broadcasts remain enabled. |

Unknown flag bits are rejected. A newer signed timestamp updates a peer's
policy; equal or older timestamps cannot replace it. Public Plumtree forwarding
requires a fresh full node description.

Public original senders and nodes without a Plumtree receiver advertise flag
`2`. They can still publish to observers and serve repair queries. A receiver
can grant a larger QUIC receive budget for its upstream sender regardless of
that sender's own receive policy. The default 1,024-byte budget is unchanged.

## Validator transport and block propagation

The validator engine opens QUIC streams for outbound Overlay messages and
queries, including peer exchange, block downloads, archives, proofs, snapshots,
and repair requests. ADNL still supplies identities, addresses and discovery.
The engine no longer starts an RLDP2 sender. Standalone storage still injects
its own transport. The custom overlay configuration keeps the old `use_quic`
field for decoding existing files. Its value no longer selects a transport.

Dynamic peers must pass the existing signature, freshness and membership
checks, then answer a QUIC capabilities probe with protocol 3.2 or newer.
The probe has a 1,024-byte answer limit and up to three five-second attempts
on transport errors. A malformed reply or unsupported version ends that probe.
Pinned private members keep their configured membership. The storage service
uses a typed ping/pong exchange because it does not implement node queries.

Validators publish candidates via Plumtree FEC (30 source parts, 45 encoded
parts) and publish finality evidence separately on public and fast-sync overlays.
Finalization can supply the candidate if the earlier event was missed.
This applies across session versions independently of the global VM version.
Full block and shard description broadcast constructors have been retired.
Nodes can still fetch complete blocks, reconstruct proofs and process local
shard descriptions. Custom overlays keep their sender allowlists.

## Optional public relay

Default nodes continue to publish their own candidates and certificates.
An operator with fast-sync membership or an authorized custom feed may run
`tos-validator-engine --public-rebroadcast --public-rebroadcast-fanout 4`
alongside the usual node arguments. The role is off by default. Fanout accepts
1 through 50 and defaults to 50 when enabled. It controls the public eager
limit and active neighbour sample. Available neighbours and receive policies
still limit delivery. Relays advertise the original sender flag, so ensure
they have a working source feed before enabling this role.

Candidates must match their file hash. Public relay of incoming finality waits
for signature verification, including the proof-dependent PQ check. Public
input is excluded from this route. A separate pair of bounded caches remembers
candidate metadata and certificate evidence. Public external messages enter
fast-sync only after local admission succeeds and only when enabled.

## Isolated acceptance

Use a Linux host with user namespaces, iproute2, the test Python environment
and the validator integration binaries. Each invocation creates a fresh
loopback-only namespace and requires an unused output path.

```sh
export PYTHONPATH=.:test/tostester/src:test/integration
python test/integration/quic_overlay_rehearsal.py build /tmp/quic-v16
python test/integration/quic_overlay_rehearsal.py build /tmp/quic-v17 --mixed
```

Each run starts four validators and eleven observers. A twelfth observer joins
from an empty database after height 200. The harness compares masterchain and
shard hashes, measures public Overlay payload rates and block progress under
normal conditions and with 8 ms delay and 0.5% loss, then suspends the late
observer for 25 seconds and checks recovery. The mixed run uses ML-DSA-44,
65 and 87 with a relay on the first validator. Reported rates exclude transport
framing and retransmission. This young-chain test does not exercise mature
persistent snapshot download or prove compatibility with an older binary.

## Node description compatibility

Peers must support the signed `overlay.node` format described above, including
the flags field in the signed preimage. Development networks still using the
earlier, incompatible node descriptions must upgrade those nodes together.
Sharing the node description format alone does not establish compatibility
with the QUIC migration. Before upgrading a fleet, check bidirectional QUIC
connectivity, peer admission and block recovery with the exact binaries.
The removal of legacy broadcast constructors applies to all session versions.

Nodes ignore invalid discovery-cache entries and rediscover peers. Keep the
chain database, keys and genesis state.

## Regression boundaries

| Boundary | Check |
| --- | --- |
| Finalization routes of leaders and non-leaders for protocol versions 0, 1 and 2 | `test-block-accepter` |
| Signed flags, serialization, freshness and old-format rejection | `test-overlay-peer-cleanup` |
| Two public publishers and one observer, Simple/FEC/repair, ordinary broadcasts, shared receive budgets and invalid cache startup | `test-overlay-plumtree-policy` |
| Public DHT signature validation and updates | `test-dht` and Rust `test_dht::dht_session` |
| Rust signed policy and semiprivate certificate handling | `receive_policy_tests` and `test_overlay_semiprivate` |
| Plumtree loss and partition recovery | CTest `plumtree-graph-sim-*` scenarios |
| QUIC oversize rejection and response deadline | `test-quic-sender` size-limit and partial-response tests |

The three-node forwarding regression uses real overlay actors and signatures
with a deterministic simulated transport. It does not replace a deployed-node
QUIC regression. Removing the Plumtree-only forwarding guard makes that test
fail because it observes data sent back to publishers; making invalid cache
decoding fatal makes the same test fail at startup.
