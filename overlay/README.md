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

## Block propagation

With consensus protocol version 2, validators publish the compressed block
candidate through Plumtree FEC (30 source parts, 45 encoded parts by default)
and publish the finality certificate separately. Public and fast-sync overlays
use QUIC streams for both messages. The candidate relay also handles recent
finalizations in case it missed the candidate event. The block accepter requests
no additional full-block broadcast on any overlay, including custom overlays.
Custom overlays retain their own candidate and finality transports.

This is the consensus protocol version, independent of the global VM version.
Protocols 0 and 1 still use the original block route. Inbound full-block
decoding, peer block queries, proof verification, and ordinary synchronization
remain available. Old peers can still originate full blocks, so a mixed
deployment can still see and forward those messages.

Before rollout, verify QUIC connectivity between publishers and observers.
An observer can advance by fetching missing blocks. Check candidate and
finality deliveries separately from chain height, and compare both masterchain
and shard hashes after recovery. A node without a working Plumtree receiver
cannot rely on a second full-block broadcast from a version 2 publisher.

## Node description compatibility

Peers must support the signed `overlay.node` format described above, including
the flags field in the signed preimage. Development networks still using the
earlier, incompatible node descriptions must upgrade those nodes together.
Nodes that already share the current format can roll out the protocol 2
publication change incrementally, provided receivers can obtain candidates
and finality over Plumtree or recover missing blocks through ordinary queries.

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
