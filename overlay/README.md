# Overlay node receive policy

## Single node description

`overlay.node` is the only node description used by peer exchange, public DHT
discovery and the overlay discovery cache. It carries the public key, overlay
ID, flags, timestamp, signature and an empty membership certificate. Its signed
preimage always includes flags, including when they are zero. Older nodes put a
membership certificate there; a semiprivate overlay reads it and gives it no
meaning. Its members are the validators and the relays in the validator registry.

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

**Breaking transport upgrade. Upgrade validators, full nodes and observers
together. A rolling deployment on the current public testnet is unsupported.**
Nodes running `dbbe385b5d8` use RLDP2 for block, proof, state and archive
downloads and for the startup probe. An upgraded engine has no inbound RLDP2
receiver to answer those requests. Schedule a coordinated cutover and verify
QUIC reachability, peer admission and recovery before resuming service.

The validator engine opens QUIC streams for outbound Overlay messages and
queries, including peer exchange, block downloads, archives, proofs, snapshots,
and repair requests. ADNL still supplies identities, addresses and discovery.
The engine no longer starts an RLDP2 sender. Standalone storage still injects
its own transport. The custom overlay configuration keeps the old `use_quic`
field for decoding existing files. Its value no longer selects a transport.

Dynamic peers must pass the existing signature, freshness and membership
checks. Public shard overlays require a QUIC capabilities response advertising
protocol 3.2 or newer. Fast-sync overlays instead require a typed
`overlay.pong` over QUIC. The overlay layer in `dbbe385b5d8` handles
`overlay.ping` even though its fast-sync application rejects all queries.
A successful probe proves stream reachability only.
The probe has a 1,024-byte answer limit and up to three five-second attempts
on transport errors. A malformed reply or unsupported version ends that probe.
A public overlay admits at most 10 peers per IPv4 address. Over QUIC the
address is that of the connection that answered the probe, so a peer cannot
choose it by what it announces. The storage service uses RLDP over ADNL, where
the address comes from the address list of the peer, so the limit does not bind
a peer that lies about it. Peers at an address already known to be full are not
probed. A removed peer frees its place. A peer that no longer answers is removed
once three queries to it failed while other peers answered. If nobody answers,
the node may be cut off itself: it keeps its peers, within the same limits, and
goes on asking them, but sends them no broadcasts. Descriptions that become
older than ten minutes meanwhile are removed as always, and the node then
depends on discovery. A peer whose connection has no IPv4 address is not
admitted.
Broadcasts are pushed only to admitted peers. With more than eleven nodes behind
one address, or on one host, a node that joins late may be admitted by none of
the others there. It then receives few or no broadcasts from them and follows by
downloading blocks.
Pinned private members keep their configured membership. The storage service
uses a typed ping/pong exchange because it does not implement node queries.

Validators publish candidates via Plumtree FEC (30 source parts, 45 encoded
parts) and publish finality evidence separately on public and fast-sync overlays.
Finalization can supply the candidate if the earlier event was missed.
This applies across session versions independently of the global VM version.

Consensus protocol version 3 adds the overlay id to two-step broadcast signatures.
Only an overlay whose id is derived from the validator session may enable
`twostep_sign_overlay_id_`: a protocol change gives it a different id, so peers
cannot mix signing forms in one overlay. Fast-sync and custom overlays keep the
old signing form: their ids do not change with the protocol version, so changing
the form there would reject and temporarily ban peers during a switch.
The block-sync overlay derives its id from the validator session and exists only
at protocol version 1, where it also keeps the old signing form.
Full block and shard description broadcast constructors have been retired.
Nodes can still fetch complete blocks, reconstruct proofs and process local
shard descriptions. Custom overlays keep their sender allowlists.

## Optional public relay

Default nodes continue to publish their own candidates and certificates.
The operator of a relay in the validator registry or with an authorized custom
feed may run
`tos-validator-engine --public-rebroadcast --public-rebroadcast-fanout 4`
alongside the usual node arguments. The role is off by default. Fanout accepts
1 through 50 and defaults to 50 when enabled. It controls the public eager
limit and the number of peers that are offered each part. Available neighbours and receive policies
still limit delivery. Relays advertise the original sender flag, so ensure
they have a working source feed before enabling this role.

### Authorize a dedicated non-validator relay

A place in the validator registry or a custom feed authorizes input. Publishing to a
public shard also requires an authorized sender key or a valid certificate
from an authorized issuer for **each** target shard, including the masterchain.
An unlisted relay without that certificate cannot publish candidates or
finality, even with `AnySender` set.

1. On an authorized validator, add `--auto-sign <relay-full-node-adnl-id-hex>`.
   A relay in the validator registry needs no such option: every validator signs for it,
   except while it is catching up with the chain: an old list may still name a removed relay.
2. On the relay, add `--accept-certs-from <issuer-validator-adnl-id-hex>`.
   Use the issuer's validator transport ID and the relay's full-node ID.
   Keep both options configured for certificate renewal.
3. Confirm `shard overlay cert imported` for every target shard and check the
   signed key against the relay identity. Enable `--public-rebroadcast` and
   confirm that an independent public receiver sees both message types from
   the relay. Recheck certificates after restart and validator rotation.

Candidates must match their file hash. Public relay of incoming finality waits
for signature verification, including the proof-dependent PQ check. Public
input is excluded from this route. A separate pair of bounded caches remembers
candidate metadata and certificate evidence. Public external messages enter
fast-sync only after local admission succeeds, when enabled and sent by a
member of that overlay. Validators accept ordinary simple and FEC
messages on that overlay while opting out of incoming Plumtree broadcasts.
A public shard certificate does not admit its holder to the fast-sync overlays.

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

For a dedicated relay and an otherwise identical relay-off control, run
`python test/integration/quic_overlay_rehearsal.py build /tmp/quic-relay --mixed --relay-test`.
This separate eight-node run gives two non-validators the same custom feed and
shard certificates. Only one enables public rebroadcast. Two public observers record the
origin of candidates and finality while other QUIC paths to those observers
are delayed by 850 ms for 80 seconds in the isolated namespace. The test
matches both messages by full block ID against the common feed for both
masterchain and shard, rejects publications by the disabled control and
checks convergence across all eight nodes after removing the delay.

`python test/integration/certificate_push_over_quic.py build /tmp/certificates` checks that shard
certificates reach their receiver over QUIC, also after the receiver has moved to another address. No workflow runs it.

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
| Finalization routes of leaders and non-leaders for protocol versions 0, 1, 2 and 3 | `test-block-accepter` |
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
