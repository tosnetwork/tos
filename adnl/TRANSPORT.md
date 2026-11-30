# tos-adnl-transport — control API version 1

`tos-adnl-transport` is the native ADNL and RLDP2 transport of an Agent's
direct path (Messenger Transport V2, section 8). It owns one ADNL identity
and serves exactly one local owner process over a private Unix stream
socket. It supplies bounded transport operations only: it verifies no
delegation, signs no hello or receipt, keeps no durable state except its
key, and never answers an application query by itself. Policy (when to
probe, consent, contact admission, keepalive cadence, cooldown, relay
fallback) belongs to the driver on the other end of the socket.

It is built from the measurement sidecar `tos-adnl-probe` (`PROTOCOL.md`):
the same keyring, ADNL, network manager and RLDP2 set-up, the same empty
versioned address list (so peers answer the observed source address, which
keeps a NAT mapping usable), and the same IPv4-only rule.

## Process

```
tos-adnl-transport --socket PATH --key-file PATH --port N
                   [--address-policy public|test] [--ipv4-egress auto|off]
                   [--verbosity N] [--version]
```

- `--port` is the UDP port of the ADNL listener, bound on `0.0.0.0`; `0`
  picks a free port, which `info` reports.
- The socket's directory must exist, not be a symlink, be owned by the
  effective uid and have no group or other permission bits. Every directory
  above it must be owned by root or the effective uid and must not be
  writable by group or others unless it is sticky, so that no other user can
  swap the socket directory. A path with `.` or `..` components is refused.
  The socket is created mode `0600`. An
  existing socket at the path is replaced only when it is a socket owned by
  the effective uid; anything else there is a refusal.
- The key file holds the native serialized Ed25519 private key (36 bytes).
  When absent it is created with `O_EXCL`, mode `0600`, and fsynced with its
  directory; a failed sync is a refusal. When present it must be a regular file (a symlink is refused),
  owned by the effective uid, without group or other permission bits, exactly
  36 bytes, and an Ed25519 key. The same key file always gives the same ADNL
  identity.
- Every refusal at start-up exits with status 1 before the control socket
  exists. Usage errors exit with status 2.
- `SIGTERM` and `SIGINT` exit with status 0 and remove the socket.
- Logs go to standard error. At the default verbosity they carry no bodies,
  keys or addresses; dropped incoming queries are counted and logged at most
  once a minute.

## Connection

- Every connection's peer is checked with `SO_PEERCRED`; a uid other than the
  effective uid is closed at once without a frame.
- One control connection at a time. A second concurrent connection is closed
  at once without a frame.
- When the connection ends, its channels close, its pending operations are
  dropped, and its live incoming queries are discarded (no network answer).
  The ADNL identity and the native peer table remain; the next connection
  starts with no channels.

## Framing

Each frame is `length:u32 big-endian || UTF-8 JSON`, `1 <= length <= 360448`.
A length outside that range closes the stream before any body is read.

Requests:

```json
{"version":1,"id":N,"op":"OP","params":{...}}
```

Replies:

```json
{"version":1,"id":N,"ok":true,"result":{...}}
{"version":1,"id":N,"ok":false,"error":"CODE"}
```

Binary values are canonical padded standard base64 (the empty value is the
empty string). Keys, IDs and handles are lowercase hex of their exact size.
`HEX32`, `HEX16` and `HEX4` name 32, 16 and 4 bytes. Numbers are canonical
JSON integers: digits only, no sign, no leading zero, no fraction or
exponent.

**The stream is closed, without a reply**, for: a body that is not one JSON
object; a duplicate key at any depth; a missing or extra top-level field;
`version` other than `1`; `id` outside `1 .. 2^32-1`; an `id` equal to an
outstanding request's; `params` that is not an object; trailing data.

**Error codes:**

| Code | Meaning |
| --- | --- |
| `invalid` | unknown `op`; unknown, missing or ill-typed parameter; number out of range; hex or base64 not canonical; body or `max_answer` over its bound; a `dial` address outside the address policy; port 0; dialing the sidecar's own key; an `answer` over its transport's bound (the incoming query stays live) |
| `capacity` | 64 requests outstanding; 64 channels open (`dial`) |
| `closed` | unknown or closed channel; the channel closed while the operation was pending; `answer` on an unknown, expired, discarded or answered incoming query |
| `timeout` | the native stack reported a timeout, or (as a backstop) no completion arrived within the timeout plus one second |
| `unavailable` | any other transport failure; an answer larger than `max_answer` (not delivered) |

No reply carries a reflected body, address, key or exception text.

## Identities

Every 32-byte ADNL identity on this API is the **Ed25519 public key** of the
ADNL identity ("ADNL key"). The native short ID is a hash of that key and
cannot be dialled without a DHT; it appears only in `info`, for reference.
The keys in results and events are read from the native peer table for the
authenticated peer, never echoed from a request.

## Operations

| op | params | result |
| --- | --- | --- |
| `info` | `{}` | `{"adnl_key":HEX32,"adnl_id":HEX32,"port":U16,"ipv4_egress":BOOL,"address_policy":"public"\|"test"}` |
| `dial` | `{"peer_adnl_key":HEX32,"ipv4":HEX4,"port":1..65535}` | `{"channel":HEX16,"local_adnl_key":HEX32}` |
| `ping` | `{"channel":HEX16,"timeout_ms":1..5000}` | `{"local_adnl_key":HEX32,"peer_adnl_key":HEX32}` |
| `query` | `{"channel":HEX16,"body":BASE64,"timeout_ms":1..5000,"max_answer":1..8192}` | `{"local_adnl_key","peer_adnl_key","body":BASE64}` |
| `send` | `{"channel":HEX16,"body":BASE64,"timeout_ms":1..13000,"max_answer":1..256}` | `{"local_adnl_key","peer_adnl_key","body":BASE64}` |
| `reset` | `{"channel":HEX16,"timeout_ms":1..5000}` | `{"local_adnl_key":HEX32,"peer_adnl_key":HEX32}` |
| `close` | `{"channel":HEX16}` | `{}` (also for an unknown or closed handle) |
| `answer` | `{"incoming_id":1..2^32-1,"body":BASE64}` | `{}` |
| `discard` | `{"incoming_id":1..2^32-1}` | `{}` (also for an unknown or finished query) |

- `info`: `ipv4_egress` is true when the kernel has an IPv4 default route
  through an interface other than loopback; `--ipv4-egress off` forces it
  false. It is a capability fact, not owner consent. `address_policy` is what
  `dial` admits: `public` (the default) only public unicast IPv4; `test` also
  loopback and private ranges (never "this network", multicast, reserved or
  broadcast). A production driver should refuse a `test` sidecar.
- `dial` registers the address with the native peer table and returns a new
  logical channel. It sends nothing and authenticates nothing.
- `ping` is the native `adnl.ping` / `adnl.pong` query. The sidecar answers
  a ping only from a peer the driver chose: one with an open channel the
  driver dialled, or an inbound channel on which the driver answered a query
  (a hello, or a deliver with a receipt). Every other ping, and every ping
  while no control connection is open, gets no pong. So an initiator's first
  round trip to a responder is the hello `query`, which the responder's
  driver answers; `ping` works from then on (keepalive, and after a
  `reset`). A responder that restarted, or whose driver reconnected, admits
  nobody until it answers a hello again.
- `query` is one ADNL query: body 1 .. 8192 bytes.
- `send` is one RLDP2 query: body 1 .. 36 + 262144 bytes (the deliver domain
  and a maximal envelope).
- `reset` drops the native channel to the peer and rotates its key, keeping
  the identities and the address. All logical channels to one peer share the
  native peer pair, so a reset applies to all of them; `close` affects only
  the handle closed.

## Incoming queries

```json
{"version":1,"event":"incoming","incoming_id":N,"channel":HEX16,
 "transport":"adnl"|"rldp2","local_adnl_key":HEX32,"peer_adnl_key":HEX32,"body":BASE64}
```

The native stack hands RLDP2 and ADNL queries to the same subscriber, so the
sidecar forwards by domain (`D(x)` is `x` followed by one zero byte):

- a body starting with `D("tos.service.agent-direct-hello.v1")` (34 bytes) is
  `"adnl"`, at most 8192 bytes, answered with at most 8192;
- a body starting with `D("tos.service.agent-direct-deliver.v1")` (36 bytes)
  is `"rldp2"`, at most 36 + 262144 bytes, answered with at most 256;
- any other query raises no event and gets no answer.

An event is raised only after the native stack authenticated the peer. The
RLDP2 receive limit is checked against the declared transfer size before
reassembly. The first query from a peer opens one **inbound** channel for
that peer (distinct from its `dial` channels, counted in the 64), which later
queries from the peer reuse and on which the driver may `ping`, `query` or
`send` back.

The driver ends each incoming query with `answer` or `discard`. A discarded,
expired or dropped query gets no network answer at all: the native stack
sends nothing for a failed query. An incoming query expires 13 s after it
arrived.

An incoming query is dropped, with no event and no answer, when no control
connection is open, when 16 are live, when 4 from the same peer are live,
when 64 channels are open and the peer has no inbound channel, or when it is
over its transport's bound.

## Bounds

| State | Bound | Removal |
| --- | --- | --- |
| channels | 64 per connection | `close`; end of connection |
| outstanding requests | 64 per connection | completion, timeout backstop, `close` of the channel, end of connection |
| live incoming queries | 16 per connection, 4 per peer, each at most 36 + 262144 bytes | `answer`, `discard`, 13 s expiry, `close` of its channel, end of connection |
| frames read, not yet handled | 8 (the reader blocks) | handled every 5 ms |
| bytes queued to the driver | 32 MiB (the connection closes above it) | written |
| native peer pairs | 1024 (new unprotected peers are then dropped) | native idle collection |
| RLDP2 inbound reassembly | native process-wide budgets (`rldp2/rldp-inbound-budget.h`) | native |
| control connections | 1, plus two threads for it | end of connection |

## Known native behaviour

- **An authenticated query is always acknowledged.** For every ADNL query
  from an authenticated peer, `AdnlPeerPairImpl::process_message` sends a
  transport-level `nop` before the query is dispatched, whether or not
  anything answers it. The sidecar cannot suppress this without changing the
  native stack. A stranger who knows the ADNL key and address (from a hint)
  therefore learns that *something speaks ADNL with that key at that
  address*: no pong, no hello answer and no receipt, so nothing about
  whether a driver runs, which Agent it serves or whether the stranger is
  admitted. A stranger without the key gets nothing, because a packet that
  does not decrypt under the key is dropped.

- A peer that restarts with the same key **at the same address** answers
  again once the native stack resends its full source key, which it does
  after about 15 s without traffic from the peer (the idle reinit); the first
  hello it answers arrived 17.5 s after the restart on loopback. A `reset`
  does not shorten this.
- A peer that restarts **at a different address** cannot be reached by
  dialling the new address while the native peer pair still holds the old
  peer's reinit date: an address list synthesised by `dial` carries no reinit
  date and the native stack ignores lists older than the one it holds. The
  pair recovers only when it is reinitialised. The driver's cooldown covers
  this; it is not worked around here.

## Tests

`test-adnl-transport.py` starts real sidecars on 127.0.0.1 (ctest
`test-adnl-transport`, label `adnl-transport`, Linux only):

| Case | Shows |
| --- | --- |
| `identity` | key and socket modes; the same key file gives the same key; `adnl_id` is the short ID of `adnl_key`; default policy and `--ipv4-egress off` |
| `dial_ping` | dial, a hello the responder answers, then an authenticated ping reporting both keys |
| `hello` | a 402-byte hello query, its event and answer; the responder pings back over the inbound channel, which a second query reuses |
| `rldp_max` | maximal envelopes (36 + 262144 bytes) both ways with 256-byte receipts; the bounds one byte over are refused; an oversized receipt is refused and the query stays live; a second answer is refused |
| `keepalive` | pings every second, then after 16 s idle |
| `reconnect` | a path drop (a loopback UDP forwarder discarding packets), two missed pings, one reset, same identities; a peer restart at the same address, answered again after a new hello; a control reconnect |
| `channels` | two channels to one peer; closing one leaves the other |
| `bad_identity` | a key file of 35 or 37 bytes, of a non-Ed25519 key, of an unknown type, readable by the group or a symlink; a socket directory others can read, one that is a symlink, and one inside a non-sticky directory others can write, are refused with no socket (the same layout under a sticky directory starts) |
| `timeout` | a stopped peer times out within the native timeout, for ping, query and send; a peer that never existed |
| `stranger` | a discarded hello and an unknown-domain query get no answer at all; an unanswered query expires at 13 s |
| `stranger_ping` | an authenticated peer the driver never chose gets no pong, also after its hello was discarded; a peer the driver dialled gets one until that channel closes; with no control connection, and after a driver reconnect until a hello is answered, nobody gets one |
| `conformance` | every stream-closing frame, every `invalid`, `closed` and idempotent case above; the public policy; a second connection; a duplicate outstanding id |
| `bounded` | 4 incoming per peer, 64 channels, 64 outstanding requests |

`test-adnl-transport-mutants.py --build-dir BUILD` is the red control: it
compiles the unmutated source and 32 mutants with the build directory's own
compile and link commands (the source tree is not touched), requires every
named case to pass on the unmutated binary, and requires each mutant to fail
its case. It takes a few minutes and is run by hand.
