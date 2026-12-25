# Node build record

A validator reports which build it runs in a small record. This page specifies
the record, the rules a receiver applies before keeping one, the bounded cache
of kept records and the summary read from it. With the stored vectors in
`test/nodeinfo/vectors/record` it is meant to be enough to write a second
implementation that agrees with this one byte for byte and verdict for
verdict.

The code is `validator/nodeinfo/build-record.{h,cpp}`; the reading of seats
from a validator set is `validator/nodeinfo/build-record-members.{h,cpp}`; the
receiving side is `validator/nodeinfo/build-record-receiver.{h,cpp}`; the
sending side is `validator/nodeinfo/build-record-sender.{h,cpp}`.

**Status.** A node receives records and keeps them: see "The receive path"
below. A validator node sends its own: see "Sending". The cache is served
read-only: see "The read path" below.

## For operators

This section is for someone who runs a validator and reads nothing else of
this page. It adds nothing: each statement is specified in the section it
names.

### What your node publishes

A node of this version that holds a validator seat publishes a record for
that seat. There is no setting to turn this on and none to turn it off. A
node sends only for a seat of the current or the next validator set that is
its own, and only while the seat's transport key is registered with it; a
node that holds no seat sends nothing. See "Who sends".

The record states four things (see "What is sent"):

- the client: 1, this implementation;
- the commit the sending node's build recorded about itself: what that
  node's own `getVersion` would report as `commit`, and unknown (shown as
  `null`) when the build does not know it. It is not the commit of the node
  or gateway you ask;
- the highest network protocol version the build supports;
- the time the record was made, by the sending node's clock.

It also names the network and the seat. It is sent as a broadcast signed
with the seat's transport key and relayed on the masterchain's public
overlay, each node passing it to up to 5 neighbours; nothing guarantees that
a given record reaches every node. Anyone who runs a node can read what it
received, and so can anyone with access to a lite server or a JSON-RPC
endpoint that serves the query; see "The read path".

### What others can infer from it

- Which build each seat reports and when that changed. The record is
  self-reported: it proves what the key holder said and nothing about the
  binary; see "What a record is, and is not".
- **A clue to when your node restarted, to about a minute.** After a start
  the first record is due about 10 seconds after the node has read the
  validator sets and goes out once the overlay has a neighbour; two more
  follow a minute apart, and the 600-second rhythm afterwards starts from
  there. No field states a restart; the pattern suggests one and does not
  prove it. See "What a record reveals".
- **That no newer record of your seat reached a node.** There your seat
  stays `fresh` through 1,800 seconds after the `issued_at` of the last
  record that node holds and reads `stale` from 1,801 seconds on. A stopped
  validator is one cause; a running one whose newer broadcasts that node
  missed or dropped reads the same.

Nothing else about the host is in the record: no address, no host name, no
operating system, no path, no configuration and no operator name. The fields
are the six of "The record". The transport key that signs the broadcast is
the one the validator set already lists for your seat.

### `fresh`, `stale`, `none`

These are states of the cache of the node that answers, not of the
validator. A node shows each seat it lists in one of three, from the record
it holds for that seat and its own clock (see "State of a seat"):

- `fresh`: a record is held and the node's clock is at most 1,800 seconds
  past its `issued_at`;
- `stale`: a record is held and the clock is 1,801 seconds or more past it;
  the last record is still shown;
- `none`: the node holds no record for the seat now.

None of the three is a diagnosis. `stale` does not prove that a validator
stopped, and `none` is not "old build" and not "down". A node lists no seats
at all until it has loaded the validator sets, and does not list a seat of a
key block it has not read. For a seat it does list and holds nothing for,
possible reasons are:

- the validator runs a build from before this feature, which sends nothing;
- the validator's first record is not due yet: it is due 10 seconds after
  the node first has a seat to report (see "When");
- the record was due and not handed over: nothing is sent while the
  validator's masterchain overlay has no neighbour, the node looks again
  every 10 seconds, and that can last much longer than 10 seconds;
- the validator's node created its overlay again and that one has no
  neighbour yet. A running node does so when it goes from holding no
  transport key of the previous, current and next sets to holding one, or
  back; a node that has a seat and gains another keeps its overlay;
- the validator's transport key for the seat is not registered with its full
  node;
- a node on the way, or the answering node, dropped the broadcast: for its
  date (next section), or because it had not yet applied the key block that
  makes the key a validator's;
- the answering node was not there for it: a node that started or restarted
  holds nothing of a validator until a later record of that validator
  reaches it, and the validator's next round is up to 600 seconds away.

What the counters on the node's metrics endpoint say, and what they do not:

- `build_record_send_eligible_pairs`: the pairs the node sends for now. 0
  means the node has no pair to report: no seat of its own in the current or
  next set as it reads them, or the seat's transport key not registered.
- `build_record_sent_total` by its `result` label (see "Counters"):
  - `handed_over` counts records handed to the node's own masterchain
    shard. It is counted before the shard and the overlay decide, and
    neither reports back: it does not show that a record was signed, left
    the node or arrived anywhere.
  - `no_eligible_pair` counts rounds that were due while the node had no
    pair to report.
  - `key_not_registered` counts, per round, the node's own seats left out
    because their transport key is not registered. The same round can send
    a record for another pair.
  - `no_neighbour` and `overlay_not_ready` count attempts at which the
    overlay had no neighbour or gave no usable count in time; the attempt
    stays due.
  - `clock_behind` and `out_of_range` count attempts at which no record
    could be made for the clock's value.
- `build_record_received_total` by `result`, on any node: `accept` for
  records stored, of every seat together, and one label per refusal. See
  "What an operator sees".

What shows more than the counters:

- The node's own seat in its own answer (see "The node's own record"): a
  record there whose `issued_at` moves on shows that the node's records
  pass its own overlay and its own rules. It shows nothing of any other
  node.
- Another node's answer for your seat shows that a record was received
  there. Ask a node you do not run.

### Clock

Keep the node's clock right. Two comparisons are made, each against the
clock of the node that receives:

- **At every hop**, the overlay compares the date the sending node signed
  into the broadcast, a whole second of its clock, with the receiving
  node's clock. If they differ by more than 20 seconds, that node neither
  passes the broadcast on nor delivers it, and counts nothing in the record
  counters.
- **At delivery**, the receiver refuses a record whose `issued_at` is more
  than 60 seconds from its clock (rule 6 of "Acceptance") and counts
  `issued_at_too_old` or `issued_at_too_new`.

What follows, and what does not:

- A hop that drops a broadcast sends nothing back. The sending node gets no
  receipt of a remote refusal: it accepts its own broadcast by its own
  clock, shows its own seat `fresh` and counts `handed_over`.
- A node that already holds an earlier record of the seat keeps it. The
  seat stays `fresh` there until 1,800 seconds after that record's
  `issued_at` and is `stale` afterwards; it does not turn `none`, and the
  validator may be running all along. Only a node that holds no earlier
  record shows `none`.
- The 20 seconds are no sharp line for an operator. The date is a whole
  second and the receiving clock is not, so a sender 21 seconds fast can
  pass; two nodes wrong by the same amount accept each other; and a
  broadcast dropped on one path may arrive by another.
- A node whose own clock is wrong drops what it receives from nodes whose
  clocks are right, by the same comparison.
- One case shows on the sending node: after its clock was set back to 5
  seconds or more behind the `issued_at` of the last record it sent,
  attempts are counted as `clock_behind` and send nothing until the clock
  has caught up. See "`issued_at`".

### How to read it

The JSON-RPC method is `getValidatorNodeInfos`, specified in
`doc/openapi.yaml`; underneath it is the lite-server query
`liteServer.getNodeBuildRecords`. Both take no parameter and answer with one
node's view now, unproven. See "The read path".

An answer, shortened from the stored vector `three-states` in
`test/json-rpc/vectors/validator-node-infos` (four of its seven seats are
left out at the dots; the summary is of all seven):

```json
{
  "zero_state_file_hash": "Tk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OAQE=",
  "now": 1798400000,
  "key_block_seqno": 412345,
  "cache_warm": true,
  "incomplete": false,
  "left_out": 0,
  "unlisted": 0,
  "current": {
    "validators": [
      {"validator_id": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10001",
       "weight": "5", "state": "fresh",
       "record": {"client": 1, "commit": "59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6",
                  "supported_version": 17, "issued_at": 1798399990, "received_at": 1798399992}},
      {"validator_id": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10003",
       "weight": "70", "state": "stale",
       "record": {"client": 1, "commit": "59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6",
                  "supported_version": 17, "issued_at": 1798398199, "received_at": 1798398201}},
      {"validator_id": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10004",
       "weight": "1", "state": "none", "record": null},
      "..."
    ],
    "summary": {
      "total": {"seats": 7, "weight": "86"},
      "none": {"seats": 1, "weight": "1"},
      "stale": {"seats": 1, "weight": "70"},
      "by_supported_version": [
        {"supported_version": 17, "seats": 4, "weight": "11"},
        {"supported_version": 18, "seats": 1, "weight": "4"}
      ],
      "by_build": ["..."]
    }
  },
  "next": null
}
```

The server writes the answer without whitespace; it is laid out here for
reading.

**Look at `cache_warm` first.** It is true once the node has been able to
receive for 660 seconds without a break. The 660 seconds begin when the
node has loaded the validator sets and its masterchain overlay is confirmed,
whichever is later; no record has to arrive for them to run. They begin
anew when the node creates that overlay again, which a running node does
when it gains its first validator key of the three sets or loses its last:
on a newly elected validator's node that is about 11 minutes from the
confirmation of the new overlay, not from the election itself. Before that
the node has not had the time to hear every validator once, and a seat that
reads `none` means "not known yet". An answer with `cache_warm` false must
not be read as "nobody upgraded". True is no proof that every record arrived
either. See "Warm".

Behind a gateway each answer may come from a different node; see "Each
answer is an independent snapshot".

### Watching an upgrade

For each set, `summary.by_supported_version` lists, per protocol version,
the seats and the weight of the `fresh` seats that report it, and
`summary.by_build` the same per client and commit. To see how much of a set
reports a build that supports the next version, add the `weight` of the
entries at or above that version and compare it with
`summary.total.weight`. Every weight is a decimal integer in a string and
can exceed what a floating-point number holds. The seats under `none` and
`stale` are in no entry. In the example above, weight 4 of 86 reports
version 18, and weight 70 is `stale`: the figure says little while the
answering node holds no fresh record of that seat.

Look at `incomplete` before any of this. While it is true the node lists
fewer seats than the sets have members (`left_out`, `unlisted`): only the
listed seats can be spoken of, `summary.total` is their total and not the
set's, and no weight may be read as a share of the whole set.

The current and the next set are summarized apart and are never added. The
node gives no share, no threshold and no verdict, and nothing in the node
acts on these figures. They are what key holders reported to one node: not
a vote and not a forecast of one. See "Summary of a set".

### Measured

On a network of five nodes on one machine, over loopback, while the machine
was also busy with other work; these figures say nothing of a network over
real links:

- the first record went out 10 to 11 seconds after the start and was held
  by every peer, for 54 of 54 pairs of sender and receiver;
- a restarted validator was `fresh` at the others after about 12 seconds;
- a node started late saw the others at their next round, up to 600 seconds
  later;
- a newly elected seat's record went out 10.5 seconds after the key block
  of its election;
- no difference in memory, processor time or block rate could be measured
  against a build without the feature.

## What a record is, and is not

A record is a statement by whoever holds a validator's transport key: "this
seat runs this client, built from this commit, and supports the network
protocol up to this version".

- It is **self-reported**. A holder of the key can report any client, commit
  or version. The record proves that the key holder said so, and nothing about
  the binary that runs, about local changes to it or about its build options.
- It is authenticated by the broadcast signature of an Ed25519 transport key.
  That is **not post-quantum secure**, and it is weaker than the consensus
  keys.
- It is **for display only**. No part of the node may take an action because
  of a record or of a number computed from records: no vote, no proposal, no
  change of behaviour. The summary below is a figure for a person to read.
- An absent record means only that this node holds none now. It does not mean
  the validator runs an old build, and it is never shown as one.

## The record

```
nodeinfo.buildRecord network:int256 validator_id:int256 issued_at:int client:int commit:int256 supported_version:int = nodeinfo.BuildRecord;
```

The record is serialized boxed. Every field has a fixed width, so the
serialized record is **exactly 112 bytes** and a record has exactly one
encoding. Integers are 32-bit little-endian; 256-bit fields are 32 bytes in
the order written.

| Bytes | Field | Content |
| --- | --- | --- |
| 0..3 | constructor | `93 6f 08 e1`, the 32-bit value `0xe1086f93` little-endian |
| 4..35 | `network` | file hash of the zero state of the network the record is for |
| 36..67 | `validator_id` | the stable identity of the validator whose seat the record is for |
| 68..71 | `issued_at` | Unix time in seconds at which the record was made, 1 to 2^31-1 |
| 72..75 | `client` | which implementation: 1 is the C++ node, 2 is the Rust node |
| 76..95 | `commit` | the 20-byte id of the source commit the build was made from |
| 96..107 | `commit`, padding | twelve bytes, all zero |
| 108..111 | `supported_version` | the highest network protocol version the build supports, 0 to 2^31-1 |

Field rules:

- `validator_id` is the identity the validator set lists for the seat, the
  same value `getBlockProduction` reports as `validator_id`. It is not the
  transport key and not a consensus key.
- `issued_at` and `supported_version` are read as signed 32-bit integers. A
  negative value of either, and an `issued_at` of zero, is outside the range
  and is refused; there is no unsigned reading of the top bit.
- `client` is any 32-bit value. A value other than 1 or 2 is accepted and
  shown as the signed number it encodes.
- `commit` occupies the first 20 bytes of its 32-byte field, in the order a
  commit id is written in hexadecimal: the commit `0102…14` is the bytes
  `01 02 … 14` at offsets 76..95. The remaining 12 bytes must be zero. A build
  that does not know its commit sends 32 zero bytes, which is shown as an
  unknown build and never as a commit.

An encoder refuses to produce a record whose `issued_at` or
`supported_version` is outside its range.

Sample (`encoding.json`, case `sample`):

```
936f08e1
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f   network
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff   validator_id
01214365                                                           issued_at 1698898177
02000000                                                           client 2
0102030405060708090a0b0c0d0e0f1011121314                           commit
000000000000000000000000                                           padding
0d0c0b0a                                                           supported_version 168496141
```

## Acceptance

A receiver decides about one delivered payload with a pure function of five
inputs and of nothing else:

1. **The facts of the entry** the payload arrived through:
   whether it was a simple broadcast, whether the sender's public key is
   Ed25519, the length of the broadcast signature, and the broadcast flags.
   The entry is one that runs only after the overlay has verified the
   broadcast signature with the sender's full public key.
2. **The sender's transport identity**: the 256-bit short id of that public
   key, the SHA-256 of the key's 36-byte serialization (`pub.ed25519`
   constructor and the 32-byte key).
3. **The payload bytes.**
4. **The local view**: the file hash of the receiver's zero state, the
   receiver's clock in Unix seconds, and the members of ConfigParam 32
   (previous), 34 (current) and 36 (next), each as a list of pairs
   (validator id, transport identity), the three lists kept apart. A member's
   transport identity is the address its descriptor registers; a classical
   descriptor that registers none has the short id of its Ed25519 key.
5. **The `issued_at` of the record already held** for the pair (payload's
   `validator_id`, sender), if one is held.

The rules are applied in this order. The first one that fails is the verdict;
later rules are not looked at. The verdict names are stable: they are the
values in the vectors and the labels of counters.

| # | Rule | Verdict when it fails |
| --- | --- | --- |
| 1a | the delivery is a simple broadcast | `not_simple_broadcast` |
| 1b | the sender's public key is Ed25519 | `source_key_not_ed25519` |
| 1c | the broadcast signature is 64 bytes long | `bad_signature_length` |
| 1d | the broadcast flags are 0 | `nonzero_flags` |
| 2a | the payload is exactly 112 bytes long | `bad_length` |
| 2b | bytes 0..3 are the constructor | `bad_constructor` |
| 3 | (`validator_id`, sender) equals the pair of one member of the previous, current or next set | `unknown_member_pair` |
| 4 | `network` equals the receiver's zero state file hash | `wrong_network` |
| 5a | bytes 96..107 are zero | `nonzero_commit_padding` |
| 5b | `issued_at` is at least 1 | `issued_at_out_of_range` |
| 5c | `supported_version` is at least 0 | `supported_version_out_of_range` |
| 6a | the clock is at most 60 seconds past `issued_at` | `issued_at_too_old` |
| 6b | the clock is at most 60 seconds short of `issued_at` | `issued_at_too_new` |
| 7 | `issued_at` is strictly greater than the held record's | `not_newer` |

A payload that passes all of them gets the verdict `accept`.

Notes on the rules:

- **Rule 1** exists because the overlay picks its signature check by key type
  and one key type accepts every signature, and because other kinds of
  broadcast can deliver bytes before a signature check of this strength. The
  same bytes delivered any other way are refused. A flag changes the identity
  under which the overlay deduplicates a broadcast, so only flags 0 is
  accepted.
- **Rule 3 is a match of the pair**, within one member. A validator id listed
  for one member together with the transport identity of another member is
  not a seat, whether the two members are in the same set or in different
  sets. The same transport key may serve one validator in the current set and
  a different one in the next set; then both pairs are seats, and a record
  belongs to the one its `validator_id` names. A key that is merely allowed to
  broadcast, such as one holding a certificate, is no member and is refused
  here.
- **Rule 6** is inclusive at 60 seconds in both directions: a clock at
  `issued_at + 60` or `issued_at - 60` accepts, one at `issued_at + 61` or
  `issued_at - 61` refuses. The comparison is made without forming a
  difference that could overflow, so every 64-bit clock value has a verdict.
- **Rule 7** compares only with the record held for the same pair. An equal
  `issued_at` is refused. A receiver that holds nothing for the pair, for
  example just after it started, accepts the first record that passes rules 1
  to 6, even if the sender has issued a later one; the later one replaces it
  when it arrives.
- The bytes of an accepted payload are canonical: encoding the accepted
  record gives the payload back.

Decoding without a network context is rules 2 and 5 alone, in the order 2a,
2b, 5a, 5b, 5c; the vectors in `encoding.json` use it.

## The cache

A node keeps at most one accepted record per seat.

- **Key.** The pair (validator id, transport identity): the `validator_id` of
  the record and the sender it was accepted from. A record accepted for one
  pair is never shown for another pair, including another validator on the
  same transport key.
- **Capacity.** `3 × max_total_validators` seats, with the protocol constant
  `tos::pq::launch_limits::max_total_validators` (63 seats while that constant
  is 21). The cache never holds more and never grows.
- **Sets.** When the sets change (a key block), the cache is given the three
  member lists again. Seats are admitted in the order current, next,
  previous, each list in its own order. A pair already admitted through an
  earlier list takes no further seat; a pair listed twice in one list counts
  once, with the weight of its first listing. Once all seats are taken, each
  further distinct pair is left out: the number left out is counted and the
  cache reports `incomplete`. A member that was left out is not a seat, so
  its record is refused with `unknown_member_pair`, and it does not appear in
  the reading of its set.
- **Unlisted members.** A member whose seat the reader of the sets cannot
  name is not in the lists at all: a post-quantum member that registers no
  transport address names no sender, and a descriptor without a stable
  identity names no seat. Such members are counted as `unlisted`, apart from
  the members left out for lack of room, and the cache reports `incomplete`
  for either reason. While it does, every count taken over the seats is short
  of the sets by the two numbers and must not be read as a share of the
  validators.
- **Removal.** A held record whose pair is in none of the admitted lists is
  dropped when the sets change. If the pair is admitted again later, it starts
  without a record.
- **Offer.** Offering a payload applies the acceptance rules with the admitted
  seats as the three sets and the held record of the pair as input 5. On
  `accept` the record replaces the held one and the receiver's clock at that
  moment is kept as `received_at`. Any other verdict changes nothing.

### State of a seat

Read at a clock value `now`:

| State | Condition |
| --- | --- |
| `fresh` | a record is held and `now <= issued_at + 1800` |
| `stale` | a record is held and `now >= issued_at + 1801` |
| `none` | no record is held |

The age is counted from `issued_at`, not from `received_at`. A stale seat
still shows its last record. A reading lists the admitted members of the
current set or of the next set, in the set's order, each with its weight in
that set, its state and its record. The next set is absent while ConfigParam
36 is not set; absent is not the same as an empty list.

### Summary of a set

For one reading:

- `total`, `none` and `stale`: seats and weight;
- per `supported_version`: seats and weight of the fresh seats reporting it;
- per (`client`, `commit`): seats and weight of the fresh seats reporting it,
  with the all-zero commit as its own entry.

Every seat is counted in exactly one of `none`, `stale` and one version. A
seat that is `none` or `stale` is counted under no version and no build, so a
cache that holds nothing lists no version and no build at all. Seats and
weight are separate figures and can disagree; neither is a forecast of a
vote. The current and the next set are summarized separately and are never
added together.

Seat counts are unsigned 32-bit integers and weight sums are unsigned 64-bit
integers. If any count or any sum of the reading does not fit, the whole
summary is an error: no wrapped, capped or partial figure is given. An
implementation with wider integers must fail at the same inputs.

Versions are listed in ascending order. Builds are listed in ascending order
of `client` as a signed number, and for one `client` in ascending order of
the 20 commit bytes compared as unsigned bytes from the first.

## The receive path

Step by step, from the wire to the cache. Nothing on this path sends
anything, and nothing a record says changes what the node does.

1. **The overlay.** A record travels as a *simple broadcast* of the
   masterchain's public shard overlay, the one overlay every node of the
   network joins. The overlay checks the broadcast as it checks any other:
   the date is within 20 seconds of the local clock, the broadcast was not
   delivered before, the source is eligible under the overlay's rules, and
   the signature verifies with the source's full public key. A broadcast that
   fails any of these is dropped there; a bad signature also gets the peer
   that relayed it refused for a while. None of this is new or changed.
2. **Forwarding.** A validator's transport key is authorized by the
   overlay's rules, so the overlay forwards its broadcast to the neighbours
   and then hands it to the application. Whether and to whom it forwards
   does not depend on what the application does with the delivery: a node
   that has never heard of records relays them, and a node that refuses a
   record has relayed it all the same. A source that is no authorized key
   is forwarded without a question to the application if it shows a
   trusted certificate of an authorized key that the overlay finds valid,
   as a validator's node holds for its own overlay identity. A certificate
   gives no seat: when the record is processed, its `validator_id` and its
   source must be the pair of one member of one of the three sets as they
   are then (rule 3), and a source that is no such pair is refused. Only a
   source that is neither is put to the application's check of the payload
   before it is forwarded; that check knows external messages only, so a
   record from such a source goes nowhere.
3. **The dedicated entry.** A simple broadcast is handed over through an
   entry of its own (`Overlays::Callback::receive_simple_broadcast`), with
   the source's full public key, the length of the signature, the flags and
   the date. No other kind of broadcast, no query and no message uses it. An
   application that does not implement it receives simple broadcasts as
   before. The node's own simple broadcasts pass the same checks and reach
   the same entry, so a node's own record enters its cache by this path
   and by no other.
4. **The shard's callback.** The callback the masterchain's shard gave the
   overlay reads a payload from this entry as a record if it is exactly 112
   bytes and starts with the record's constructor. It decides this itself,
   on the overlay's thread, before anything is queued. Every other payload
   from the entry, and every broadcast from the generic entry, goes on as
   before and at the cost it had before; there a record is an unknown
   broadcast and is dropped without a log line, which is also what a node
   without this code does with it. The shards of other workchains never read
   a record: the same bytes on their overlays are unknown broadcasts. The
   private, fast-sync and custom overlays do not implement the entry.
5. **The budget.** For a record the callback takes one of 256 permits. The
   budget is the node's: the full node hands the same one to every shard it
   creates, and only the masterchain shard's callback takes from it. If no
   permit is left the record is dropped there: one counter is raised and
   nothing is queued, not even a note of the drop. That counter is the
   node's `dropped_queue_full`; the full node reads it when the metrics are
   asked for, so a drop is in the next reading of the node's metrics
   whether or not another record ever arrives, and the count goes on when a
   shard is replaced. The metrics endpoint may answer from a snapshot it
   took a few seconds earlier, so a drop can be missing from one answer and
   present in the next. With
   a permit, the callback queues a delivery of fixed size for the shard: the
   three facts below, the sender's transport identity and a copy of the 112
   bytes. It does not queue the public key, whose length depends on the
   key's type. The identity is the short id of an Ed25519 key, one SHA-256
   over 36 bytes computed in the callback; for a key of any other type no
   hash is computed and no identity is queued, because rule 1 refuses the
   delivery for its key type before a sender is looked at. The permit stays
   with the delivery, from the shard's queue through the full node's queue
   to the verdict, and returns when the record has been judged, dropped, or
   destroyed with a queue whose actor is gone. So at most 256 records are on
   their way at any moment, wherever on the way they are and however long
   the shard or the full node is busy.
6. **The full node.** The shard passes the delivery on to the full node,
   which owns the one cache and offers the payload to it with these facts:

   | Fact of rule 1 | Where it comes from |
   | --- | --- |
   | simple broadcast | the entry itself: nothing else calls it |
   | source key is Ed25519 | the type of the public key the overlay verified the signature with |
   | signature length | the signature of that broadcast |
   | flags | the flags of that broadcast, which its signature covers |

   The overlay picks the verifier by the type of the source key, and a key of
   the unsigned type verifies with any signature. That is why the type and
   the length are facts the rules check, and why "the overlay accepted it" is
   not enough. The overlay also lets through sources that are not validators,
   such as a key holding a certificate of a validator; rule 3 refuses them,
   because their pair is no seat.
7. **The validator sets.** The full node reads ConfigParam 32, 34 and 36 from
   the configuration of every key block, at the same moment and from the same
   configuration as the keys it authorizes on the shard overlays, and gives
   the three lists to the cache. Until the first such reading the node is
   *cold*: it offers nothing to the cache and counts each record as
   `dropped_cold`.

   The node reads each key block's configuration from its database, one
   read per key block, and two reads may complete in the other order than
   their key blocks came in. The full node takes the configurations in the
   order of the key blocks: each reading carries the masterchain seqno of
   its key block, and one of an older key block than the last applied
   changes nothing at all, neither the keys the overlays authorize nor the
   seats. Each reading that is applied derives the authorized keys and the
   seats from the same configuration. They do not take effect at the same
   instant: the seats change at once and the overlays are given their new
   rules by a message, so for a moment the old rules still stand. Nor are
   the two the same test: the overlay checks a transport key, the cache the
   whole pair. The first reading is always applied; one of the same key
   block is applied again, being the same configuration. A reading that
   fails is not applied and does not advance the key block the node counts
   as applied, so an older reading that completes after it is still taken.
   Until a reading succeeds the node keeps what it has, and in that time a
   validator that is new in the key block whose read failed is neither
   authorized nor seated, so its seat is not shown and its record is not
   kept. A missing record is never a statement about the build.

### What an operator sees

The node's metrics endpoint carries, under the node's metric prefix:

| Metric | Meaning |
| --- | --- |
| `build_record_received_total{result="accept"}` | records stored |
| `build_record_received_total{result="<refusal>"}` | records refused, by the name of the first rule broken; one series for each of the 14 names of "Acceptance" |
| `build_record_received_total{result="dropped_cold"}` | records that arrived before the validator sets were read |
| `build_record_received_total{result="dropped_queue_full"}` | records dropped because 256 were already on their way to the cache. Read from the counter the drop itself raises whenever the node's metrics are read. The counter counts every drop up to the largest value 64 bits hold, where it stays; the exported number is a floating-point value and loses the last digits above 2^53, and the endpoint may answer from a recent snapshot |
| `build_record_cache_warm` | 1 once the validator sets have been read |
| `build_record_cache_records` | records held |
| `build_record_cache_seats` | seats admitted |
| `build_record_cache_left_out` | members without a seat for lack of room |
| `build_record_cache_unlisted` | members without a seat because it could not be named |
| `build_record_cache_incomplete` | 1 while either of the two is not zero |

The series are fixed in number: no label carries a sender, a validator or
anything else a peer chooses. A refusal writes no log line. The one log line
of receiving is a warning at a key block after which the cache is
incomplete. The counters of what the node itself sends, and the one log line
of sending, are listed under "Sending".

Reading the counters: `not_newer` counts records that arrived after a newer
one of the same seat, or again after the overlay had forgotten them;
`unknown_member_pair` counts records of keys that are not,
or no longer, a seat, among them certificate holders and members left out or
unlisted; `issued_at_too_old` and `issued_at_too_new` point at a clock, the
sender's or this node's. A validator's own records are counted here like
anyone's, once the overlay has handed them back to it, together with the
records of every other seat: `accept` rising does not show that the node's
own records were among them.

## Sending

A validator node broadcasts a record for each seat it holds. There is no
setting that turns this off: a node that could be silent on purpose would
make "no record" harder to read for everyone else. A node that holds no seat
sends nothing, ever.

Nothing in the node waits for a record to be sent, and nothing is done
differently because one was or was not sent. Sending runs on the full node's
own timer; validation, collation, block synchronization and consensus neither
call it nor are called by it.

### What is sent

One record per seat, as specified above:

| Field | Value |
| --- | --- |
| `network` | the file hash of the node's zero state |
| `validator_id` | the stable identity of the seat |
| `issued_at` | the node's clock in Unix seconds when the record is handed to the overlay; see "`issued_at`" below |
| `client` | 1 |
| `commit` | the commit the build recorded about itself, the value `getVersion` reports as `commit`; all zero when `getVersion` reports `null` |
| `supported_version` | the highest network protocol version the build validates blocks for, the constant `SUPPORTED_VERSION` |

The commit is read from the same build metadata as `getVersion` reads it, and
is taken as known under the same condition: exactly 40 lowercase hexadecimal
characters. `getVersion` does not report a protocol version; the record's is
the constant the validation code compares a block's version with.

The record is sent as a simple broadcast with flags 0 on the masterchain's
public shard overlay, with the seat's transport key as the source. The overlay
signs the broadcast with that key. The record carries no signature of its own.

### Who sends

A record is sent for a pair (validator id, transport key) only while all of
the following hold:

1. **The pair is the node's own seat.** For a descriptor of the current set
   (ConfigParam 34) or of the next set (ConfigParam 36), the node's own check
   passes: the descriptor carries the validator identity the node is
   configured with, a consensus key the node holds for that identity, and a
   transport key configured on the node. It is the check by which the node
   registers its validator transport keys, and the pair is taken from that
   one descriptor before anything is folded into a set of keys.
2. **The pair is a seat of the current or next set as the full node last read
   them** from a key block, the same reading the cache uses.
3. **The transport key is registered** with the full node as one of its
   validator keys.

Consequences:

- A transport key alone names no seat. If one key K serves validator A in the
  current set and validator B in the next set, and the node is A, it sends A's
  record only, although it holds the key B's descriptor names. After the
  rotation, with (A, K) in the previous set and (B, K) in the current one, it
  sends nothing.
- A seat of the previous set (ConfigParam 32) is not reported. Its last
  record stays in other nodes' caches until it turns stale or the set is
  dropped.
- A node whose identity sits on two transport keys, for example a new key in
  the next set, sends one record per pair, each under its own key.
- Only post-quantum descriptors can be a node's own seat: the check in 1 is
  defined for them. A classical descriptor is never reported.
- The pairs are listed again before every send, so a seat that was lost
  between two sends is not reported once more.

### When

Sending happens in *rounds*. A round sends one record for every pair eligible
at that moment.

- **The first round** is due 10 seconds after a pair became eligible. On a
  validator that is just after start, that is 10 seconds after the node has
  read a key block's validator sets; on a node elected while it runs, 10
  seconds after the key block that lists its seat. A node that has never
  sent waits these 10 seconds: its record is not sent with the key block.
  If several pairs become eligible within the 10 seconds, each is sent at
  its own time and the first round, with all of them, when the last has had
  its 10 seconds. The 10 seconds are a minimum only until the node's first
  round has sent; see "A new pair" for the rounds after it.
- **Not before a neighbour.** Nothing is sent while the masterchain overlay
  has no neighbour: a broadcast sent then reaches nobody and the overlay does
  not send it again. Before each attempt the node asks the overlay manager
  for that one overlay's neighbour count: the number of ordinary neighbours
  a simple broadcast chooses its targets among, which may be more than it is
  sent to. The answer is one number from that overlay alone; no
  other overlay and no application is waited for. While the count is zero,
  or the overlay cannot be asked, the attempt stays due and is looked at
  again every 10 seconds; nothing is sent in between.
- **One question at a time.** A question that is not answered within 10
  seconds is given up and counted, and its answer is refused if it comes
  later. Giving up does not allow a second question: the next one is asked
  only after the request behind the first has completed or been destroyed.
  However long the overlay stays silent, one request exists, not one per 10
  seconds; each recheck that finds it still open is counted.
- **Through the overlay that was counted.** The shard deletes its overlay
  and creates another when the node's address changes, a parameter of the
  overlay does, or the node gains its first seat or loses its last (see
  "Warm"), and a new overlay starts without neighbours. The shard
  numbers the overlays it creates. A count comes back through the shard with
  the number of the overlay that gave it; if the shard has replaced that
  overlay in the meantime, the count is refused, the attempt is counted as
  `overlay_not_ready`, and the round stays due until the new overlay has
  been asked and has a neighbour. A record carries the same number to the
  shard, which sends it through that overlay or not at all.
- **Three rounds at start.** After each of the first two rounds that sent
  something, the next is due 60 seconds later. A node that has just joined
  the overlay has few neighbours, and their own neighbour tables are still
  filling; the two repeats cover that.
- **Then every 600 seconds**, counted from the round before.
- **A new pair.** A pair that becomes eligible later, for example by entering
  the next set at a key block, is sent once on its own 10 seconds after it
  became eligible, without waiting for the round. Each pair has its own 10
  seconds: a pair that becomes eligible 9 seconds after another is sent 9
  seconds after it and does not postpone it. A round after the first that
  is due before a pair's time sends every eligible pair, and with them all
  that wait; they are not sent a second time. Such a pair's record then goes
  out sooner than 10 seconds after the pair became eligible, by as much as
  the round is earlier: on a node that has sent before, the 10 seconds are
  the latest time a new pair's record is due, not the earliest, and without a
  neighbour it goes out later still. The 10 seconds let the other
  nodes apply the same key block, and after a start, list the node among
  their neighbours: a node that has not yet read the key block does not keep
  the record of a seat it does not know, and passes it on only if the
  overlay's rules it still has let the source through, by a transport key
  that was authorized before or by a trusted certificate. A pair that merely
  stays eligible is
  not sent again for that: when the next set becomes the current one, nothing
  extra is sent.
- A round that is due while no pair is eligible is counted and the next is
  due 600 seconds later.

There is no jitter. The phase of a node's rounds is set by the moment its
overlay got its first neighbour, which differs from node to node; the extra
record of newly elected validators falls together at a key block, and that is
at most one 112-byte record per seat.

A record that was not sent, or was sent and lost on the way, is not sent
again. The next scheduled round follows. There is no acknowledgement: neither
the shard nor the overlay gives a receipt, so the node cannot tell a lost
record from a delivered one, and `handed_over` below counts what was handed
to the masterchain shard for broadcasting, not what was broadcast.

### `issued_at`

All records of one attempt carry the same `issued_at`: the clock's second, or
one more than the `issued_at` of the attempt before if the clock has not
passed it. So each record of a pair is strictly newer than the one before,
which rule 7 of every receiver requires, also when two attempts fall into the
same second.

The value is never raised to more than 5 seconds ahead of the clock. If the
last value is 100 and the clock reads 96, the next record carries 101, 5
ahead. If the clock reads 95, 101 would be 6 ahead: nothing is sent, the
attempt is counted as `clock_behind`, and so is every attempt until the clock
has come within 5 seconds of the next value. A clock that jumped far ahead
and was then set back therefore stops the records until it has caught up
with where it had been.

A raised value is not accepted everywhere a value at the clock's second
would be. A receiver accepts `issued_at` within 60 seconds of its own clock.
If this node's clock is already 58 seconds ahead of a receiver's, a record
raised by 3 seconds is 61 ahead there and is refused as `issued_at_too_new`, where
an unraised one would have been accepted. The margin a raised record uses up
is at most 5 of the 60 seconds. Values are raised only when two attempts fall
into one second or the clock went back; a node with a steady clock sends the
clock's second.

Nothing is kept across a restart. The first record after a restart carries
the clock. If the clock was set back across the restart, receivers that hold
a newer record of the seat refuse the new ones as `not_newer` until the clock
has passed the held `issued_at`; receivers that hold none accept them.

**Clock requirement.** Two windows apply, to two different values. The
record's `issued_at` has to be within 60 seconds of a receiver's clock to be
accepted there; a raised value counts with its raise. The broadcast's own
date, which the overlay sets from the clock when it signs and which is never
raised, has to be within 20 seconds of the clock of every node that receives
the broadcast, or that node neither delivers nor relays it. The narrower
window usually decides: a broadcast whose date is more than 20 seconds
from a receiving node's clock goes no further at that node, and that node
counts nothing for the record. The comparison is made at every hop, of a
whole second against the receiving clock, so a difference of 21 seconds can
still pass, two nodes wrong by the same amount accept each other, and a
broadcast dropped on one path may arrive by another. No refusal is reported
back to the sender. At a node that the validator's records stop reaching,
the seat keeps the last record held: it stays `fresh` until 1,800 seconds
after that record's `issued_at` and is `stale` afterwards. It reads `none`
only where no record was held. Neither is an old build, and neither shows
that the validator stopped.

### The node's own record

The sender hands a record to the masterchain shard for its overlay and to
nothing else. The overlay checks the node's own broadcast as it checks a
peer's and delivers it to the node through the dedicated entry; from there it
takes the receive path above, permit, rules and all. There is no other way
into the cache. A node whose overlay refuses the broadcast, for example
because the overlay's rules do not yet list the key, holds no record of
itself.

That makes the node's own cache the one place to check that its records get
as far as the overlay's delivery: ask the node's read interface (see "The
read path") for the validator sets and look at the node's own seat. A record
there whose `issued_at` moves on every 600 seconds says the node's records
pass the overlay's checks and its own rules. It does not say that any other
node received them; another node's read interface says that.

### What others see of a stopped or restarted validator

Each node sees its own cache: the states below are of the record a node
holds, by that node's clock.

- **Stopped.** At a node that holds a record of the seat, the seat stays
  `fresh` until 1,800 seconds after the `issued_at` of the **last record
  that node holds**, and is `stale` from second 1,801 on. The age does not
  count from the moment the validator stopped: at a node that received its
  last record, a validator that stopped 599 seconds after that record turns
  stale 1,202 seconds after the stop. `stale` does not show a stop: a
  running validator reads the same at a node that none of its records
  reached for 1,800 seconds, which is three periods.
- **Restarted.** The first record is due 10 seconds after the node has
  read the validator sets and goes out then, or at a later 10-second
  recheck once the overlay has a neighbour, however long that takes. Two
  more follow at 60-second spacing, and the seat is `fresh` again at every
  node that receives one. Measured on a
  loopback network of a few nodes on one machine, with nothing else going
  on: the others held the restarted validator's record about 11 to 12
  seconds after its start.
- **What the restarted node sees.** Nothing is kept across a restart and
  nothing is asked for: a node that starts or restarts holds no record of
  another validator until that validator's next round, which is up to 600
  seconds away. Measured on the same loopback network: a restarted validator
  held the others' records after about 210 to 220 seconds, and a full node
  started 240 seconds after the validators after 469 seconds. The 660
  seconds of `cache_warm` (see "Warm") are chosen to cover exactly this: one
  full period of every sender and a margin. These figures are of that
  loopback network and say nothing of a network over real links.

### What a record reveals

A record is public: every node of the network receives it, and so can anyone
who runs one.

- The client, the build's commit and the protocol version it supports, per
  seat. Together with the validator sets this tells which validators have not
  installed a given build.
- **A clue to when the node restarted, to about a minute.** No field states
  it. Three records at 60-second spacing suggest a start, and the phase of
  the 600-second rounds afterwards keeps suggesting it; a node gaining its
  first seat while it runs gives the same pattern, and an observer that
  missed records sees less.
- That the node holds the seat's transport key and is running. The validator
  sets and the overlay already show the key and its address.

It reveals no host name, no path, no operator and no configuration.

### Traffic

The figures of this section are an **estimate**: what the traffic is if
every sender keeps the schedule above. They are not a bound. Nothing in the
network holds a sender to the schedule; what the overlay itself limits, and
what it does not, is under "What limits the relay" below.

Everything here counts per **distinct pair** (validator id, transport key),
not per validator: one validator that sits in the current set on one
transport key and in the next set on another holds two pairs, and each has
its own records.

**One record on the wire.** A record is 112 bytes. As a simple broadcast with
an empty certificate it is 236 bytes (source key, flags, date and a 64-byte
signature around it) and 272 bytes as an overlay message, before the
transport's own framing. 272 is that example, not a ceiling: the broadcast
has a certificate field, and a broadcast sent with a certificate is larger by
the certificate. A node passes a broadcast on to at most 5 neighbours, the
overlay's default.

**Records per pair.**

| Period | Records per pair |
| --- | --- |
| steady state, an hour | 6 |
| the first hour after a start, no change of sets | 8: at 10, 70 and 130 seconds after the sets were read, then every 600 |
| a pair that becomes eligible while the node runs | 1 more, once |
| a restart | the first hour again |

**What leaves the sending node**, at 272 bytes and 5 neighbours, on the
schedule:

| Node | Records an hour | Bytes an hour |
| --- | --- | --- |
| one pair | 6 | 6 × 5 × 272 = 8,160 |
| one validator, different transport keys in the current and the next set, both registered | 12 | 16,320 |
| one pair, first hour after a start | 8 | 10,880 |

**What every node of the overlay relays, if every sender keeps the
schedule.** Each record is passed on once, to at most 5 neighbours, by every
node whose overlay accepts the broadcast, whether or not it is a validator.
With every pair of the current and the next set sending on the schedule, the
number of distinct pairs decides:

| Distinct pairs | Estimated bytes an hour per node, steady | Estimated, first hour after all restart |
| --- | --- | --- |
| 21 (no next set, or the same pairs in both) | 21 × 6 × 5 × 272 = 171,360 | 228,480 |
| 42 (21 in each set, all different) | 42 × 6 × 5 × 272 = 342,720 | 456,960 |

342,720 bytes an hour is under 100 bytes a second. Extra records of newly
eligible pairs and restarts of single validators add to these by the first
table.

**What limits the relay.** The overlay forwards a simple broadcast to its
neighbours first and hands it to the application afterwards. Everything this
document says of the receive path comes after the forwarding: the rules, the
cache's 63 pairs and the 256 permits bound what a node keeps and queues, and
none of them bounds what it relays. A record the cache refuses, for an old
`issued_at`, for a pair that is no seat or for any other rule, has been
relayed all the same. What stands between an arriving broadcast and its
forwarding is the overlay's own, in this order:

| Check of the overlay | What it bounds |
| --- | --- |
| the broadcast's date within 20 seconds of the node's clock | how long a signed broadcast can be passed around: a copy older than that is not accepted again |
| duplicate: the broadcast's identity is its source, the hash of its payload and its flags; the overlay remembers the last 100 simple broadcasts and the identities of 1,000 delivered broadcasts of all kinds | the same payload of the same source is forwarded once by each node while it is remembered. A different payload, such as a record with another `issued_at`, is another broadcast |
| the source, up to a size. Allowed at once: a key the overlay's rules authorize, which for this overlay are the validators' transport keys, up to the size the rules give that key; and any other key that shows a certificate of an authorized key which has not expired, carries the trusted flag and whose signature verifies, up to the smaller of the certificate's size and the issuer's. A certificate the overlay has not checked before costs a signature check, and the overlay admits at most 60 certificates that pass it in 60 seconds per issuer (a failed check is not counted); past that the certificate counts for nothing at that moment. That is a limit on certificate checks and no limit on broadcasts. The application's check of the payload is invoked only for a source that is not allowed at once (no certificate, one of a key that is not authorized, one without the trusted flag) and such a broadcast is forwarded only if that check accepts it; it accepts no record | who can have a record relayed at all: the holders of the authorized keys and the holders of trusted certificates they signed. A validator's node holds such a certificate for its own overlay identity. Relayed is not kept: when a record is processed, its `validator_id` and its source must be the complete pair of one member of one of the three sets (rule 3), and a certificate changes neither |
| rate per source, in broadcasts and in bytes per window | nothing on this overlay: the limits exist in the overlay and are not configured for the shard overlays, so no source is slowed |
| the signature of the source over the identity and the date | that the source made this broadcast |
| the number of neighbours a broadcast is passed on to: at most 5 | the cost of one relayed broadcast at one node |

What is **not** bounded follows from the fourth row. A holder of an
authorized validator transport key, or of a trusted certificate one of them
signed, can sign as many distinct simple broadcasts as it likes, records or
anything else up to the size allowed to it, and every node that receives
one forwards it to up to 5 neighbours before any rule of this document is
applied. In the two usual cases, a broadcast signed with an authorized key
and sent without a certificate, and one admitted by its certificate, the
overlay's statistics of every node count it under that authorized key, the
source's own or the issuer's; and every node's
cache still holds at most one record for its seat; the traffic is not
limited by anything described here. This is the overlay's behaviour for
every broadcast of an authorized key and is not changed by the record.

**Questions to the overlay.** One question for one overlay's neighbour count
per attempt: one per round, and one more every 10 seconds only while the
overlay answers with an error or with no neighbour. While a question is not
answered, none is added: the node looks every 10 seconds and asks again only
after the earlier request has ended.

### Counters

Under the node's metric prefix, beside the counters of "What an operator
sees":

| Metric | Meaning |
| --- | --- |
| `build_record_sent_total{result="handed_over"}` | records handed to the masterchain shard for broadcasting, counted only while that shard exists and only for a count of the overlay that was current when the shard answered the question. Not broadcasts, not deliveries and not acknowledgements: the shard and the overlay may still drop the record, and neither reports back |
| `build_record_sent_total{result="no_eligible_pair"}` | rounds that were due while the node had no pair to report: one per 600 seconds on a node that is no validator |
| `build_record_sent_total{result="key_not_registered"}` | per round, the node's own seats left out because their transport key is not registered with the full node |
| `build_record_sent_total{result="overlay_not_ready"}` | attempts at which the masterchain shard or its overlay was absent or inactive, a question that got no neighbour count within 10 seconds, each recheck that found the request of such a question still open, and a count that came from an overlay the shard had replaced by then |
| `build_record_sent_total{result="no_neighbour"}` | attempts at which the overlay had no neighbour |
| `build_record_sent_total{result="clock_behind"}` | attempts at which the next `issued_at` would lead the node's clock by more than 5 seconds (last value 100 and clock 95 already count) |
| `build_record_sent_total{result="out_of_range"}` | attempts at which the record could not be encoded: the clock reads before second 1 or after 2^31-1 |
| `build_record_send_eligible_pairs` | pairs the node sends for now; 0 on a node that is no validator |

The series are fixed in number. No label carries a seat or a key: the node's
own seats are few, but a label per seat would add and drop series at every
rotation for nothing the gauge and the node's own cache do not show. No
metric repeats a field of a record: the `issued_at` of the node's records is
public with the records, and the same value on a metrics endpoint would tell
its reader which validator the endpoint belongs to, and would show attempts
that never left the node. Sending writes one log line, a warning, in the one
case described next.

A record that was handed over and then dropped is not seen by the sender and
stays counted as `handed_over`: the shard drops it if it has become
inactive, or if it replaced its overlay between answering with the count and
receiving the record; the overlay drops it if the node's membership
certificate or the key's authorization is missing or signing fails. The
counters cannot show this. The replaced overlay is the rare one of these: it
takes a change of the node's address or of an overlay parameter within the
two messages between the count and the record. The shard then writes the
warning "node build record not sent: the overlay it was made for has been
replaced", once per record. The round counts as sent and is not repeated for
it; the next round follows on schedule and asks the new overlay, 60 seconds
later among the first three rounds and 600 seconds later after them. No
counter is kept for this drop: it would be a series that stays at zero on
nearly every node, and the log line and the own seat's `issued_at` show it. `build_record_received_total{result="accept"}` rises with every
accepted record of every seat, so its rising says nothing about this node's
own records. The check is the one of "The node's own record": the own seat's
`issued_at` in the node's cache, read through the read interface.

## The read path

The cache is read through one lite-server query and one JSON-RPC method on
top of it. Both are read-only: nothing on this path writes to the cache, to a
counter or to disk.

**What the answer is.** One node's view, now. It is UNPROVEN: the query takes
no block and no parameter, the answer names no block and carries no proof,
and two nodes may answer differently at the same moment. The records in it
are self-reported (see "What a record is, and is not"). Nothing may act on
it; it is for people who watch an upgrade.

**What a reader can infer.** The answer carries no explicit identifier of
the node or of its run. It is not anonymous for that:

- `received_at` is this node's own receive time of each record. Two nodes
  receive the same record at different seconds, so answers of different
  nodes can be told apart, and answers of one node can be correlated.
- `cache_warm` turns true exactly 660 seconds after the node began to
  receive. A reader that polls across that moment dates the start of
  reception to its poll interval.
- A node that has just started holds few records, all received recently.

**Each answer is an independent snapshot.** Consecutive answers through a
gateway may come from different nodes, and nothing in an answer says so. A
comparison that needs one node must use a configuration with a single
backend.

### The lite-server query

`liteServer.getNodeBuildRecords = liteServer.NodeBuildRecords`, in
`tl/generate/scheme/lite_api.tl`. The lite-server hands it to the validator
manager, the manager asks the full node through its callback, and the full
node answers from the receiver it owns, on its own actor: the cache is read
where it is written and nothing is shared between threads. The code that
writes and reads the answer is `validator/nodeinfo/build-record-lite.{h,cpp}`.

| Field | Meaning |
| --- | --- |
| `mode` | bit 0: the validator sets are loaded, and `sets_seqno` is present; bit 1: `next` is present. No other bit is set |
| `zero_state_file_hash` | the network the node is on |
| `now` | the node's system clock at the reading, Unix seconds |
| `cache_warm` | whether the node has received for 660 seconds; see "Warm" below |
| `sets_seqno` | masterchain seqno of the key block the seats were last read from; 0 is the zero state |
| `left_out`, `unlisted` | the two counts of "The cache" |
| `current` | the seats of the current set, in the set's order |
| `next` | the seats of the next set; absent while it is not decided, present and empty when it is decided without members |

A seat is `mode` (bit 0: a record is held), `validator_id`, `weight` (the 64
bits of the unsigned weight) and, when held, the record: `client`, `commit`
(the 20 bytes followed by 12 zero bytes), `supported_version`, `issued_at`
and `received_at`. The transport identity of a seat is not in the answer.

The answer carries no state of a seat. The reader computes it from the
record's `issued_at` and the answer's `now` by the rule of "State of a seat",
so that one rule and one instant decide every seat of both sets.

An answer is in one of three states:

1. **Sets not loaded** (`mode` bit 0 clear): no seat, both counts zero,
   `cache_warm` false, `mode` 0.
2. **Sets loaded, not warm**: the seats are listed, `cache_warm` is false.
3. **Warm**: the same with `cache_warm` true.

A reader refuses an answer without loaded sets that lists a seat, states a
count or a next set or says it is warm. It also refuses more than 63 seats
in one set, a record field outside the range a record is accepted with, a
`received_at` outside `issued_at` − 60 … `issued_at` + 60 (a record is
stored only when the receiver's clock is that close to its issue time, and
both values are kept as they were), and bytes left over. The largest answer
is 12168 bytes: the fixed fields and 63 seats with records in each of the
two sets.

#### Warm

The node is warm once it has received for 660 seconds without a break: the
600 seconds in which every validator sends once, and a margin. It receives
while its validator sets are loaded into the receiver and the public overlay
of the masterchain shard is confirmed; the 660 seconds begin at the later of
the two.

The overlay is confirmed when the overlay manager has answered for it after
it was created and given the receive rules that name the validators'
transport keys. The masterchain shard sends the overlay manager the creation
of the overlay, then the rules (with the creation, or as an update after
it), then one question about that overlay, in this order; the overlay
manager takes the shard's messages in the order they were sent, answers an
error for an overlay it does not run, and otherwise passes the question to
the overlay behind the rules it passed before. An answer without an error
therefore says that the overlay was registered and had the rules. The
question is the read of the overlay's neighbour count; the count itself is
not looked at, and neither a first neighbour nor any traffic is waited for.
That the shard's actor exists, or that it set out to create the overlay,
confirms nothing.

Each overlay the shard creates has a generation, and the shard tells the
full node of a new generation before it asks about it. When the shard
deletes its overlay and creates it again -- on a new transport address of
the node, on a change of the overlay's broadcast parameters, on the node's
first seat gained or last seat lost (below) -- or goes
away, what was confirmed is void at once: the node is not warm, and the 660
seconds begin anew when the new overlay is confirmed. An answer for an
older generation that arrives late is refused.

A key block that rotates the validator sets, on a node whose own role does
not change with it, replaces the rules of the overlay that exists and loads
new sets into the receiver; it interrupts nothing and does not begin the
time anew.

A key block that changes the node's own role does. The masterchain shard
keeps one status: whether the node holds a transport key of one of the three
sets, which it is told with the keys at every key block and whenever the
node is given or loses such a key. When that status changes while the
overlay's block-broadcast parameter is on, as it is on a running node from
its first masterchain block, the shard deletes its overlay and creates it
again, like on a change of address. The status is what the shard looks at,
not the option the new overlay ends up with: a node that relays public
broadcasts creates its overlay as an original sender either way, and its
overlay is created again all the same.

- **A newly elected validator reads not warm for about 11 minutes.** The
  time does not start at the election itself. The key block that puts its first seat into the next set (or,
  if the node is given the key later, the moment it is given it) gives it a
  new overlay, and `cache_warm` turns true 660 seconds after that overlay
  is confirmed. The records it held stay; the new overlay starts without
  neighbours, so its own first record waits for one.
- **A validator that loses its last seat** reads not warm for the same 11
  minutes, from the key block after which none of its keys is in the
  previous, the current or the next set.
- A validator that keeps a seat through a key block, in whichever of the
  sets, keeps its overlay and its time.

A node whose path for receiving on the masterchain's public overlay is never
confirmed never reports warm. A full node that takes its blocks from an
external master through a client installs no receive rules and asks for no
confirmation: once its sets are loaded it lists the seats and `cache_warm`
stays false for as long as it runs. This says what the node can receive and
nothing of how it synchronizes; such a node may still create the overlay,
for example when its address changes.

The time is measured on the monotonic clock, so setting the system clock
forward or back changes nothing. While the node is not warm, a seat without
a record reads "not known yet". Warm is no proof that every record arrived,
and not warm does not mean that any is missing.

The metric `build_record_cache_warm` is older than this rule and has another
meaning: it is 1 once the validator sets are loaded.

A node that is not in sync refuses the query as it refuses the others,
unless its operator lets it serve while out of sync. The manager lets at
most 16 of these queries be with the full node at a time and refuses the
rest with a "not ready" error. The 16 are shared by every client of the
lite-server, the JSON-RPC server among them, in the order they arrive: no
share is kept for anyone, so one kind of client can leave none for another. A node of a build without the query fails it
as an unknown query.

### The JSON-RPC method

`getValidatorNodeInfos`, specified field by field in `doc/openapi.yaml`. It
sends the one query, reads the answer strictly and renders it: the seats of
each set with their state and record, and for each set apart the summary of
"Summary of a set". It adds nothing of its own: no share, no threshold, no
verdict, and no figure over both sets.

- Until the sets are loaded, `key_block_seqno` and both sets are null. Once
  they are, the seats are listed whether or not `cache_warm` is true. An
  empty cache gives every seat `none` and lists no version and no build.
- `none` is not "old build"; it is "this node holds no record for the seat
  now". While `cache_warm` is false it reads "not known yet".
- `cache_warm` is the rule of "Warm" above and nothing more.
- `incomplete` true, with `left_out` and `unlisted`, says the lists are
  short of the sets. With members left out or unlisted, the node's
  `unknown_member_pair` counter includes their records.
- Behind a gateway the answer is the view of the node the gateway asked for
  that one call; see "Each answer is an independent snapshot" above.
- A failure is an error and never an empty result: a node that cannot be
  reached, is not in sync or is at its bound answers a retryable error; a
  node without the query, a malformed answer, a set above the protocol's
  validator-set ceiling and a sum that does not fit each answer an error
  that is not retryable.

The server sends at most 16 of these queries that are not yet answered and
serves at most 16 requests of the method at a time; a request past either
bound is refused at once. A call has a deadline 20 seconds after the server
takes up the method. It is checked when the query is to be sent and when the
answer is handled, and an alarm answers the call when it passes; it is not a
bound on the whole exchange, which also includes the time before the method
is taken up and the sending of the response. A query the call leaves behind
keeps its slot until the path to the node is done with it. Nothing is kept
between calls.

The method is part of the versioned method set: `rpc_api` of `getVersion` is
2 on a server that offers it.

Vectors for the method are in `test/json-rpc/vectors/validator-node-infos`.

## Bounds

| State | Bound | When full |
| --- | --- | --- |
| held records | at most one per admitted seat, at most 63 | a record for a pair that is not a seat is refused |
| admitted seats | 63 distinct pairs across the three lists | further pairs are left out and counted |
| work per payload | a fixed-size parse and a scan of at most 3 × 63 members | — |
| records on their way from the overlay's callback to the cache | 256, each of one fixed size | one more is dropped in the callback, before it is queued, and counted |
| counters | 17 results and 6 gauges, whatever is received; 7 results and 1 gauge of sending | — |
| readings asked of the full node through the lite-server query | 16 at a time across all clients, each answer at most 12168 bytes | one more is refused with an error |
| records sent | one per eligible pair and attempt; the pairs are a subset of the admitted seats | — |
| pairs waiting for their extra record | each eligible pair at most once, so at most the admitted seats | — |
| requests of the sender to the overlay manager for the neighbour count | one in existence at a time, until it completes or is destroyed; its answer is waited for 10 seconds | no further request is made; a late answer is refused |
| requests to the overlay manager that confirm the masterchain overlay | one for each overlay the shard creates, with no timeout; one that fails is made again when the sets are next read | an answer for an overlay that has been replaced is refused |

For one received record signed by an Ed25519 key the node does, at worst:
one comparison of the length and of the 4-byte constructor, one copy of 112
bytes and one SHA-256 over 36 bytes for the sender's identity, these on the
overlay's thread; then a scan of the three lists (at most 189 comparisons of
two 32-byte values), one lookup and one insertion in a map of at most 63
entries, and two messages between actors. A record signed by a key of
another type costs less: it is refused before any hashing and before the
lists are read. A record that finds no permit costs the comparison and one
counter: nothing is copied, hashed or queued for it. The node verifies no signature of its own; the one verification is
the overlay's, which every broadcast gets, and so is the forwarding to
neighbours, which happens before the delivery and does not depend on any of
this. A refused record allocates nothing that outlives its handling.

No input from the network can add a key: a payload is stored only under a pair
the chain's validator sets already list.

## Vectors

`test/nodeinfo/vectors/record` holds the encoding cases, one positive and one
negative case for every rule with its boundaries, and cache scenarios for a
transport key shared across sets, a handover from one set to the next, a late
record, a cold start, a seat that continues, the 1800-second boundary, the
summary and a set too large for the cache. Its README describes the files.
