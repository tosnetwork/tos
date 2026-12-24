# Standalone wallet services

Build the services from the same checkout as the node:

```sh
cmake --build build --target tos-rpc tos-wallet-index tos-wallet-index-snapshot validator-engine
```

The deployment has three independent processes. A validator or a non-validating
full node owns the canonical chain database and serves the binary liteserver
protocol. `tos-wallet-index` reads that database and owns a separate RocksDB index.
`tos-rpc` owns the public wallet HTTP endpoint. No index queue, index WAL sync or
index get-method execution runs on a validator's block-application path.

## Start

```sh
build/services/tos-wallet-index \
  --source-db /srv/tos-node/db \
  --data-dir /srv/tos-wallet-index \
  --listen 127.0.0.1:8081

build/services/tos-rpc \
  --global-config /etc/tos/liteservers.json \
  --index-address 127.0.0.1:8081 \
  --submission-address 127.0.0.1:8082 \
  --listen 127.0.0.1:8080
```

The submission backend is the same-version node's private operator RPC, configured
with `--json-rpc-address 127.0.0.1:8082 --json-rpc-trust-proxy-headers`.
Use a non-validating full-node replica for this endpoint when possible. The public
RPC forwards only write methods there; chain reads continue through liteservers.
A write-enabled `tos-rpc` requires `--submission-address`; use `--readonly` when no
submission backend is configured. The backend must belong to the same network as
the liteservers and index. These internal endpoints must not be public proxy routes.

Use a full-node replica for the source when possible, so read I/O does not compete
with consensus. Mount the source database read-only in the index process's mount
namespace/container. Its own data directory must be writable and must not overlap
with the source. The secondary reader follows the running primary without taking
its RocksDB writer lock. It uses no validator key and does not modify node state.
Use the same software version and database layout for the reader and source.

The liteserver configuration uses the usual global-config JSON format with between
1 and 16 `liteservers`. These are **trusted** backends: authentication of their
ADNL keys does not independently verify every RPC answer against chain proofs.
Configure the same network as the index source. The two services are separate
connections; operators are responsible for matching their networks.

Put a TLS reverse proxy in front of `tos-rpc`. Write-enabled HTTP binds must be
loopback; `--readonly` permits a non-loopback bind. Optional `--api-key-file`,
`--cors-origin`, `--trust-proxy-headers` and repeatable `--trusted-proxy` retain the
existing HTTP controls. `--request-timeout` bounds backend waits (default inherited
from the RPC server, configurable 1–300 seconds). The internal index endpoint is
loopback-only and serves only `getAccountTokens`, `getAccountNfts`,
`getAccountEvents` and `getAccountEvent`; keep it out of public proxy routes.
Omitting `--index-address` makes the aggregate methods report index disabled.

The frontend resolves the client IP using its trusted-proxy policy, then replaces
forwarded identity with that validated IP on each internal HTTP hop. The index
listener trusts loopback proxy headers. The submission backend must also enable
proxy attribution: a reserved `_tos_relay_source` assertion is overwritten by the
frontend and checked against the backend's resolved source before submission.
A mismatched or disabled backend proxy policy returns an RPC error. The backend
retains its per-client mempool submission limits; the shared liteserver connection
is never used for writes. Keep loopback listeners accessible only to trusted local
processes, and use the same service/node release for this assertion protocol.
If using a TLS reverse proxy, enable `--trust-proxy-headers` on `tos-rpc` and ensure
the proxy replaces client-supplied identity headers.

`getConsensusBlock`, `getMasterchainBlockSignatures`, and `getNodeConsensusStatus`
require a local validator manager and are not served by `tos-rpc`. They return
method-not-found and are omitted from its `/api-info` listing.

`getVersion` on `tos-rpc` describes the `tos-rpc` process itself: its own build,
with `"role": "gateway"`. It says nothing about the node the service reads from;
ask that node's own JSON-RPC listener, which answers with `"role": "node"`.

## Replay, retention and restarts

A fresh index starts at masterchain block 1 when the source holds it, and is
otherwise built from the retention window's blocks (see *Building a fresh index
from the window* below). Replay follows the source shard-client
cursor, which represents applied masterchain and referenced shard data. Every
interval walks full shard block identities, including split/merge predecessors,
and processes parents before children. It verifies block root hashes and refuses
a different chain anchor or a discontinuous masterchain sequence.

For a full replay from block 1, keep the complete block archive on the source,
including through bootstrap, recovery and a full rebuild. A restored index
snapshot instead needs its committed checkpoint and every following block, as
described below. The default seven-day archive retention
is insufficient for rebuilding an older chain: configure `--archive-ttl` to cover
the chain's full age and the planned rebuild/outage period, and monitor available
disk space. An index process cannot hold back another process's archive pruning.
Missing or pruned blocks pause replay at its durable cursor; they never cause a
skip. Restore the archive before restarting replay. Historical shard *states*
are not required: pending token candidates use current shard states.

An archive reader can discover a package just before the source prunes it. If
its lazy index open then fails, queries return `notready` and the slice remains
closed; a secondary's next catch-up retires the deleted package. If the global
archive index cannot be opened at startup, queries also report `notready`, with
a new open attempt on later queries, so restoring the source index does not
require restarting the reader. These refusals do not recreate source indexes
or repair package files.
Warnings for these failures are limited to one per minute for each slice and for
the global index.
The owning node still treats an index it cannot open as a fatal local fault.

### Preparing the source node

A node that joins the network the default way starts at the newest persistent
state, so its database never contains masterchain block 1, and validators no
longer serve the oldest archive packages to a node that asks for them. A fresh
index on such a node is built from the window's blocks the node holds, which
covers the retention window (or less, from the oldest block the node holds, as
the verified horizon). A full replay from block 1 needs a source prepared as
below.

#### Building a fresh index from the window

At startup a fresh index is held quarantined: it answers no index query and is
not ready until the source has applied a masterchain block and shown whether it
holds block 1. If it does, the index replays from block 1. If not, it is built:

1. The build binds to the source's applied tip `H`, its full identity and its
   shard state roots, and records the build, quarantined, before any row. A
   build whose `H` or state roots the source no longer has is replaced: the
   replacement is computed first, then swapped in with every built row cleared,
   in one batch.
2. Interval by interval from the window base up to `H`, each masterchain block
   linked to the one below it, every basechain transaction's history and age
   rows are written as replay writes them, rows the base already referenced
   left out. An account keeps its newest 10,000 rows per interval, then
   replay's per-account trim applies. One interval holds at most 64 MiB, each
   row charged its transaction's cells; a larger interval stops the build.
3. One batch then publishes the replay checkpoint, with block 1's identity read
   from `H`'s masterchain state (the state `H`'s block names; anything else
   stops the service), the window base with its block's record, and the
   verification and block-pass records, as **partial**. Ownership is then
   derived at `H` as for an untrusted import (below), and the index becomes
   full.

A restart resumes the build from its last interval, or the ownership
derivation after the publication; the index is served only once full. A gap in
the window, a block not linked to the one below it, or an index directory that
holds data but no build record stops the service with status 1.

To prepare a source for a full replay:

1. Obtain archive packages from masterchain block 0 up to some later block: a
   copy of another node's `<db>/archive/packages/` tree (`arch*/archive.*.pack`
   and `key*/`), with a SHA-256 manifest from its operator. Verify every file
   against the manifest, for example `sha256sum -c packages.SHA256SUMS`.
2. Create a **fresh** node database and place the packages under `<db>/import/`,
   keeping their directory layout. The node imports every `archive.*.pack` it
   finds there at startup. Packages are checked block by block from the zero
   state as they are applied, so a damaged or foreign package stops the import
   and is not accepted.
3. Start the node with `--skip-key-sync`, so it starts from the zero state in
   the global configuration instead of the newest persistent state. Set
   `--archive-ttl` to cover the chain's age and the planned rebuild time. The
   network supplies the blocks after the last imported package.
4. Start the index against this database. It records its first checkpoint once
   block 1 has been applied. Check progress with `GET /readyz` (below).

An existing node that joined at a persistent state cannot be converted in place:
its database starts after block 1. Prepare a second node as above, or restore a
trusted index snapshot whose checkpoint is retained by that node.

Index entries and a per-block replay receipt commit in one WAL-synced batch.
After all blocks in an interval are committed, another atomic batch advances the
masterchain cursor and removes that interval's receipts. SIGKILL between these
steps causes bounded replay; committed receipts prevent duplicate effects.
SIGTERM stops the replay thread and closes its database before process teardown.
Neither shutdown method permanently marks the new index as needing a rebuild.

`GET /readyz` on the index service reports its replay cursor, observed source tip
and whether block replay has caught up (HTTP 200/503). Readiness expires if the
source has not been checked successfully for five seconds. The fields are:

- `masterchain_seqno`: the durable replay cursor. It is read from the index
  before the service listens, so the first answer after a restart already shows
  the cursor replay resumes from. It is `null` only for an index that has never
  recorded a checkpoint (a fresh directory), and `initialized` is then `false`.
- `source_seqno`: the source tip, `null` until the source has been read once.
- `caught_up`: whether replay has reached the observed tip. Readiness expires
  five seconds after the tip was *asked for*, not after the replay that
  followed finished, so a slow walk or a source that stops answering never
  makes an old observation look fresh.
- `replay_ceiling`: the `--replay-ceiling` value, `null` without one.
- `settled`: replay has reached its limit (the tip, or the ceiling below it)
  and the last token-candidate pass had nothing left to do.
- `replay_stats` (readiness only): cumulative counters since the process
  started: `mc_blocks`, `shard_blocks`, `source_requests` (every source read
  issued, by the replay or the prefetch thread), `source_wait_ms` (time the
  replay thread waited for source results), of which `prefetch_wait_ms` (waits
  for blocks read ahead), `source_completed` and `source_service_ms` (reads
  completed and their summed time from issue to completion),
  `source_outstanding_high_water` and `prefetch_bytes_high_water` (the most
  reads outstanding at once and the most read-ahead bytes held), `catch_ups`
  and `catch_up_ms` (observing the source tip), `walk_ms` (indexing shard
  blocks, including their write batches), `commits` and `commit_ms`
  (checkpoint advances), `drains` and `drain_ms` (token-candidate passes),
  `archive_slice_opens` and `archive_slice_closes` (source archive slice
  databases opened and closed), and `open_fds` (descriptors held, sampled once
  a second). The service also logs the change of these counters every 60
  seconds (`replay stats over 60s: ...`). A count of slice opens close to the
  count of source requests means the source archive slices are being reopened
  for each read.

`--replay-ceiling <seqno>` stops replay at that masterchain block, for
measurement and for comparing two replays of the same source. The index never
reports `caught_up` while it stops short of the source tip. A ceiling below the
index's durable cursor is refused (`durable index progress is past the replay
ceiling`): replay cannot go back, so such a run would never settle. To compare two
replays, stop both once `settled` is true at the same ceiling, then print each
index with `tos-wallet-index-dump --index-dir <data-dir>/index` (read-only; one
line per key and the digest of all of them) and compare the output. To compare
indexes that were not replayed the same way, use the canonical dump below.

`index_state.replay` in token and NFT responses carries the same fields except
`replay_stats`. Token and NFT responses
retain `index_state` and add `index_state.replay`. Pending, parked, lost or
unfinished candidates still make `index_state.complete` false independently of
block catch-up. Ownership discovery covers accounts nominated by transactions;
custom genesis token/NFT contracts that never transact are outside that coverage.
Event retention is bounded per account (10,000 events) and by a window of
masterchain blocks. The window base advances toward the last masterchain block
generated more than seven days before the newest replayed one. Events whose
shard block that base or an earlier masterchain block referenced are pruned. In each shard
that is every transaction at or below the end lt of the shard tip the base
names, so an importer can check a history window against the chain. The base
moves only forward, with the replay checkpoint. The ordinary time scan stops
at a masterchain block the source does not hold and logs
`window base stalled at <seqno>`.

A **full** index can resume retention across that gap, including after a
trusted restore whose base precedes the recipient's retained archive. A bounded
search makes at most 32 additional checked-block probes per replayed interval
for a held, applied block strictly older than the seven-day cutoff and below
the new checkpoint. Its full identity must also be an ancestor recorded in
the latest observed applied head's masterchain state, with that state bound
to the head's checked block. Only then are the new base, its exact shard-tip
record and the checkpoint committed together; the log reports
`window base resumes at authenticated retained block <seqno>`. Until a held
block is old enough, the imported history is retained. Missing probes may
retain extra history, and unavailable or mismatching proof never authorizes
pruning. Quarantined and partial indexes do not use this fallback: their
window stays bound to the verification in progress.

Schema version 4 keys the age index by that masterchain reference; an index of
an earlier version is reset on open.

The base is stored with its block's record: the masterchain block's full
identity and the basechain shard tips it names, read from this node's own
checked block and written in the same batch as the base, whenever replay, the
verification of an import or a build moves it. Replay does not move the base to
a block whose bytes the source does not hold (it logs `window base held at
<seqno>`); a block that does not decode is an error. History reads (the list,
every page of it, and single events) are served from one view of the index:
only rows above the bound the record sets for the account's shard, and only
each account's newest 10,000 such rows, so rows the pruner has not reached yet
are never served. A nonzero base without a valid record (an index written
before records existed) has its record read from the node's block at startup;
until it has one, history reads fail with `account history unavailable` and
`/readyz` is not ready. Finding an account's newest 10,000 rows reads up to
10,001 keys for an account at the cap.

To compare indexes built different ways, `tos-wallet-index-dump --canonical
--index-dir <data-dir>/index --head <seqno>` prints what the index serves over
its window: the schema, the checkpoint and the window base with their full
identities, each account's served history, the current token entries and the
NFT entries without their verdict lts, then `sha256=` over all of it, and
`anchor_verified=` outside the digest. `--head` must be the checkpoint's seqno.
`--window-base-from <other index>` takes the window from another stopped index
at the same checkpoint and may only narrow it. A nonzero base without its
record is refused.

## Migrate or rebuild

1. Keep the old `<node-db>/wc0-index` for rollback; the new node ignores it.
2. Start the index with a **fresh** service data directory and the retained archive.
   A legacy embedded index has no replay checkpoint and cannot be resumed safely.
3. Start `tos-rpc` with the liteserver and index addresses. Wait for replay to catch
   up and inspect token completeness before moving the wallet proxy endpoint.
4. Keep operator RPC on validator loopback. A previous public validator RPC bind
   now fails startup explicitly; move that bind to `tos-rpc`.

For a rebuild, stop the index service and select a new data directory. The source
node and public RPC can keep running. Do not delete or overwrite the node database.
The new index replays history; it does not merely erase the old warning. For a
recent trusted index checkpoint, the snapshot procedure below replaces the full
historical replay with transfer and replay of the remaining tail.

### Bootstrap or recover from an index snapshot

`tos-wallet-index-snapshot` transfers the standalone index's logical records,
including its schema, full masterchain anchor/checkpoint identities, replay
receipts, pending work and completeness flags. It copies no node database,
validator key, signing history or secondary-reader files. Use the same software
release on donor and recipient; a different index schema is refused without
resetting or migrating the donor.

This is a **trusted index publisher** procedure. Obtain the SHA-256 digest from
an authenticated operator channel independently of the file. The digest binds
the exact bytes you approved; it does not prove that the publisher indexed
historical ownership/events correctly. The resumed service separately checks
that the complete checkpoint block identity is applied on its source chain.
It then verifies every subsequent interval through the usual replay path.

1. On a healthy donor, wait for `/readyz` to report `caught_up: true` and inspect
   token completeness. Stop the index service cleanly. The node can keep running.
   Export while the index is stopped:

   ```sh
   build/services/tos-wallet-index-snapshot --action create \
     --index-dir /srv/tos-wallet-index/index \
     --snapshot /srv/snapshots/wallet-index.snapshot
   ```

   The output file must not exist; its parent directory must exist. Export takes
   the RocksDB owner lock and fails if the index service is still running. It
   reports `sha256`, byte/record counts, and the full `anchor` and `checkpoint`.
   Publish that receipt with the file and retain the donor/source release ID.
   Restart the donor after export. Export does not clear known incompleteness;
   a donor needing a rebuild is unsuitable as a recovery source.

2. Prepare a source node on the recipient that retains the reported checkpoint
   **and every masterchain/shard block after it**. A node joined at a persistent
   state is sufficient only if that state is at or before the checkpoint and
   the checkpoint is actually applied/available locally. A later init block
   does not supply missing earlier history. Use a newer matching snapshot or
   restore the missing archive if necessary. Keep archive retention longer than
   the maximum snapshot age, transfer time, replay time and planned outage.

   The recipient need not retain the trusted snapshot's older window base to
   resume replay. It keeps that history until an expired retained block can
   authenticate a newer base, as described under *Replay, retention and
   restarts*. Joining at a later persistent state therefore does not itself
   discard history that is still inside the retention window.

3. Transfer the file, obtain the trusted digest, and verify it. Verification is
   read-only and does not open an index database:

   ```sh
   build/services/tos-wallet-index-snapshot --action verify \
     --snapshot /srv/snapshots/wallet-index.snapshot \
     --sha256 TRUSTED_SHA256_HEX
   ```

4. Create a new service data directory, keeping any previous index for rollback,
   and restore into its **absent** `index` subdirectory:

   ```sh
   mkdir /srv/tos-wallet-index-new
   build/services/tos-wallet-index-snapshot --action restore \
     --snapshot /srv/snapshots/wallet-index.snapshot \
     --sha256 TRUSTED_SHA256_HEX \
     --index-dir /srv/tos-wallet-index-new/index
   ```

   The parent must have at least three times the snapshot size plus 128 MiB
   free, in addition to the already stored input, for staging and compaction.
   This is a conservative admission check, not a reservation against other
   processes; disk errors still fail the import. Existing files, directories
   and symlinks at the destination are never replaced. Restore verifies the
   file before opening a database, hashes its bytes again while importing
   through the same descriptor, syncs the completed database, then publishes
   it with one atomic no-replace rename on Linux/macOS. It performs no network
   lookup and does not claim that the index is ready.

5. Start `tos-wallet-index` with the new `--data-dir` and the prepared source.
   The first `/readyz` reports the imported durable cursor. Readiness stays
   false until the source checkpoint identity is checked, the tail is replayed,
   and a fresh tip observation confirms catch-up. A missing checkpoint pauses
   replay; a different root/file hash or an unapplied checkpoint is refused.
   A fresh index is built from the window when the source lacks block 1
   (above); a full replay still requires it.
   Inspect token completeness before switching the public RPC backend.

#### From an untrusted publisher

A snapshot whose publisher you do not trust is imported without a digest and
checked against the recipient node's own chain instead:

```sh
build/services/tos-wallet-index-snapshot --action import-untrusted \
  --snapshot /srv/snapshots/wallet-index.snapshot \
  --index-dir /srv/tos-wallet-index-new/index
```

The import keeps only the schema, the replay checkpoint and the account
history rows; every ownership, queue and progress record is dropped, and the
index is left **quarantined**. `tos-wallet-index` then verifies it before it
serves anything. While it does, `/readyz` answers 503 with
`"verification":"quarantined"` and every index query is refused.

1. **Checkpoint.** The checkpoint must be a masterchain block the node holds and
   has applied, with the same root and file hash. A different identity is
   refused; a checkpoint below the node's oldest block is refused as a snapshot
   older than this node's history; one the node has not reached yet waits.
   The checkpoint's anchor (masterchain block 1) is checked against the node's
   own block 1 when the node holds it, and a different one is refused. A node
   that joined later cannot check it: the anchor is then untrusted metadata,
   and every snapshot receipt prints it as `anchor=<id> (unverified)`, as it
   does for any imported index not yet verified, a re-export or a restore of
   one included.
2. **Window.** The service walks the node's masterchain blocks down from the
   checkpoint, each readable and linked to the one above it (the previous block
   its checked bytes name, which the node's handle must record too), to the retention
   window's base, or to the first block the node does not hold. That block is
   the **verified horizon**. Each history row is given the masterchain block
   that first referenced it, from those blocks' shard tips; rows the horizon
   already referenced are dropped, and a row no block up to the checkpoint
   references refuses the snapshot. The walk keeps at most 256 MiB of shard
   tips; a longer window is not verified.
3. **Replay** from the checkpoint to the node's tip, as for any restored index.
4. **Head check.** Every account's rows above its window bound are checked
   against the tip's state: the newest row is the account's last transaction
   and each row is hash-linked to the one before it, down to the window. A
   changed, omitted, injected or mislabelled row, or in-window history left
   out entirely, refuses the snapshot and names the account. An account created
   inside the window, or absent from the tip's state, cannot be proven complete
   from the state and is marked for a pass over the window's blocks.

The result is **partial**, never full: the marked accounts, and token and NFT
ownership, which is not yet derived from the verified state, are still owed.
The service then holds replay, its token drain and its pruning at that head
and checks the window's own blocks against the index (`/readyz` reports the
step in `verification_phase` and stays 503 throughout):

5. **Authenticate** the masterchain blocks from the head down to the window
   base, each the one its successor's checked bytes name.
6. **Collect**, interval by interval, every transaction of the accounts the
   head state cannot vouch for (absent from it, or marked), each shard block's
   bytes checked against its file and root hash.
7. **Compare** per account: the newest 10,000 rows above the account's bound
   must equal the collected ones in logical time, hash and number. Equal
   clears the mark; a missing, extra or changed row, or an account the blocks
   hold but the snapshot left out entirely, refuses the snapshot and names the
   account. A gap in the window or a block that is not the one the head names
   stops the service (status 1); it is never skipped.

Each step's progress is recorded with the head, its state roots and the window
base, so a restart resumes it, and a different head, state or base starts it
again from nothing. While partial the index is not served by default; the
service keeps verifying. Only a refused index makes it exit (status 2).
`--allow-partial-verification` serves a partial index with every history
answer flagged `"history_verified":false`: an account absent from the checked
state may have had its history omitted and gain new history later, so no
answer is vouched for until the index is fully verified. A missing event is
answered with error -32004 carrying `"history_verified":false` in
`error.data`. Token and NFT answers carry `"ownership_complete":false` in
`index_state`. `/readyz` reports `verification` and `verified_horizon` (its
masterchain seqno, generation time and the number of marked accounts). A
refused index stays refused; import another snapshot into a fresh directory.
After the block pass replay stays held while ownership is derived at the head:

8. **Derive** the token and NFT ownership of every account with code in the
   head's states, with the same getters replay runs, a master or collection
   in another shard read at the same head. Verdicts carry the end lt of the
   account's shard state. An account without code is skipped. A valid active
   account whose optional data cell is absent still runs its getters with
   the VM's normal empty-data semantics; absence alone does not park it.
   Invalid getter return types produce a definitive negative ownership
   verdict, including invalid master or collection resolver results, rather
   than aborting the service. An account whose state does not decode, or a
   check that reaches no verdict, is parked, never skipped. Virtualization
   failures remain indeterminate and are retried.
9. **Reconcile** every recorded token wallet and NFT owner whose account is
   absent from the head, or holds no code there: its record is removed.
10. **Drain** the token work still owed (queued and parked candidates, and
    unfinished blocks) against the head's states only, never a newer one,
    and without recovering any block's history.

Only when none is owed, nothing is marked unverified, and the index records
no gap or unfinished block, does it become **full**, in one batch. Candidate
losses the derivation superseded are cleared then, and their counts are
logged. A parked candidate that never resolves keeps the index partial and
held, which `/readyz` reports. A full index is served without flags and
replay resumes from the head.

A source or database failure during verification is retried, 5 s after the
first and doubling to at most 5 minutes; `/readyz` stays 503 and reports
`verification_retry` with the attempts, since when they fail (Unix time) and
the last error, and the log repeats the same failure at most every 5 minutes.
A failure retrying cannot clear (a capacity bound, malformed data, or the
node's own blocks not linking) stops the service with status 1.

A trusted restore transfers the snapshot bytes and replays the blocks since
its checkpoint. An **untrusted import** also checks the retained window's
masterchain and shard blocks, compares the history that the head state cannot
prove, and scans the head's account states to derive ownership through its
getters. A recent checkpoint shortens tail replay but does not remove this
window and ownership work. Regularly publish recent snapshots to bound the
tail by their maximum age. Transfer/import time depends on the index size
and host I/O; verification additionally depends on window traffic, account
population and getter work. The tail can catch up only when replay throughput
exceeds ongoing chain growth. This procedure makes no fixed wall-clock or
production-throughput promise.

Before publication, errors and SIGTERM remove staging and leave the destination
absent. SIGKILL/power loss can leave a private `.wallet-index-import-*` sibling
directory or temporary export file; it is never selected automatically. Remove
that orphan after confirming no import/export is running and retry with the
original trusted file. After publication, a failure to sync the parent is
reported explicitly as **installed/published, durability unconfirmed**; inspect
and verify that destination before retrying. A second restore always refuses
an existing destination.

#### Transfer format and resource bounds

The format is `TOSIDX01`, a four-byte big-endian index schema version, then
strictly increasing unique records, each with big-endian four-byte key/value
lengths followed by the bytes. An all-zero length pair terminates the stream;
truncation, trailing bytes, duplicate/out-of-order keys and absent or malformed
schema/checkpoint metadata are refused. SHA-256 covers the entire file.

The transfer envelope permits keys through 1 KiB (current index keys are at most
81 bytes) and individual values through 64 MiB. This is an explicit transfer
limit, not a new consensus or database-record limit: for scale, a million
34-byte pending-candidate entries plus their header fit under it. Export and
import both refuse a larger record; the full-replay recovery path remains
available. Verification uses a 64 KiB chunk buffer plus bounded metadata.
Import holds one value at a time and a write batch of at most 1 MiB of ordinary
records or one maximum-size record; RocksDB may copy that batch and has a
16 MiB write-buffer setting with no block cache. The table-cache eviction target
is 128 open files; iterators and non-table files can hold additional descriptors,
so it is not a hard process FD ceiling. Consequently the 64 MiB value
limit is not a 64 MiB RSS claim. Record count never accumulates in memory, and
each scan is limited to the file size captured before it starts. Cancellation
is checked at most every 64 KiB of file I/O and before publication; a current
RocksDB write/flush must return before cancellation can finish. All database
handles, batches and file descriptors are scoped to the offline command.

## Limits and failure handling

The RPC transport admits at most 128 outstanding liteserver queries (each request
at most 4 MiB), 16 index HTTP queries and 16 submission HTTP queries, each with a
4 MiB request ceiling. These are separate aggregate concurrency budgets, not
per-client rate buckets. Each HTTP response is bounded by the
HTTP parser and an additional 16 MiB accumulation ceiling; timeout or disconnect
releases the request actor and its connection. Writes are not retried by the RPC
adapter. Saturation/backend failure returns an RPC error; it does not fall back
to an embedded validator index.

Replay reads ahead of its cursor: a prefetch thread reads up to 8 masterchain
intervals past the checkpoint, never past the observed tip, while the replay
thread walks and commits them in order. Only the replay thread changes the
index, the checkpoint or the reported cursor, and it repeats every application,
ancestry and root-hash check on what was read ahead. At most 8 source reads are
outstanding at once (queued, running, or completed and not yet walked), one of
them always kept for the replay thread's own reads. Read-ahead memory is
bounded twice over:

- *By count.* Read-ahead keeps blocks as serialized bytes only. Each
  read-ahead block read reserves 4 MiB (the largest block the read-ahead
  takes) plus 4 KiB before it is issued, and once it completes keeps exactly
  its serialized size plus 4 KiB, in a buffer holding only that block. No
  completion can grow a charge. Cells are decoded by the thread that uses a
  block: the replay thread decodes each shard block when it takes it, one at a
  time as before, and the prefetch thread decodes one masterchain block at a
  time to read its shard heads, keeping only the heads. Every handle a
  read-ahead interval keeps is charged 1 KiB. With 7 read-ahead places and 8
  intervals of at most 4096 shard blocks, that is at most
  7 x (4 MiB + 4 KiB) + 8 x 4097 KiB, about 60 MiB, of which the block bytes
  are at most min(7, 15) worst-case reservations (15 fit in 64 MiB).
- *By budget.* The charges above are also held to 64 MiB: a read waits until
  its reservation fits, except the read the replay thread needs next, which is
  admitted when nothing else is read ahead.

Besides these, at most two blocks are decoded at once: the shard block the
replay thread is walking and the masterchain block the prefetch thread is
reading heads from. The masterchain block comes from at most 4 MiB of
serialized bytes; so does the shard block, except a block over 4 MiB, which
the replay thread reads and decodes whole, as before.

A block larger than 4 MiB is not read ahead: the archive refuses it after
reading only its entry header, before allocating its bytes, and the replay
thread reads and decodes that block itself on its own lane when it reaches it,
as replay did before reading ahead (for a masterchain block, the replay thread
reads that whole interval itself). `replay_stats` reports the highest charge
reached (`prefetch_bytes_high_water`); compare it with the process's resident
memory, which this bound does not include. A source request that completes
after its 30 s deadline is treated as timed out and its result is never handed
over. A full
limit makes readers wait; it never fails a replay. A failed read is reported
when the replay thread reaches that block, after the blocks before it have been
committed, and everything read ahead is then dropped and read again. Replay
holds at most 4096 shard identities per masterchain interval, and configures
an archive LRU eviction target of 128 files. This is not a hard
ceiling: the newest normal/key/temp slices are permanent, and package files open
before eviction. File descriptors and transient usage can exceed this target. Its cell block cache
is configured to 128 MiB. A source request that fails to finish within 30 seconds
stops the service with exit status 1, whether or not anything still waits for
it; restart resumes its durable cursor. Cancellation refuses new source
requests, wakes every waiting reader, drops queued requests unrun and stops the
current bounded candidate drain without losing its persisted work. The existing bounded token
backlog and per-block verification gas budgets remain in effect. Disk usage for
indexed owners follows the account population; event retention is bounded as
before. Monitor process memory, source archive retention, cursor lag and disk space.

## Review and native acceptance evidence

The [ownership, retained-history and native acceptance evidence](evidence/wallet-index-review/README.md)
records the repaired getter-decoding and optional-data cases, trusted-restore
retention recovery, and all thirteen native acceptance outcomes. It includes the
six additional scenarios, exact tested source commits, real lifecycle
transaction BOCs, canonical comparisons, reason-specific failures and compiled
red/green controls. The short disposable-network runs do not replace the
testnet-replica capacity measurement or the required third-party review.

Use the [replica capacity measurement runbook](wallet-index-replica-capacity.md)
for the separate Path A and Path B measurements, including fresh-node preparation,
complete verification, resource accounting and explicit unavailable outcomes.
