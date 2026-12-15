# Archive catch-up experiments

The validator engine defaults to `--archive-prefetch 0`. This option belongs to
the observer downloading history. An archive server needs no change.

| Value | Behaviour |
| --- | --- |
| 0 | Demand downloads only. |
| 1 | Original single masterchain lookahead. |
| 2–4 | Experimental parallel archive window and archive-specific source selection. |

In modes 2–4 one slot is always reserved for whole-basechain history.
The slot is used only after the previous import requested a whole-basechain
file. Otherwise it stays idle. The masterchain window is capped at the
configured width minus one, even when the reserved slot is idle.

| Parallel mode | Maximum masterchain files | Reserved whole-basechain slots |
| --- | ---: | ---: |
| 2 | 1 | 1 |
| 3 | 2 | 1 |
| 4 | 3 | 1 |

For example, mode 2 prefetches at most one masterchain file when there is
no basechain demand. Split prefixes use the original on-demand path. They
do not consume parallel archive leases, so concurrent siblings cannot
exhaust each other's retries through the new budget. An external full-node
client uses the single-file mode. Bounded sync bypasses prediction.

The masterchain window starts with the next height reported by the archive importer and
uses the usual 100-block spacing for later predictions. A shorter key-block
package can invalidate predictions. At a discontinuity the window shrinks
to one masterchain prediction and regains one slot per regular package. An exact height match is required before
delivery. The importer verifies and applies each package in order. Results
that arrive after the window moves are unlinked. A discarded transfer keeps
its slot until its callback returns.

Parallel mode gives recent archive providers preference for nearby heights.
It keeps up to 32 hints per shard actor, keyed by peer and requested shard,
for 30 seconds and up to 4096 heights. Cold discovery uses the same history.
Only peers returned by the current lookup or live neighbour table are ranked.
A missing-package answer suppresses a source for that range when an
alternative exists. Other errors do not establish missing history.

On a retry at the same height, prefer eligible providers without a recent
explicit missing answer. Within each group try unused providers first,
then the least recently tried. Stable peer IDs break ties. Track the last
16 distinct providers separately for masterchain and whole-basechain
demand. Moving to another height resets that lane. Whole-basechain
predictions share the demand history, while masterchain predictions
leave it untouched.

Record the primary when issuing the request. Count the second provider
if it takes over or its own metadata probe fails, even when the primary
returns metadata. An unused healthy backup stays eligible. A timeout alone
never means the provider lacks history. Late probe callbacks cannot rewrite
the retry history of a newer attempt. Explicit availability replies can
still update the separate range hints. The importer retry policy, deadlines
and lease limits stay unchanged. Other block, state and proof queries do
not use this ranking.

With at least three eligible neighbours and a window of three or four,
spread separate files across providers. For smaller pools or windows, the
downloader may probe two providers in parallel. Each file uses a single
provider for all its bytes. Package IDs are local to the server. Equal IDs,
lengths and a matching range at a join do not establish byte equality.
If the first data request for a speculative masterchain file fails, a
second provider that answered the probe can take over from offset zero
using its own package ID and the original deadline. Once bytes arrive,
a transfer failure discards the temporary file. All proof and state
checks still run on import.

For whole-chain requests the parallel mode reserves two of eight archive source slots for demand
and allows at most two speculative transfers per peer, three including
demand. Speculative masterchain and basechain transfers have 30-second
and 15-second deadlines respectively and a 64 MiB file cap. These bounds limit parallel work. They do not reserve link
bandwidth. Leave prefetch disabled on bandwidth-constrained nodes pending
measurements of the other traffic sharing the link.

## Temporary files on Linux

With prefetch enabled, unbounded network archive imports and predictions
share a private directory under `<db>/tmp/archive-download/`. The manager and
its outstanding downloads share an exclusive, nonblocking directory lock.
If the manager shuts down during a transfer, the final sweep and unlock
wait until the last downloader closes its file and releases the session.
If the directory cannot be secured, the node logs a warning and uses
ordinary demand downloads. Bounded sync retains its own path.

The session removes abandoned regular download files on startup and
orderly teardown. Abrupt exits can leave files until the next startup,
including a restart with prefetch off. Only matching, singly linked files
owned by the current user inside the locked directory qualify. Shared
`tmp/` files from older builds, local import packages, symlinks and
subdirectories remain untouched. The node never resumes a partial file.

## Measuring a deployment

Start independent empty observers from the same checkpoint. Alternate the
order of 0, 1, 2 and 4 with identical shard retry settings. Record discovery,
snapshot download and archive import separately. Compare the first import
attempt to the same completed masterchain and shard-client frontier. Count
prefetch hits, failed hints, retries, backup provider switches and
failed transfers. Check masterchain and shard block hashes and the state root at a
common height. Record QUIC throughput, block intervals, missed proposals,
query latency and peak disk use. Do not infer WAN performance from loopback.
