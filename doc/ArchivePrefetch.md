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

A repeated demand for the same height rotates through currently eligible
providers in stable ID order, even when a previous transfer completed but
the importer rejected its contents. Masterchain and whole-basechain demand
keep separate cursors. Whole-basechain predictions share their cursor with
demand so a repeated prediction also rotates. Masterchain predictions
leave the demand cursor untouched. If a backup takes over after a failed
metadata probe, the cursor tracks the actual data provider. A late promotion
from an older request cannot change a newer cursor. The importer
retains its existing retry policy. No archive-specific score is used by
ordinary block, state or proof downloads.

With at least three eligible neighbours and a window of three or four,
prefer to distribute different files across providers. With fewer sources
or a smaller window, two neighbours can supply different ranges of a
single speculative masterchain archive. The first range covers 512 KiB.
The second ends at the usual 2 MiB request boundary. The primary supplies
any remaining bytes. Two peers must
independently report the same package ID. The ID is a local index, so the
client checks a 4 KiB overlap at the join. A mismatch or missing part causes
a fresh single-source request within the deadline. Overlap checks detect
some layout differences but cannot authenticate the file. The ordinary
proof and state checks remain mandatory. A failed speculative file is not
reused on a subsequent demand request.

For whole-chain requests the parallel mode reserves two of eight archive source slots for demand
and allows at most two speculative transfers per peer, three including
demand. Speculative masterchain and basechain transfers have 30-second
and 15-second deadlines respectively and a 64 MiB file cap. These bounds limit parallel work. They do not reserve link
bandwidth. Leave prefetch disabled on bandwidth-constrained nodes pending
measurements of the other traffic sharing the link.

## Measuring a deployment

Start independent empty observers from the same checkpoint. Alternate the
order of 0, 1, 2 and 4 with identical shard retry settings. Record discovery,
snapshot download and archive import separately. Compare the first import
attempt to the same completed masterchain and shard-client frontier. Count
prefetch hits, failed hints, retries, joined ranges and single-source
fallbacks. Check masterchain and shard block hashes and the state root at a
common height. Record QUIC throughput, block intervals, missed proposals,
query latency and peak disk use. Do not infer WAN performance from loopback.
