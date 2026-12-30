# Running a TOS Validator

This guide describes the operator view of the validator stack in this repository.
The step-by-step path for a post-quantum validator (consensus key, staking
account, node binding, elections, key rotation, configuration votes and global
config refresh) is in
[validator-operator-guide.md](validator-operator-guide.md).

Validators are the verification backbone for AI actor workflows. Agent runners, service operators, and verifier processes may query validators, but validator nodes remain responsible only for protocol validation, consensus, and serving verified chain state.

## Main Components

- [validator-engine](../validator-engine)
- [validator-engine-console](../validator-engine-console)
- [lite-client](../lite-client)

## Validator vs Full Node

- a full node follows and serves chain data
- a validator additionally manages validator keys, consensus participation, and stake-related operations

## Required Artifacts

- global config, with a recent `validator.init_block`
  ([refresh](validator-operator-guide.md#9-refresh-the-global-configs-init-block))
- local validator config (read only to create `<db>/config.json`)
- a consensus key file for an algorithm admitted by the chain's finalized
  [ConfigParam 49](ConfigParam.md#configparam-49), owned by the node's service
  account (`tos-pq-consensus-key generate`) and bound in `<db>/config.json` as
  `extraconfig.pq_consensus` (`tos-pq-consensus-key bind-node`). An absent
  ConfigParam 49 selects the ML-DSA-44 default.
- a masterchain staking account: the operator wallet, or a nominator pool that
  sends the stake; its account id is the validator id the node is bound to
- persistent database directory
- Fift scripts directory

## Production Hardware Requirements

The following requirements apply to a normal TOS validator participating in
consensus. Supported hosts run Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64.
Use a validator binary built with the production configuration and dedicate
the node to its validator workload.

| Resource | Testnet / development minimum | Recommended production configuration (aligned with mainnet-scale networks) |
|----------|-----------------------|---------------------------------------|
| CPU | 2 physical or virtual cores | 16 dedicated cores (32 threads preferred); 8 cores / 16 threads is the lower baseline of the reference implementation |
| CPU instruction set | Hardware SHA-256 visible to the host or guest: x86-64 with SHA (SHA-NI), SSSE3, SSE4.1 and SSE4.2, or arm64 with AES, PMULL, SHA1 and SHA2; see [CPU instruction set](#cpu-instruction-set) | Same as testnet; a validator on the portable SHA-256 backend is not allowed |
| Memory | 4 GB RAM | 128 GB RAM |
| Storage | 100 GB NVMe SSD; a SATA SSD is not enough, see [Storage](#storage) | 2 × 1.92 TB enterprise NVMe SSD; target at least 250k read IOPS and 83k write IOPS per device |
| Network | 200 Mbps symmetric bandwidth and about 70 TB of monthly transfer in and out combined, unmetered preferred; a public IPv4 address is strongly preferred. See [Bandwidth](#bandwidth) | 1 Gbps symmetric bandwidth, unmetered, with at least 200 Mbps of sustained upload, and a fixed public IPv4 address on the host's own interface (no NAT or port forwarding) |
| Hosting and path | Any host whose ADNL and QUIC UDP ports are reachable from the other validators | Dedicated bare metal in a data center; no shared VPS or residential connection. UDP for ADNL and QUIC must not be filtered, shaped or rate-limited on the path, and the round-trip time to most other validators should be at most about 50-80 ms. See [Hosting and network path](#hosting-and-network-path) |
| Operating system | Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64 | Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64, on a dedicated host |

### Bandwidth

Consensus traffic is sustained, not occasional, and it grows with the number of
validators taking part. A validator of the 20-validator public testnet in December
2026, with every validator signing and no user load, received 110 to 130 Mbps and
sent 70 to 80 Mbps on average over each 30 minutes, with one-second peaks above
200 Mbps in and 140 Mbps out. Nearly all of it is the validator's UDP traffic on
its two public ports. That is about 1.3 TB received and 0.9 TB sent a day.

- Provision at least 200 Mbps symmetric. A link near the average falls behind
  at every peak.
- Check the provider's transfer quota and how it counts traffic. Many VPS plans
  include 20 TB a month or less, or count inbound traffic too; such a quota runs
  out within weeks and the provider then throttles or bills the link.
- Expect more with more validators or with user traffic.

#### Limiting the history that is served

A node also sends archives, states and blocks to other nodes that ask for them. This shares
the line with its votes, and votes have no priority. When the line is full they wait in it.
The limits are launch parameters, so no rebuild is needed; a change takes effect at the next
start:

| Parameter | Default | Meaning |
|---|---|---|
| `--fullnode-ratelimit-heavy <N>` | 64 | slices of up to 2 MiB, of archives and states, in each window |
| `--fullnode-ratelimit-medium <N>` | 72 | blocks and proofs in each window |
| `--fullnode-ratelimit-global <N>` | 96 | heavy and medium requests together in each window |
| `--fullnode-ratelimit-window-size <seconds>` | 1.0 | length of the window for all of these |

The public network and the internal networks of the validators are counted separately, each with
these limits, so a validator that serves both can send up to twice as much. While it is isolated
only the internal ones are left.

Heavy requests can take up to `N * 16.8 / window` Mbit/s: about 1,070 Mbit/s with the defaults.
On a slower line, lower `N` first. The smallest `N` that the node accepts is 29, about
490 Mbit/s; with less, one peer could not load the largest piece that it needs, and the node
refuses to start and says so (a window of 0 turns all of these limits off). To go below that, make the window longer: `N = 29` with a window
of 4 seconds is about 120 Mbit/s on average. The slices of a window may still leave in one
burst, and a longer window slows down blocks and proofs in the same way.

For example, for a line of 1 Gbit/s that should keep half of it free of history. This is right for
a validator that serves on one side only, as while it is isolated:

```
--fullnode-ratelimit-heavy 29
```

If it serves the public network and the internal ones, both together need half of that each:

```
--fullnode-ratelimit-heavy 29 --fullnode-ratelimit-window-size 2
```

Measured in December 2026 on local networks of four validators whose lines were limited to
1 Gbit/s, while other validators asked one of them for as much as it would give:

| `--fullnode-ratelimit-heavy` | Sent by it | Median wait in its line | Final certificates with its signature, without and with the load |
|---|---|---|---|
| 64 | about 890 Mbit/s | about 28 ms | 67 % and 19 % |
| 29 | about 480 Mbit/s | about 10 ms | 67 % and 49 % |

Its votes were all cast in time. A certificate needs three of the four votes, and the ones that
arrive later are left out. The row for 29 was computed afterwards from the records of a run
whose own acceptance check did not count it. The numbers belong to that network, with nearly
no distance between its validators; they show the direction, not what a real network will lose.

The production values are aligned with the validator-engine, consensus,
storage, and peer-to-peer operating model that TOS inherits from the network
this codebase derives from. The testnet minimum is not a production capacity
guarantee.

The testnet minimum is suitable for initial synchronization and a lightly
loaded development network. It is not a capacity guarantee for a busy
production network. Operators must leave free disk capacity for the RocksDB
database, logs, snapshots, temporary synchronization data, and future chain
growth; do not provision a disk that is already close to full.

The testnet minimum above is a general statement, not the requirement of a
particular public testnet. For the **December 2026 public testnet campaign**,
the campaign's own requirements take precedence over it: 8 vCPUs, 12 GB RAM
(at least 11 GiB visible to the operating system), 160 GiB free on an SSD or
NVMe disk, a public IPv4 address, and Ubuntu 24.04 or 26.04 LTS, with the
hardware SHA-256 acceleration described below. They are set in the campaign's
[invitation](https://github.com/tosnetwork/tos-ops/blob/main/testnet/ANNOUNCEMENT-20261205.md),
which is authoritative for that campaign. It was written before the
measurement in [Storage](#storage); a host prepared for that campaign from
2026-12-10 on must use NVMe.

### Storage

The database must be on NVMe, on a testnet as well as in production. A
masterchain leader creates a new block in a slot only when its previous block
is final on its own disk; otherwise the slot carries an empty candidate.
Accepting a block is about eight synchronous writes, one after another, and a
slot lasts 400 ms. On a public-testnet validator with two SATA SSDs in
software RAID 1, one synchronous write took 25 to 35 ms and accepting a block
took 426 ms at the median: the validator created a block in about half of its
leader slots, while the validators with the highest block counts created one
in about 95% of theirs. Check the disk with `lsblk -d -o NAME,ROTA,TRAN,MODEL`:
`TRAN` must read `nvme`.

### Hosting and network path

On the 20-validator public testnet in December 2026, with no user load,
inclusion in certificates differed strongly by host and network-path class,
and higher CPU thread counts did not guarantee high inclusion. This was an
observation, not a controlled comparison: host class, NAT, loss, latency and
contention varied together. Over one 76-minute window, measured as the share
of the notarize and finalize certificates accepted by one observing validator
that contained a validator's signature:

- Eleven dedicated data-center hosts with a public IPv4 address on their own
  interface, 7 to 40 ms from one another, appeared in 96.6 to 100%, ten of
  them in at least 98.9%. Three of them ran
  12-thread desktop-class CPUs from 2019 and still reached at least 98.9%.
- Five residential hosts behind NAT, with 24- to 32-thread CPUs, appeared in
  0 to 94%; three of them in at most 20%.
- Four shared VPSs appeared in 0 to 98.5%. Three of them were the same plan
  from the same provider and gave 98.5%, 0% and 0%. One showed jitter from the
  provider's first hop, which nothing inside the guest can fix.

A certificate needs signatures carrying at least two-thirds of the total
weight. Once that quorum is available it can omit other valid votes, and it
can also carry more than the minimum. A low share can therefore indicate that
a validator's votes reached the certificate producers late or not at all, but
it does not by itself prove that the validator was silent or show why its
votes were missing.

The requirements below are operating targets informed by these observations.
The window does not prove any one of them necessary or sufficient. For a
production validator:

- Run on dedicated hardware in a data center, with the public IPv4 address
  configured on the host's own interface. Do not run behind NAT or port
  forwarding, and do not use a shared VPS or a residential connection.
- Make sure nothing on the path filters, shapes or rate-limits UDP. On two
  observed residential paths, QUIC was dropped in both directions, or after
  about a dozen packets of each flow, while the node's other UDP port between
  the same hosts kept working. Test the QUIC port to several current
  validators from the host before it joins the validator set. Such a probe
  shows reachability of the first packets of a handshake; it does not prove a
  complete session or sustained throughput.
- Keep the round-trip time to most other validators at or below about 50 to
  80 ms. This target is not derived from a measured threshold: the one
  high-latency host observed, about 156 ms from the others, also had 20%
  packet loss and appeared in about 20% of certificates, so latency alone was
  not isolated.
- Prefer high single-core performance. The engine has one shared I/O (poll)
  thread: QUIC processing runs on it, alongside ADNL socket readiness and
  HTTP connection I/O, while ADNL and RPC handler work runs on worker
  threads. A slow or contended core on that thread delays network input.

These observations come from an idle network. They do not show the CPU,
memory or disk headroom needed under load, and they do not lower the
production baseline above.

### CPU instruction set

Every validator, on testnet and in production, must verify with a hardware
SHA-256 backend. That means one of:

- an x86-64 CPU that exposes SHA (SHA-NI), SSSE3, SSE4.1 and SSE4.2;
- an arm64 CPU that exposes the AES, PMULL, SHA1 and SHA2 extensions. Every
  Apple silicon CPU does.

A validator on the portable backend is not allowed, on either architecture.

The reason is the price of the SLH-DSA rescue check (TVM `PQCHECKSIG_SUITE`
suite 3): 4,500 base gas at version 16 and 9,000 from version 17, plus cell
loads. The price assumes validators that verify with SHA-NI: one verification of
an adversarially chosen signature was put at 210-360 µs
(`crypto/vm/pqops.h`), the upper figure being the testnet VPS class. This
establishes the reference class for the price. The version 17 charge was
set after measurement; its acceptance calibration, and the verification and
sustained admission measurements on the minimum supported validator
hardware, are still to be run. Where
`crypto/vm/pqops.h` and [GlobalVersions.md](GlobalVersions.md) say SHA-NI,
read: the hardware backend of the architecture.

The comparison uses one input, `test/pq-slhdsa/slh-worst-case-vectors.txt`: a
signature built to maximise the verifier's work, 3,174 SHA-256 compressions
against 2,214 for an honest one, the bound for the parameter set being 3,894.
The figures below are the time of the verification alone
(`bench-pq-slhdsa-verify`, median), not of the whole instruction in the VM:

| Host | Hardware backend | Per compression | Portable backend |
|---|---|---|---|
| x86-64 testnet VPS class, two nodes: the reference | about 315-326 µs (`sha-ni`), computed from the next column | 99-103 ns, measured on honest signatures | above 1 ms |
| x86-64 server (Xeon 8455C) | 178 µs (`sha-ni`) | 56 ns | 545 µs |
| x86-64 cloud VM (Xeon 6975P), shared CI runner | 242 µs (`sha-ni`) | 76 ns | 625 µs |
| arm64 cloud VM (Neoverse-N2), shared CI runner | 188 µs (`armv8-sha2`) | 59 ns | 587 µs |
| arm64 desktop (Apple M2, macOS 27.2) | 122 µs (`armv8-sha2`) | 38 ns | 612 µs |

The reference row was measured when the price was set, with honest signatures,
and is scaled here to this input; the other rows are measured with it, the
two cloud VMs on the runners of the pull-request checks, which print them on
every run, and the Apple M2 once, by hand, on an otherwise idle machine. The arm64 hardware backend is faster than the reference class. The portable
backend is slower than the reference class on every host, and about three
times slower than the hardware backend of the same host.
A validator on the portable backend would spend far more time on these checks
than the gas they pay for, and could fall behind on blocks full of them.

What this shows for arm64 is one server CPU generation on a shared cloud VM,
as production hosts are, and one Apple silicon generation. No arm64 instance
of a production provider, no older arm64 core and no other Apple silicon
generation has been measured; step 4 of the receipt below is how a host shows
that it is no slower than the reference. Whether the price also covers the
bound of 3,894 compressions on the reference class is a separate question,
still open for both architectures ([GlobalVersions.md](GlobalVersions.md)).

The backend is chosen at run time (`crypto/pq/slhdsa-sha256.c`): from CPUID on
x86-64, from the kernel's hardware capabilities on arm64 Linux, and from the
`hw.optional.arm` sysctls on macOS. Linux builds with GCC or Clang, and macOS
builds on Apple silicon, include the backend of their architecture by default
(`TOS_SLHDSA_SHA_NI` and `TOS_SLHDSA_ARMV8_SHA2` in `crypto/pq/CMakeLists.txt`),
and a release's node build refuses to finish without it and names both
switches in its build record (`slhdsa_sha256`). A CPU that supports the
instructions does not prove that the deployed binary uses them: a build with
the switch off, or a hypervisor that hides the flags from the guest, silently
falls back to the portable backend. The node does not check this at startup.
Each validator therefore keeps a deployment receipt with:

1. The CPU flags the validator host sees. On x86-64,
   `grep -o -w -E 'sha_ni|ssse3|sse4_1|sse4_2' /proc/cpuinfo | sort -u` must
   print all four; on arm64,
   `grep -o -w -E 'aes|pmull|sha1|sha2' /proc/cpuinfo | sort -u` must print all
   four.
2. The binary identity: the SHA-256 of the deployed `validator-engine`, the
   source commit, and the backend switch of its build: the `slhdsa_sha256`
   line of a release's build record, or `TOS_SLHDSA_SHA_NI` /
   `TOS_SLHDSA_ARMV8_SHA2` from a host build's `CMakeCache.txt`. For a release
   binary, that line together with step 1 is the evidence that the deployed
   binary takes the hardware path.
3. The backend actually used: `test-pq-slhdsa-vectors
   test/pq-slhdsa/slh-verify-vectors.txt`, run on the validator host with
   `TOS_REQUIRE_SHA_NI=1` (x86-64) or `TOS_REQUIRE_ARMV8_SHA2=1` (arm64),
   prints `SLH-DSA SHA-256 backend: sha-ni` or `armv8-sha2` and fails if any
   other backend is selected. Record how this test binary corresponds to the
   deployed one: the same commit and configuration. A test program built
   otherwise does not show which backend the deployed binary uses.
4. The time: `bench-pq-slhdsa-verify test/pq-slhdsa/slh-worst-case-vectors.txt
   2000`, on the validator host while it is otherwise idle. Run it twice and
   record the second run: the first can read high while the CPU leaves a
   low-power state. The median of the hardware backend's `verify` line must
   not exceed 360 µs. That is the upper figure of the price's statement,
   which timed the whole instruction; the benchmark times the verification
   alone, so the bound leaves about a tenth of margin over the reference
   class's 315-326 µs. A host above it is slower than the reference class and
   is not allowed as a validator, whatever its architecture.

A release does not ship the two test programs of steps 3 and 4. Build them
from a checkout of the release commit, the post-quantum library alone:
`cmake -S crypto/pq -B build-pq -DCMAKE_BUILD_TYPE=Release` and
`cmake --build build-pq --target test-pq-slhdsa-vectors bench-pq-slhdsa-verify`.

Repeat the receipt after every hardware, hypervisor or binary change.

### macOS tools and development

Use `tosctl`, the lite client, the remote validator console, the wallet and
SDK, and the contract tools from macOS. See
[macOS Development Build](../BUILD.md#macos-development-build) for source
builds and local networks. The Apple silicon tools artifact excludes
`validator-engine`. Run a supported validator on Ubuntu 24.04 or 26.04 LTS.

If you operate a validator on macOS, plan the move to a supported Ubuntu
host before your next production rollout. Follow the
[validator operator guide](validator-operator-guide.md) for identity and
key handling. Stop the old signing instance before starting the replacement
with the same validator identity.

### Windows

Windows cannot host a validator or a full node: `validator-engine` is not built
there ([BUILD.md](../BUILD.md), Windows Build). The consensus key file, its lock
and the signing ledger rely on POSIX ownership and permission bits, `flock`,
directory `fsync` and inode identity, which Windows does not provide in a form
those checks can judge, so that code is not ported and not compiled on Windows.
The Windows client tools, such as `lite-client` and `validator-engine-console`,
can reach a node running elsewhere.

### Production operating profile

For a production validator, use one validator process per physical host. Do
not colocate several validators on the same machine unless the deployment is
explicitly a lab or testnet. The production baseline is:

- 16 dedicated CPU cores (32 hardware threads preferred)
- 128 GB ECC RAM
- two enterprise NVMe devices, each 1.92 TB or larger
- sustained 1 Gbps symmetric connectivity and a fixed public IPv4 address on
  the host's own interface, in a data center, on a path that does not filter
  or shape UDP (see [Hosting and network path](#hosting-and-network-path))
- redundant power, UPS, remote console, and hardware monitoring

Raise the kernel's UDP buffer limits on every host that runs a node:

```bash
# /etc/sysctl.d/90-udp-buffer.conf
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
```

The QUIC socket also asks for a 16 MiB send buffer, which the kernel caps at
`net.core.wmem_max`. On the public testnet, one validator at the default limit
counted about 5,700 `SndbufErrors` a minute and none after both limits were
raised and the node restarted. The ADNL socket raises only its receive buffer,
so its send buffer stays at `net.core.wmem_default`; that is expected.

A node asks for a 16 MiB receive buffer on its UDP sockets, and the kernel
grants at most `net.core.rmem_max`. The Linux default is 212,992 bytes, about
two hundred datagrams: at that size a burst of block broadcasts overflows the
buffer and the kernel drops datagrams, which no node-level counter reports.
Watch `RcvbufErrors` on the `Udp:` line of `/proc/net/snmp`; it should not grow.
16777216 is the smallest limit that grants the request; 33554432 is the value
the local measurements used.
Apply the file with `sysctl --system` and restart the node, since a socket
keeps the buffer it was created with.

The storage devices should provide predictable low-latency random I/O, not
just a high sequential benchmark. Keep separate capacity for the database,
temporary synchronization files, snapshots, and logs. Maintain at least 25%
free space on each device and replace a device before it reaches its
endurance or capacity limit.

### State retention and garbage collection

TOS validators are not archival nodes by default. Retention must be bounded so
that old state and archive data do not grow without limit. The validator
engine exposes these controls:

```text
--state-ttl <seconds>    state retention; default 86400 seconds
--archive-ttl <seconds>  archive retention; default 7 * 86400 seconds
--max-archive-fd <N>     maximum open archive package/database handles; default 4096
--permanent-celldb       disable CellDB garbage collection (archival only)
```

`--max-archive-fd` bounds the archive manager's open-handle LRU. Archive
slices keep package files and RocksDB instances open, so an unlimited value can
make both file-descriptor use and RocksDB memory grow with chain height. A full
slice covers 20,000 masterchain blocks and holds about 400 package files with
one workchain shard, more with more shards. The default `4096` holds about ten
such slices. A value that holds only one or two makes reads of older blocks
(history queries, peers catching up) reopen a whole slice each time. The slices
being written and the most recently read older slice stay open even above the
limit. The node lowers the value to half of its file-descriptor limit
(`RLIMIT_NOFILE`) when that is smaller and logs a warning. With a known
descriptor limit, each archive manager reserves space within that half for
each index (an estimate of five files) and the entire incoming batch of
packages before opening them. If they do not fit, the slice returns
`notready` and requests eviction. A pending close releases no capacity until
its reads finish and the files close. A single slice that cannot fit even
after eviction requires a higher process limit. This budget does not bound
all files opened internally by RocksDB or by other services.
Allow the node at least 65,536
open files (`LimitNOFILE` in a systemd unit). A value of
`0` disables the limit and should only be used for a measured archival workload
with deliberately provisioned file-descriptor and memory limits.

Use the default TTLs for an ordinary validator unless a documented recovery,
compliance, or archival requirement justifies longer retention. Do not enable
`--permanent-celldb` on a consensus validator: it disables the storage
garbage-collection path and can cause unbounded disk growth.

Garbage collection requires free disk space and a healthy database. Monitor
the GC masterchain position, database size, archive size, and free space; a
validator that is behind the GC watermark must catch up before old state can
be deleted.

### Retired consensus databases

Every validator-set session a validator takes part in opens its own RocksDB
directory under `<db>/consensus/`. A new session starts roughly every 250
seconds per validated shard and on every key block, so these directories add
up to gigabytes per day. When a session retires, the engine first writes a
durable cleanup record (in the same synced write as the retirement itself) and
only then stops the group and closes its database. The directory is deleted
later, once all of the following hold against the durable GC masterchain block:

- the block at which the session retired is an ancestor of the GC block;
- the GC state shows the session's shard on a strictly newer catchain, so the
  session is obsolete on-chain;
- no current or next validator group uses or can recreate the session;
- the retiring group has closed its database.

Deletion therefore trails the GC watermark, i.e. `--state-ttl`. A crash at any
point is recovered on the next start: the record is kept until the directory
is confirmed gone, and a record whose directory is already gone is simply
erased.

```text
--enable-validator-consensus-cleanup    delete retired consensus databases (default)
--disable-validator-consensus-cleanup   keep them, e.g. for forensics
```

Cleanup is on by default; the engine logs `validator consensus cleanup:
enabled` at start-up, and refuses to start if both flags are given. Running a
validator with `--disable-validator-consensus-cleanup` grows its disk without
bound; records accumulate meanwhile. The choice is made at start-up; there is no
runtime switch. After a restart without the flag nothing is loaded at start-up:
every 10 seconds a tick reads the next 256 stored records, deletes at most 16 of
them (with at most 64 deletions in flight), and moves on; at the end of the
store it starts again from the beginning, so the scan never stops. Each record is
reclaimed only once it passes the conditions above, so a large backlog drains
gradually and memory does not grow with it. Each record is re-read just before
its deletion, so a copy that changed or disappeared since the scan is skipped. A
failed read or delete is simply tried again by a later tick; with nothing to
delete, the cost is one read of 256 keys every 10 seconds.

Each deletion is logged as `VALCLEANUP reserve`, `VALCLEANUP delete_done ...
confirmed_gone=1` and `VALCLEANUP erase_ack`. These lines are logged at INFO,
which the default verbosity includes; at a lower verbosity (`-v 2` or less)
they are not written, so their absence proves nothing about whether cleanup
runs. A failed delete is logged as a `VALCLEANUP delete_done ...
confirmed_gone=0` warning at any verbosity and is retried.
`--test-consensus-cleanup-crash-before-erase` is a test-only fault injection
that makes the engine exit on purpose; never set it on a real node.

### CellDB and memory policy

Keep CellDB on RocksDB for production. CellDB V2 has two separate caches:

- a RocksDB block cache, sized in bytes by `--celldb-cache-size`
- an in-memory Cell-object cache, bounded by entry count through
  `--celldb-cell-cache-max-size`

If no explicit minimum is supplied, CellDB V2 computes its RocksDB block-cache
floor as the greater of 1 GiB and 5,000 bytes per Cell-cache entry. With the
default 1,000,000 Cell entries, the resulting floor is 5,000,000,000 bytes
(approximately 4.66 GiB), even though the nominal `--celldb-cache-size` CLI
default is 1 GiB. If the state TTL is at least 30 days and Bloom filters are
enabled, RocksDB's two-level index/filter is enabled and raises the default
floor to 16 GiB.

For a normal production validator, set the CellDB block-cache capacity to
1 GiB with both byte-size options, and set the capacity of the shared block
cache used by the other databases to 1 GiB explicitly as well:

```text
# validator-engine arguments
--celldb-cache-size 1073741824 --celldb-cache-min-size 1073741824

# process environment
TOS_ROCKSDB_BLOCK_CACHE_SIZE=1073741824
```

Both CellDB options are needed, because the computed floor above would
otherwise raise a 1 GiB `--celldb-cache-size` to about 4.66 GiB. The
environment variable only restates the 1 GiB default, so that the setting does
not depend on it. The two caches are separate, so their capacities add up to
2 GiB.

These capacities are eviction targets, not hard limits. The caches are LRU
caches without a strict capacity limit: a block that a running read or
iterator still holds cannot be evicted, so the usage of a cache can exceed its
capacity while such blocks are pinned. Total process RSS is larger again:
MemTables, the V2 Cell-object cache, allocator retention and other
allocations come on top of the block caches.

Nodes with long state retention (`--state-ttl` of 30 days or more) are outside
this recommendation; size their cache separately. With Bloom filters enabled
and no explicit minimum, their default CellDB floor is 16 GiB; an explicit
`--celldb-cache-min-size` overrides it. `--archive-ttl` alone does not trigger
this rule.

For the constrained Stage A/B test profile, set both options. Setting only
`--celldb-cache-size` is insufficient because CellDB V2 will raise it to the
computed minimum during initialization:

```text
--celldb-cache-size 268435456 --celldb-cache-min-size 268435456
```

This 256 MiB setting is a low-memory test/canary profile, not a production
recommendation. An explicit minimum override replaces both the V2 computed
floor and the 16 GiB two-level-index floor. The effective cache is the greater
of `--celldb-cache-size` and `--celldb-cache-min-size`.

The V2 Cell reader also has an independent entry-count limit. For a low-memory
test node, use for example:

```text
--celldb-cell-cache-max-size 100000
```

The default is 1,000,000 Cell entries. Lowering this value bounds the in-memory
Cell object cache; it may increase cache misses and disk reads, but does not
change consensus correctness. To enable the additional arena, mmap, and V2
Cell-cache diagnostics temporarily, set:

```text
TOS_MEMORY_DIAGNOSTICS=1
```

When the variable is unset (the normal production setting), those diagnostic
logs are disabled.

RocksDB write buffers are separate from both the CellDB block cache and the V2
Cell-object cache. A validator opens several RocksDB databases, so leaving
each database at its independent default can produce a long RSS warm-up even
though every individual MemTable is finite.

RocksDB instances that do not supply their own cache share one process-wide
default block cache. It defaults to 1 GiB and can be changed with a byte-count
environment variable:

```text
TOS_ROCKSDB_BLOCK_CACHE_SIZE=268435456
```

This sets a 256 MiB shared default-cache budget for the Stage A/B low-memory
profile. CellDB supplies its own explicit cache, so this environment variable
does not replace the two CellDB CLI options shown above. The environment
variable and both CLI options are required to reproduce the Stage A/B profile.

The global domain covers every `td::RocksDb` opened in the validator process,
including CellDB, StateDB, WalletIndexDb, Simplex, Catchain, archive indexes,
DHT, ADNL/overlay databases, and any future caller that uses the common
wrapper:

```text
TOS_ROCKSDB_WRITE_BUFFER_SIZE=16777216
TOS_ROCKSDB_TRANSACTION_HISTORY_SIZE=16777216
TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_SIZE=268435456
TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_ALLOW_STALL=1
```

All sizes are byte counts. This low-memory test profile uses a 16 MiB mutable
MemTable target, a 16 MiB conflict-history target for databases that actually
use optimistic transactions, and a 256 MiB aggregate budget shared by all
RocksDB instances in the validator process. CellDB, StateDB, and WalletIndexDb
use atomic write batches rather than RocksDB transactions and therefore do
not retain transaction-conflict history.

`TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_ALLOW_STALL=1` makes the aggregate limit an
enforced back-pressure threshold: RocksDB may briefly delay writers while a
MemTable is flushed instead of continuing to allocate. Arena allocation and
flush granularity can cause a small transient overshoot. Set it to `0` only
after measuring the workload; the manager will still request earlier flushes,
but the configured value is then only a soft target.
Values that are too small increase flush/compaction frequency and can delay
consensus database commits. Apply this profile first to one validator and
monitor write stalls, disk latency, finalized-height lag, and RSS before a
rolling deployment.

Do not use the global stalling domain when archive or network-index traffic
must be unable to delay block finalization. TOS also provides an independent
consensus-critical domain:

```text
TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_SIZE=268435456
TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_ALLOW_STALL=1
```

With only these two variables set, the shared domain covers CellDB, StateDB,
the Simplex consensus database, and Catchain. WalletIndexDb, archive indexes,
DHT, ADNL, and overlay databases remain outside that domain, so their flush
pressure cannot consume its budget or trigger its write stall. This separation
does not eliminate contention on the underlying storage device; monitor disk
latency and finalized-height lag during rollout. Setting both critical and
global domains creates two independent managers: critical databases use the
critical manager and all remaining databases use the global manager.

The complete Stage A/B low-memory resource profile is therefore:

```text
# validator-engine arguments
--max-archive-fd 512
--celldb-cache-size 268435456
--celldb-cache-min-size 268435456

# process environment
TOS_ROCKSDB_BLOCK_CACHE_SIZE=268435456
TOS_ROCKSDB_WRITE_BUFFER_SIZE=16777216
TOS_ROCKSDB_TRANSACTION_HISTORY_SIZE=16777216
TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_SIZE=268435456
TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_ALLOW_STALL=1
TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_SIZE=268435456
TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_ALLOW_STALL=1
MALLOC_CONF=background_thread:true,dirty_decay_ms:10000,muzzy_decay_ms:10000
TOS_MEMORY_DIAGNOSTICS=1
```

This is the canary configuration used by the Stage A/B harness, not the
production sizing recommendation. `MALLOC_CONF` applies when the validator is
using jemalloc. `TOS_MEMORY_DIAGNOSTICS=1` enables the periodic cache, allocator,
state-download, and RocksDB diagnostic logs and may be omitted after the test.

The per-database `TOS_ROCKSDB_WRITE_BUFFER_SIZE` and
`TOS_ROCKSDB_TRANSACTION_HISTORY_SIZE` overrides apply regardless of manager
domain. Memory diagnostics report `write_buffer_manager_domain=critical`,
`global`, or `explicit` for every managed database. Each cache-enabled RocksDB
diagnostic line also reports `block_cache_bytes`,
`block_cache_pinned_bytes`, and `block_cache_limit_bytes`; compare current and
pinned occupancy with the limit when investigating RSS growth. The validator
monitor additionally reports flush-pending databases, running flushes, pending
compaction bytes, delayed writes, stopped writes, and warns once for every
unknown database path. These environment variables are read once when the
process opens its first RocksDB instance; restart the validator after changing
them.

The reusable monitor is `scripts/validator_rss_rocksdb_monitor.sh`. The
templated systemd examples under `scripts/systemd/` require a host-specific
`/etc/tos/validator-memory-monitor.conf`; they contain no repository path,
validator instance, or user-account assumption. For direct use, pass the
systemd unit and optional output directory explicitly, for example:

```text
scripts/validator_rss_rocksdb_monitor.sh tos-validator@INSTANCE.service /var/lib/tos/validator-memory-monitor/INSTANCE
```

Simplex CandidateResolver retains a bounded recent finalized-slot window. The
default is 4,096 slots. A low-memory test node can use a smaller window:

```text
TOS_SIMPLEX_CANDIDATE_RETENTION_SLOTS=1024
```

Candidates and notarization certificates outside the window are recovered
from persistent storage. Reducing the window lowers the steady-state consensus
working set but can increase database reads and writes during catch-up. Keep
the default on production validators unless a smaller value has passed
restart, partition, and offline catch-up testing for the target workload.

Inside that window, the candidate payloads of finalized slots are a cache: once
a payload is durable and nothing uses it, it is kept only within one byte
allowance shared by every session of the process, and a dropped payload is read
back from persistent storage when it is needed. Each session's resolver makes
room only from its own cache, dropping its oldest eligible payload of an older
slot first; it never drops another session's. While the shared allowance is
exhausted, a session admits no further finalized payloads to the cache (payloads
in use or of slots not yet finalized can still be in memory) until room returns
through its own eviction or another session's exit. A payload dropped while
something outside the resolver still holds it stays charged, also after its
session has ended, until that holder releases it. The allowance, in bytes,
defaults to 512 MiB:

```text
TOS_SIMPLEX_CANDIDATE_CACHE_BYTES=536870912
```

Zero caches no finalized payload; a value that is not a non-negative integer is
logged and the default is used. Payloads that are in use, not yet durable or in
a slot that is not finalized are kept regardless and reported separately in the
`MEMORY_DIAGNOSTICS simplex-candidate-payloads` line, with the charged and
retired bytes, payload database reads and the cold-read queue. The allowance
bounds this cache only; it does not bound the copies other components hold
while they apply or verify a block.

`--celldb-direct-io` may be evaluated only with a deliberately large CellDB
cache and a measured workload; the engine does not use direct I/O for small
cache settings. Do not enable it blindly.

Do not use `--celldb-in-memory` or `--celldb-preload-all` on a normal
validator. Those modes deliberately trade large amounts of RAM for startup
or read performance and are intended only for controlled benchmarks or
dedicated high-memory archival deployments. If memory pressure is observed,
reduce the CellDB cache, disable diagnostic session logs, and verify that GC
is advancing before applying a hard process memory limit.

The operating system may report database mappings and allocator arenas as
resident memory. Track both RSS and allocator statistics before concluding
that the database itself has leaked memory.

### Logging and observability

Production logging must be bounded. Use log rotation for validator, session,
and journald output; do not leave `-v3` and unbounded `--session-logs` enabled
indefinitely on a production host. Preserve enough logs to diagnose consensus
and networking faults, but cap retention and alert on rapid growth.

At minimum, collect the following per validator:

- finalized masterchain height and height lag against peers
- process RSS, allocator resident/allocated bytes, and swap usage
- CellDB cache size, RocksDB write stalls, compaction status, and database size
- archive/state size and GC watermark
- CPU utilization, validator thread count, disk latency, and free space
- peer/session counts, overlay traffic, and reconnect/error rates

The engine has built-in CellDB statistics and, in a jemalloc build, jemalloc
statistics. Release node
binaries are built with jemalloc (`-DTOS_USE_JEMALLOC=ON`, see
`assembly/native/build-node-binaries.sh`); a node built without it is not the
tested product: its message handling costs about twice the CPU, and in a
21-validator test at 300 transfers per second the median inclusion latency was
about 10.5 s without jemalloc against 1.4 s with it (local measurements, see
`bench/README.md`). Use the runtime
statistics signal during an incident rather than enabling expensive profiling
on every production node.

### Resource limits and upgrades

Use systemd cgroup limits only as a safety net. A hard `MemoryMax` or strict
`CPUQuota` can interrupt block validation and cause a validator to fall behind.
Prefer alerting and controlled cache/log reductions; apply a limit only after
measuring the node's normal and peak working set.

For a routine upgrade that preserves the active consensus and VM rules:

1. Confirm at least two other validators are healthy and synchronized.
2. Record the current masterchain height, database size, RSS, and GC watermark.
3. Stop one validator gracefully and retain its database and logs.
4. Upgrade and restart it, then verify finalized blocks and height convergence.
5. Roll out the change to the remaining validators one at a time.

For CPU-intensive mining, collation, or other workloads running alongside
validation, use at least 8 vCPUs and increase memory and storage based on the
measured workload. A GPU is not required for ordinary validator
synchronization or consensus participation.

Monitor CPU, RSS, database size, disk free space, network transfer, and block
height continuously. If the node is expected to retain a long archive or
serve public full-node queries, provision substantially more storage than the
minimum or recommended values above.

## Starting the Validator Engine

```bash
cd build
./validator-engine/validator-engine \
  -C /data/tos/global-config.json \
  -c /data/tos/local-config.json \
  -D /data/tos/db \
  -f ./crypto/fift/lib \
  -I <public-ip>:<port> \
  --initial-sync-delay 5 \
  --quic-flood-control -1 \
  -l /data/tos/logs/validator-engine.log
```

The engine reads its configuration from `<db>/config.json`; `-c` is read only
when that file does not exist yet, to create it (the engine then exits so that
the new file can be checked). The engine holds `<db>/config.json.lock` while it
runs, and exits with status 2 if another process holds it. A validator's
`config.json` names its consensus key and staking account in
`extraconfig.pq_consensus`; for every key it holds the engine logs `post-quantum consensus custody:
validator_id <hex> key_id <hex> valid_from <t> expire_at <t>` at start-up and refuses to start if a key cannot
be loaded.

### Required Launch Parameters

| Parameter | Value | Purpose |
|-----------|-------|---------|
| `--initial-sync-delay` | `5` (seconds) | Delay before starting validation to allow initial state sync. Without this, ADNL handshake fails and liteserver connections time out. |
| `--quic-flood-control` | `-1` (disabled) | Disable QUIC flood control. Required for local/small networks. Without this, peer-to-peer communication may stall. |

These parameters are required for the node to accept external connections (lite-client, validator console). Omitting them causes the node to appear active but reject all ADNL handshakes.

### Optional Parameters

- `-t <N>`: worker threads (default: 7)
- `--max-archive-fd <N>`: maximum archive handles kept open (default: 4096; `0` disables the limit)
- `--celldb-cache-size <bytes>`: requested CellDB RocksDB block-cache size
- `--celldb-cache-min-size <bytes>`: explicit CellDB RocksDB block-cache floor
- `--celldb-cell-cache-max-size <N>`: maximum V2 Cell-object cache entries (default: 1,000,000)
- `--parallel-validation`: enable account-level parallel validation
- `--fullnode-ratelimit-heavy <N>`: history served in each window, see
  [Limiting the history that is served](#limiting-the-history-that-is-served)
- `--collect-validator-telemetry`: export validator telemetry
- `--db-event-fifo`: publish DB events
- `--exporter-address`: bind metrics exporter
- `--session-logs <file>`: validator session statistics

## Using Validator Console

Connect with:

```bash
cd build
./validator-engine-console/validator-engine-console \
  -a <server-address> \
  -k <client-private-key> \
  -p <server-public-key>
```

Use the console for:

- key and permission management
- operational introspection
- validator maintenance actions
- governance and network management flows supported by the node

## Operating Guidelines

- rotate keys deliberately and document every change; a consensus-key rotation
  is safe only in a verified interval in which the old key has no signing
  obligation (see [validator-operator-guide.md](validator-operator-guide.md#8-rotate-the-consensus-key))
- separate node identity, validator keys, and operator credentials
- pin logs and DB paths explicitly
- monitor sync status before attempting validator operations
- stage config or governance changes before main deployment
- keep AI agent keys, service API credentials, and validator keys in separate trust domains
- do not run unreviewed off-chain agent workers with validator keyring access

AI actor infrastructure should treat validators as chain-state providers, not as agent runtimes. Agent runners and service workers should be deployed as separate processes with their own logs, credentials, and restart policy.

## Maintenance and Graceful Shutdown

TOS does **not** auto-slash a validator that goes offline. There is no
"missed-block jail" rule, no consecutive-downtime threshold, and no
voluntary-exit signal that you have to send before stopping the process.
Operators may stop, restart, upgrade, or migrate a validator at any time
without losing stake.

This is a deliberate design choice based on complaint-driven slashing.
Concretely:

- **No automatic stake reduction for downtime.** Slashing is triggered
  only when another participant submits a `validator_complaint`
  (`crypto/block/block.tlb` — `validator_complaint#bc`) with a severity
  and a `suggested_fine`, and the complaint passes a 2/3 vote among the
  remaining validators within the post-round complaint window. The fine
  is then deducted from the offline validator's frozen stake by the
  elector contract (`crypto/smartcont/elector-code.fc::register_complaint`).
  Pure absence is, in practice, not a basis for a complaint that clears
  the vote — complaints are reserved for protocol violations such as
  double-signing or producing malformed blocks.

- **Block-level uptime is observable, but it is a soft signal.**
  `BlockExtra.block_create_stats` (see `crypto/block/block.cpp` and
  the liteserver query) records who collated and signed each block.
  This is exposed for monitoring and external accountability, but no
  on-chain code path reads it to deduct stake automatically.

- **Stake recovery is gated by the round window, not by uptime.** After
  a validator's term (`validators_elected_for`) ends, the stake stays
  frozen for `stake_held_for` so any complaint can still be filed. If
  no successful complaint lands in that window, the stake can be
  reclaimed via `recover_stake`, regardless of how many blocks the
  validator missed during the round.

### Recommended upgrade procedure

For an upgrade that preserves the active consensus and VM rules, use the
following procedure for a single validator in a cluster of `N`. For the
release that adds suites 5 and 6 to a running global-version-16 chain, follow the
[coordinated cutover](validator-operator-guide.md#12-rehearse-and-verify-an-ml-dsa-44-to-ml-dsa-87-migration).

```bash
# 1. Stop the validator process (its stake stays put).
sudo systemctl stop tos-validator@<N>

# 2. Upgrade the binaries / config / data as needed. Edit config.json only
#    while the process is stopped (tos-pq-consensus-key bind-node refuses
#    otherwise).
sudo install -m755 build/validator-engine/validator-engine \
                   /usr/local/bin/tos-validator-engine
# ...

# 3. Start it back up.
sudo systemctl start tos-validator@<N>

# 4. Confirm it is producing or signing blocks again.
sudo journalctl -u tos-validator@<N> --since "1 min ago" | tail
lite-client -C /data/tos-global.json -v 0 -c "last" -c "quit"
```

Wait for the old process to exit before starting the new one: while it still
holds `<db>/config.json.lock`, the new engine exits with status 2. Check the
release notes for changed defaults before restarting. Upgrade nodes that are
still catching up first, or let them finish: a release from before queries were
refused at once gives up a saved state at the first refusal of an upgraded node,
loses the part it has and starts again. As another example, retired
consensus databases are now deleted unless
`--disable-validator-consensus-cleanup` is given.

The cluster keeps producing blocks throughout, provided the remaining
online validators still meet the BFT-2/3 quorum
(`tos::quorum_threshold(total_weight)` — see `tos/quorum.h`). For an
equal-weight cluster, this means at most one validator may be offline
in `N=3`, at most one in `N=4`, at most two in `N=7`, and so on.

### What you do lose while offline

The validator does not earn block rewards or any signing fees for
blocks it did not contribute to. This is opportunity cost, not a
penalty against existing stake. Plan upgrades during low-throughput
windows if reward smoothness matters to your operator economics.

### Comparison with BSC-style auto-jail

BSC auto-jails a validator after a fixed number of consecutive missed
blocks and requires a "graceful exit" signal to suppress that behavior
during planned maintenance. TOS has neither auto-jail nor an exit
signal: maintenance is a no-op as far as the protocol is concerned. If
your deployment requires automatic liveness enforcement, that has to
be added on top — there is no built-in equivalent today.

## Related Docs

- [validator-operator-guide.md](validator-operator-guide.md)
- [FullNode.md](FullNode.md)
- [ConfigParam.md](ConfigParam.md)
- [tos-upgrade-process.md](tos-upgrade-process.md)
- [docker/README.md](../docker/README.md)
