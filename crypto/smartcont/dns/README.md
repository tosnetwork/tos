# TOS DNS Smart Contracts

Smart contracts of the `.tos` zone, vendored in-tree at
`crypto/smartcont/dns/` and ported from the upstream reference DNS contracts
at pinned commit `d08131031fb659d2826cccc417ddd9b98476f814`. The auction,
renewal, release, and resolution state machine is the reference one, with a
single reviewed difference: **the auction start time is chosen when the
contracts are deployed** instead of being compiled into the code. The upstream
repository identity and parity rules are recorded in
`doc/tos-blockchain/DNS.md` §6.1 (in `tosnetwork/doc`); this directory is
the sole home of the `.tos` contracts.

## Contracts

- `func/root-dns.fc` — `.tos` root resolver (masterchain, immutable). Serves a
  single zone and stores one delegated resolver address. A source-level
  adaptation: the upstream root compiles its suffix literals into code, so a
  `.tos` root is necessarily a source change. It does not use the start time.
- `func/nft-collection.fc` — `.tos` Collection / TLD resolver and domain
  minter. Storage carries `auction_start_time`; see below.
- `func/nft-item.fc` — Domain Item with built-in open ascending auction,
  renewal (`last_fill_up_time`), and 366-day release. Stores the
  `auction_start_time` its Collection handed it.
- `func/dns-utils.fc` — shared helpers. `get_min_price` takes the start time as
  an argument; the file also holds the two bounds a start time must lie within.

Item index is `slice_hash` (TVM `HASHSU`) of the label slice and is out of
order; `get_collection_data` always returns `next_item_index = -1`.

## Auction start time

The launch instant is a deployment decision, so it is deployment data: the same
reviewed code can be deployed on a test network with a start time in the past
and on mainnet with the launch instant chosen for it. `1798761600`
(`2027-01-01T00:00:00Z`) is the mainnet candidate used by the committed vectors
and tests; it is not compiled into anything.

Where it lives:

| Contract | Storage | Set by |
|---|---|---|
| Collection | `content:^Cell nft_item_code:^Cell auction_start_time:uint64` (nothing after) | the StateInit it is deployed with |
| Domain Item, before initialization | `index:uint256 collection_address:MsgAddress` | the Collection (StateInit of the deployment message) |
| Domain Item, initialized | `index collection_address owner_address ^content ^domain auction:(Maybe ^Cell) last_fill_up_time:uint64 auction_start_time:uint64` | the body of the Collection's deployment message: `registrant:MsgAddress auction_start_time:uint64 ^domain` |

What it drives, always with the one value:

- the Collection refuses registration with error 199 until `now > auction_start_time`;
- the minimum price decays 10% per 30-day month from it for 21 months, then is
  flat, both at registration (Collection) and at a release re-auction (Item);
- the first-auction duration falls from seven days to one hour in twelve
  30-day steps from it (Item). A re-auction after release always lasts seven
  days.

Why the Item receives it in the deployment message instead of in its initial
data:

- **Address derivation is unchanged.** The initial Item data stays
  `index ++ collection_address`, so every client that derives an Item address
  from the Collection address and the pinned item code keeps working with new
  constants only. The Collection address already separates deployments, because
  the start time is part of the Collection's StateInit.
- **Nobody but the Collection can set it.** An uninitialized Item accepts
  exactly one kind of message, from its `collection_address` (error 405
  otherwise), and the Collection writes its own stored value into that message.
  A stranger who deploys the Item's StateInit first cannot initialize it: the
  message fails with 405 and the account does not become active. After
  initialization no operation replaces the field; a second registration through
  the Collection is refunded without touching storage.
- **An Item cannot disagree with its Collection.** There is no path on which
  the Item computes, defaults, or updates the value; it copies it once and every
  later state update carries it unchanged, including the auction close and the
  release that re-auctions the name.
- **Cost.** 64 bits in the deployment message and 64 bits of Item storage.

Contract-level validation: before dispatching any operation, including the one
in the message that deploys it, the Collection checks that its stored start
time lies in `[1577836800, 4102444800]` (2020-01-01 to 2100-01-01 UTC) and that
nothing follows it in storage. Two paths return before that check, as they do
in the reference contracts, and perform no operation: a bounced message is
ignored, and a message with an empty body is refused. A Collection deployed
with zero, a truncated value, or milliseconds fails with 198 (malformed storage
with 9) and never becomes active. The bounds reject values that cannot be a launch instant; whether a
valid instant is the *intended* one is checked by the deployment tool.

### Get-methods

Every existing get-method keeps its signature and result. Two are added:

| Contract | Method | Result |
|---|---|---|
| Collection | `int get_auction_start_time()` | the start time it was deployed with |
| Domain Item | `int get_auction_start_time()` | the start time of the Collection that minted it; `0` until initialized |

Unchanged: Collection `get_collection_data`, `get_nft_address_by_index`,
`get_nft_content`, `dnsresolve`; Item `get_nft_data`, `get_editor`,
`get_domain`, `get_auction_info`, `get_last_fill_up_time`, `dnsresolve`; Root
`dnsresolve`.

### Exit codes added

| Code | Where | Meaning |
|---|---|---|
| 198 | Collection | stored auction start time is outside the accepted range |

## Building

Requires `func` and `fift` from a TOS build tree (all paths relative to
this directory, `crypto/smartcont/dns/`):

```sh
export PATH="<repo>/build/crypto:$PATH"
export FIFTPATH="$(pwd)/../../fift/lib"
cd func && sh compile.sh
```

`test/funcer.js` is adapted to the TOS fift library naming (`TosUtil.fif`,
`Tomi,` instead of the upstream `TonUtil.fif`, `Gram,`); both use the same
1e9 base-unit scale, so the adaptation changes no test semantics.

## Testing

```sh
./run-tests.sh
```

The script locates the enclosing source tree automatically and expects the
toolchain in `<repo>/build`; override with `TOS_SRC`/`TOS_BUILD` if your
build directory lives elsewhere. It runs the vendored upstream suite (root, collection, item: bids, prolongation,
records, transfer, fill-up, loss, finish, config/governance) against the TOS
toolchain. `test/root.js` is adapted to the single `.tos` zone and additionally
asserts that foreign suffixes (`.ton`, `.t.me`) and prefix-sharing labels
(`tosx`) do **not** resolve. `test/utils.js` `AUCTION_START_TIME` is the start
time the test deployments carry in their storage.

The start-time behaviour has its own cases:

- `test/collection-start-time.js` — two Collections that differ only in their
  start time: registration refused up to and including the start instant and
  accepted one second later; the same label at the same instant priced
  differently; the deployment message carries the Collection's own start time;
  `get_auction_start_time`.
- `test/collection-start-time-invalid.js` — start times outside the accepted
  range, and malformed storage, fail every message that carries an operation.
- `test/item-start-time.js` — first-auction duration from the start time the
  Item was given; a deployment message from any address but the Collection sets
  nothing; an initialized Item's start time cannot be replaced; closing an
  auction keeps it; release and re-auction price from it.

`test/funcer.js` runs one contract's compute phase. The Collection-to-Item
path with a real action phase is covered by
`tosctl/src/node-control/contracts/tests/dns_sandbox.rs`.

`test/mutations.py` removes or alters each start-time behaviour in a scratch
copy of the sources and requires at least one test to fail for each; run it
after changing either the contracts or the tests:

```sh
python3 test/mutations.py
```

The item-code BOC embedded in `test/utils.js` `makeStorageCollection` is the
compiled output of `func/nft-item.fc`, used as collection storage in tests;
after any item-code change, regenerate it from the
`func/build/nft-item-code.boc` written by `deploy/gen-deploy.fif`.

## Deployment artifacts

Run from this directory with `FIFTPATH` set as in the build step:

```sh
fift -s deploy/gen-deploy.fif <auction-start-unixtime> [allow-elapsed] [<collection-content-url>]
```

The start time is required and has no default. The tool

- accepts only a decimal unix time in seconds inside the range the Collection
  itself accepts;
- prints the schedule that start time produces: for each 30-day month, the
  date it begins, the first-auction duration, and the minimum price of the
  most and least expensive tiers;
- refuses (exit code 2, no artifact written) a start time that is not in the
  future on the generating machine's clock. `allow-elapsed` lifts the refusal
  and marks the output with a warning and the current position in the ramp.

The refusal is validation at generation time, not a guarantee about the
deployment:

- The StateInit does not expire and is not bound to a network. Artifacts
  generated with a future start time remain deployable after it, and a delayed
  broadcast or a delayed ConfigParam 4 activation opens registration part-way
  through the ramp, or after it, without `allow-elapsed` ever being used.
- Before a production broadcast, and again before a ConfigParam 4 activation,
  verify the start time embedded in the artifacts (the tool prints it; a
  deployed Collection reports it through `get_auction_start_time`) against the
  time the deployment or activation will actually take effect, and regenerate
  if the ramp would already have begun.
- Nothing binds `allow-elapsed` to a test network. Using it only there is
  operator policy; the tool supports that policy with a warning, not with a
  technical restriction.

It then prints the code hashes and the deterministic Collection (basechain) and
Root (masterchain) addresses, and writes StateInit BOCs under `func/build/`.
The printed root address is the value a ConfigParam 4 proposal must carry; the
code hashes are what the reproducible-build record must pin. The code hashes
depend on the sources only. The Collection address depends on the start time
and the content URL, and the Root address on the Collection address, so
**every deployment with different data has its own Root address**.

Because the Collection address is deployment data, nothing that talks to a
network may compile it in. The explorer indexer and the domains web
application take it from chain at the block they read: ConfigParam 4 names the
Root, the Root's `dnsresolve` answer for the `.tos` zone (query `tos\0`,
category 0) names the Collection, and the Collection reports its start time
through `get_auction_start_time`. When ConfigParam 4 is absent, the Root is not
deployed, or its answer is not a delegation, they index and prepare nothing and
say why. The `nodectl domain` commands take the Collection as an explicit
argument, or the Root from ConfigParam 4. Only the Item code hash and depth,
which are the same for every deployment, are pinned in code.

Deploy the Collection with a fill-up body (`0x370fec51`, query id): its
`recv_internal` reads an operation from every message.

`deploy/gen-vectors.fif <auction-start-unixtime>` prints the cross-language
vectors for one deployment as JSON; the committed corpus
(`domains/packages/protocol/test/vectors.json`, `test/testdata/tip-1-dns-v1.json`)
is the output for `1798761600`.

Current code hashes:

| Contract | Code hash |
|---|---|
| Root | `e8e8a3bef546ec2dc8f7cfbe140045f264e200b808c2b8a78bd1c369442f7934` |
| Collection | `793571d79ddb7d5ebd7914ca37abe5c422f69ef91bf27cf015f33b8a40537ffe` |
| Domain Item | `1192a0cbe8c81e4b60a9b1ef3b37f3a3cc0edd31e7b83da1ecaba9fad7a4ff16` (depth 12) |

## Upstream parity

`./check-upstream-parity.sh` compares this directory against the pinned
upstream commit and reports any new upstream commits that need review; CI runs
it on every change to this directory and weekly. It requires

- `func/op-codes.fc`, `func/params.fc`, `func/stdlib.fc` to be byte-identical
  to the pinned commit;
- `func/dns-utils.fc`, `func/nft-collection.fc`, `func/nft-item.fc` to differ
  from the pinned commit by **exactly** the patch committed as
  `parity/<file>.diff`: one line more or less fails the check.

Before every release, re-compare against the upstream repository's `main`
branch (pinned in `doc/tos-blockchain/DNS.md` §6.1) and account for every
source difference. The intended full diff is:

| File | Difference | Recorded in |
|---|---|---|
| `func/root-dns.fc` | single `.tos` zone (source adaptation, same semantics) | reviewed source |
| `func/dns-utils.fc` | no compiled `auction_start_time`; the two start-time bounds; `get_min_price` takes the start time as its third argument | `parity/dns-utils.fc.diff` |
| `func/nft-collection.fc` | `auction_start_time:uint64` in storage, strict storage parsing, range check (198), start time passed to `get_min_price` and written into the Item deployment message, `get_auction_start_time` | `parity/nft-collection.fc.diff` |
| `func/nft-item.fc` | `auction_start_time:uint64` appended to storage, read from the deployment message, carried by every state update, used for the first-auction duration and the release price, `get_auction_start_time` | `parity/nft-item.fc.diff` |
| `func/compile.sh`, `deploy/`, `parity/`, `test/` | toolchain, deployment, zone adaptation, start-time tests | — |

An intended change to one of the three patched files is made together with its
patch (`UPDATE_EXPECTED=1 ./check-upstream-parity.sh`), so the review sees the
difference from the reference as well as the difference from the previous
version. Anything beyond this list is a semantic fork and requires its own TIP,
review, and vectors.
