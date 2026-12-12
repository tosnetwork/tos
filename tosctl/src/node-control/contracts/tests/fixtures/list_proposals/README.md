# `list_proposals` answers from a running node

Both files are `runGetMethodStd` responses from the local development
network's node 1 (`http://127.0.0.1:8011/`) for the configuration contract
`-1:5555555555555555555555555555555555555555555555555555555555555555`, requested
with an empty stack. They pin how the node's serializer renders the getter's
result: `null()` (no proposal registered) as an empty `tvm.stackEntryList`, and a
non-empty cons list of `[phash, proposal]` pairs as nested two-element
`tvm.stackEntryTuple`s ending in that same empty list, never as a list.

The captures predate the JSON-RPC envelope without an `ok` member: each file is
the captured bytes with the leading `"ok":true,` member removed, nothing else
changed. The SHA-256 below is of the file as stored.

| File | Masterchain block | SHA-256 |
| --- | --- | --- |
| `empty-live.json` | 125669 | `eafcdbfb923aa23201b1474272c7b46aadd515ec205ac03deec325976c8dd412` |
| `two-live.json` | 127595 | `18dbe430c6f42440f534f3dabe5fbbf74ccbde0e43d3001eadadac212deccf37` |

Between the two captures, two proposals were registered for this purpose with
`tosctl vote offer create --param <p> --remove --expires-in 1000000 --wallet <w> --yes`
from a scratch masterchain wallet: non-critical removals of the unused
parameters 1000 (hash
`472b34cc4214f8c3d028bc1f47dcc7d8c2e040b093a9b32f4afe2485be597cc9`, expiring at
1792326266) and 1001 (hash
`caf342eb8fdd9adc97379f44c7740735097dd210430f79dc410a3690639888f0`, expiring at
1792326268). No vote was cast; voted lists are covered by the sandbox
(`tests/config_list_proposals_sandbox.rs`). These are public chain data from a
disposable development network; nothing in them is secret.

## `config-code.boc`

The configuration contract's code as the generated zerostate deploys it
(representation hash
`0832a7de3e0e31d0a8ef5570c269615254c670f25065b8bce67634494c447e03`; file SHA-256
`2bf0cfb04d55f0c418031b41d1e7074d64ddac5dc32110cffae0ab10fb514f6c`), serialized the
way an account query returns it. The stored-state reader also accepts the previous
Config revisions with the same storage layout. `config_list_proposals_sandbox.rs`
checks this fixture against a generated zerostate.

## Read-path limits and measurements

The proposal getters are read on a dedicated worker thread behind a JSON depth
preflight, and only flat results leave it
(`src/config_contract/proposal_transport.rs`).

| Limit | Value | Where it comes from |
| --- | --- | --- |
| Response body | 1 MiB | the HTTP client's transport limit |
| JSON depth | 19,724 levels | 3 levels per 160-byte voter cons cell, the cheapest nesting a decodable answer can buy, plus 64 |
| Workers | 2, 30 s admission | taken before any response of the read is buffered (the checkpoint included), released when the worker ends |
| Worker stack | 128 MiB release, 256 MiB debug | measured need of the whole pipeline: 5.9 MiB release, 34.6 MiB debug |
| Getter gas | 300,000 on the node | `list_proposals` runs out of gas (exit -14) at about 130 proposals |

Stack needs come from `measure_worker_stack` and timings from
`measure_refusal_times` in `tests/proposal_read_workers.rs` (run with
`--release --ignored --nocapture`), rustc 1.97.1, release profile, one local
read each including the HTTP round trips, median of five:

| Input | Bytes | SHA-256 | Outcome | Median |
| --- | --- | --- | --- | --- |
| deepest valid answer (6,428 voters) | 1,048,390 | `8c6e4d8741890cca190a40979124e7b853876459a784d1e21eb3a0bcccdbe6e1` | decoded | 150 ms |
| malformed, at the depth limit | 39,802 | `74eed4c2542706d1224ab31c3f4746e9e7e207a85af8374200f3345956dcbe07` | refused | 127 ms |
| deep valid prefix, cut at 90 % | 943,551 | `61fde8467a5d4e8ffcfb1b436cdffedd7478370d887952f37f84e9a4731c71ae` | refused | 481 ms |
| deep stack conversion, refused by the decoder | 1,044,920 | `8beb7f0cff07a2f19b615e4bb4f30054162907c659d07ab3bda9b91bb9f5b86e` | refused | 153 ms |

The duplicate-key check keeps an ordered set of the keys seen. For an unused
object of 60,000 distinct keys inside a list answer (`wide_object_answer`,
650,636 bytes; 650,647 with the last key repeated, which is refused), the whole
read takes 119 ms (97 ms for the refused one) in release; with the earlier
linear scan of previous keys it took 5.3 s (6.1 s).

These are recorded, not gated: the tests assert each refusal's reason and run
under a 300 s watchdog for hangs.

Capacity: the getter serves at most about 130 small proposals before it runs out of gas;
the stored account is far more compact (a minimal proposal adds about 110 bytes
to it). No state bound exists in the contract, so a dictionary too large for
both representations is an explicit error. Paginated or incremental state reads
are the remaining capacity work.

The config-code fixture follows the contract: ConfigParam 48 monotonic AUTH policy
validation, the removal of the `seqno` getter and the removal of the ConfigParam 47
controller-policy rules each changed the code without changing the proposal storage
layout. The ML-DSA-87 calibration changes the bytecode again through the shared
validator-vote fee. ML-DSA-65 extends suite admission and vote verification with
the same proposal storage layout. The v17 suite assignment uses ID 5 for ML-DSA-65
and ID 6 for ML-DSA-87 while preserving the layout again. The decoder accepts
six Config code hashes, including the earlier suite assignment for archived state.
The genesis-code test checks both hash membership and exact BOC bytes.
