# getValidatorNodeInfos vectors

Fixed inputs and the exact answer for `getValidatorNodeInfos`, for anyone who
implements or checks the method independently. The method and every field of
its result are specified in `doc/openapi.yaml`; the record, the cache and the
lite-server query are specified in `doc/node-build-record.md`.

Every case is synthetic: the validator ids, the network and the commits are
made-up values, and no case is the reading of a real node.

| Case | What it shows |
| --- | --- |
| `three-states` | `fresh`, `stale` and `none` in one set; a record exactly 1800 seconds old is fresh and one 1801 seconds old is stale; an unknown commit (`null`), an unregistered and a negative client number; the stale and the absent seat are counted under no version and no build. |
| `sets-not-loaded` | The node has not loaded the validator sets: `cache_warm` false, `key_block_seqno` and both sets `null`. |
| `not-yet-warm` | The sets are loaded and the node has received for 659 seconds: the seats are listed and summarized, `cache_warm` is false. |
| `warm-at-660` | The same cache one second later: `cache_warm` is true and nothing else differs. |
| `received-at-bounds` | Records received exactly 60 seconds after and exactly 60 seconds before their `issued_at`: both are good answers. |
| `empty-cache` | The sets are read and no record is held: every seat `none`, no version and no build listed. |
| `next-set-shares-a-transport-key` | The next set is decided; a record shows only on the seat of its own pair although another validator sits on the same transport key in the other set; the two sets are summarized apart. |
| `next-set-empty` | A decided next set without members is a set with no validators, not `null`. |
| `incomplete-unlisted` | Members that name no seat: `incomplete` true, `unlisted` 2. |
| `incomplete-left-out` | A member that found no room in the cache: `incomplete` true, `left_out` 1. |
| `error-summary-overflow` | A weight sum that does not fit 64 bits is an error, not a capped figure. |
| `error-set-over-member-limit` | A set of 22 seats, above the limit of 21, is an error, not a cut list. |
| `error-received-at-61-after`, `error-received-at-61-before` | The answer of `received-at-bounds` with one receive time a second further from its `issued_at`: the answer is refused whole. |
| `error-backend-without-the-query` | The node does not know the query and answers it with an error: the method answers an error, not an empty success. |
| `error-backend-not-ready` | The node is not in sync: a retryable error. |

## Files

For each case:

- `<case>.json`
  - `description`: what the case shows.
  - `request`: the JSON-RPC request.
  - `query`: the one lite-server query the method sends. It has no fields.
  - `answer.bytes`: the answer to it, the raw serialized bytes in Base64.
  - `answer.fields`: the same answer field by field, for a reader that does
    not parse the bytes. 256-bit values are lowercase hex here; a commit is
    its 40 hex digits, the unknown commit forty zeros. `sets_seqno` null
    means the sets are not loaded. For the two backend error cases the
    answer is a `liteServer.error` and `answer.error` gives its code and
    message instead; the two `error-received-at` cases give the bytes alone.
  - `result_file`: the name of the file below; or
  - `error`: for a case that ends in an error, the `reason` and `retryable`
    of the error's `data` and the JSON-RPC `code`. The message is not fixed.
- `<case>.result.json`: the exact bytes of the `result` member of the
  response. There is no trailing newline; compare byte for byte.

The state of a seat is not in the answer: it follows from the record's
`issued_at` and the answer's `now`.

## Regenerating

The files are written by `test-json-rpc-node-infos`:

```
test-json-rpc-node-infos --write-vectors test/json-rpc/vectors/validator-node-infos
```

The same program, run without arguments, fails if the stored files differ from
what it generates, if the stored answers do not lead to the stored result or
error, or if the server does not answer the stored request with the stored
result or error.
