# getBlockProduction vectors

Fixed inputs and the exact answer for `getBlockProduction`, for anyone who
implements or checks the method independently.

Every case is a synthetic masterchain state, built cell by cell by the test
support code under `test/ro-interfaces`. No case is a block of a real network.

| Case | What it shows |
| --- | --- |
| `new-member-without-row` | A member of ConfigParam 34 with no statistics row gets `"stats":null`, although the dictionary holds the all-zero total key; the zero key is never listed. |
| `former-member-still-counted` | A validator of an earlier set still has a row; it is not in ConfigParam 34 and is not listed. |
| `shard-count-jump-before`, `shard-count-jump-after` | Two consecutive blocks; one member's shard count rises by five between them. |

## Files

For each case:

- `<case>.json`
  - `block`: the fixed block, as the method writes it.
  - `request`: the JSON-RPC request.
  - `queries`: the lite-server queries the method sends for that block, in
    ascending order of validator id, each with the fields of its answer. The
    proofs are the raw serialized proof bytes in Base64. The answer's block id
    is `block`.
  - `result_file`: the name of the file below.
- `<case>.result.json`: the exact bytes of the `result` member of the
  response. There is no trailing newline; compare byte for byte.

## Regenerating

The files were written by `test-json-rpc-production` as built from commit
`30c1e86ec`:

```
test-json-rpc-production --write-vectors test/json-rpc/vectors/block-production
```

The same program, run without arguments, fails if the stored files differ from
what it generates, if the stored answers do not lead to the stored result, or
if the server does not answer the stored request with the stored result.
