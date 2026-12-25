# Node build record vectors

Fixed inputs and the exact outcome for the node build record, for anyone who
implements or checks its rules independently. The specification is
[doc/node-build-record.md](../../../../doc/node-build-record.md).

Every identity, hash and time in these files is made up. No case is a record
of a real network or of a real validator.

Byte strings are lowercase hexadecimal. Integers are JSON numbers, except
weights, which are decimal strings because they are 64-bit. A verdict is
`accept` or the name of the first rule the input breaks.

## Files

### `encoding.json`

The 112-byte encoding by itself: the checks that need nothing but the bytes
(rules 2 and 5 of the specification).

- `constructor`, `record_size`: the constructor as a number, and 112.
- `cases[]`: `name`, `note`, `payload`, `verdict`; an accepted case also has
  `record` with the six fields. Encoding `record` gives `payload` back.

It covers the byte position of every field (case `sample`), the unknown
commit, the ends of each range, any `client` value, lengths 0, 3, 111, 113 and
224, a wrong constructor, a non-zero byte at each end of the padding, and
which field is reported when several are wrong.

### `acceptance.json`

The acceptance function, one call per case.

- `entry`: the facts of the delivery. `broadcast` is the kind of broadcast and
  only `simple` passes; `source_key` is the type of the sender's public key
  and only `ed25519` passes; `signature_length` and `flags` are numbers.
- `sender`: the sender's transport identity.
- `payload`: the bytes delivered.
- `view`: the receiver's `zero_state_file_hash`, its clock `now`, and the
  members of the `previous`, `current` and `next` sets, each a list of
  `validator_id`, `adnl_id` (the member's transport identity) and `weight`.
- `stored_issued_at`: the `issued_at` of the record already held for the pair
  (`validator_id` of the payload, `sender`), or `null`.
- `verdict`.

Every rule has cases that pass it and cases that stop at it, with its
boundaries: a clock 60 and 61 seconds either side of `issued_at`, a held
record one second older, equal and one second newer, a pair in each single
set, the halves of two different members, and one transport key on two seats.
Further cases break two rules at once and expect the earlier one, which fixes
the order of the rules.

### `cache.json`

The cache, as scenarios. `capacity` is the number of seats. Each scenario
starts from an empty cache for `zero_state_file_hash` and applies `steps` in
order:

- `"op": "set_members"`: replace the sets with `current`, `next` (`null` when
  the next set is not decided) and `previous`. Afterwards the cache has
  `seats` admitted seats, `left_out` pairs that did not fit, the flag
  `incomplete`, and `records` held records.
- `"op": "offer"`: offer `payload` from `sender` through `entry` at clock
  `now`; the result is `verdict`.
- `"op": "seats"`: read the set named by `set` at clock `now`. `seats` is
  `null` when that set is not decided; otherwise it lists every admitted
  member in the set's order with its `state` (`fresh`, `stale`, `none`) and
  its `record` (`null` for `none`). `summary` is the summary of that reading:
  `total`, `none` and `stale` as seats and weight, then the fresh seats per
  `supported_version` in ascending order and per build in ascending order of
  (`client`, `commit`).

| Scenario | What it shows |
| --- | --- |
| `next-set-shares-a-transport-key` | The current and next sets coexist and one transport key sits on a different validator in each. Each record goes to the seat its `validator_id` names. |
| `handover-and-late-record` | A key block moves the next set to current and the current set to previous. A record the old seat issued before the key block arrives afterwards and stays with the old seat. A seat that leaves all three sets loses its record, also if it returns. |
| `cold-start` | Without sets nothing is a member. With sets and no records every seat is `none` and the summary lists no version and no build. The first acceptable record is kept even if it is not the sender's latest. |
| `same-pair-continues` | A validator that keeps its seat and key across sets keeps its record; the pair takes one seat however many sets list it. |
| `fresh-until-1800-stale-from-1801` | `fresh` at `issued_at + 1800`, `stale` at `issued_at + 1801`, counted from `issued_at` and not from the time of receipt. |
| `summary-buckets` | Seats and weight side by side; a `stale` or `none` seat is in no version and no build; the unknown commit is its own build. |
| `one-seat-too-many` | 64 different pairs for 63 seats: admitted in the order current, next, previous; the last one is left out, counted, and its record refused. |

## Regenerating

The files were written by `test-node-build-record` as built from commit
`4475d862f`:

```
test-node-build-record --write-vectors test/nodeinfo/vectors/record
```

Every expected verdict, state and summary in them is stated by hand in that
program's tables; none is copied from what the library returned. The same
program, run without arguments, fails if the stored files differ from what it
generates, and it reads the stored files back and runs every case in them
through the library.
