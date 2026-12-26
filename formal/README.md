# Formal verification

What the consensus must never do is decide two histories. This directory proves that one session of
one validator set cannot, under stated assumptions, and ties the proof to the code that runs.

A proof about a model says nothing about a node, and a check of a node's source reaches only
bounded inputs. So the work is split where each method is strong:

| Layer | Method | Reach |
| --- | --- | --- |
| The protocol | Lean 4 proofs (`lean/`) | any committee, any weights, any schedule, any length of run |
| The arithmetic and rules in the source | model checking of the source itself (`esbmc/`; Kani in the Rust node) | every 64-bit input |
| The link between them | complete tables printed by the proved definitions (`vectors/`) | every state of a slot |

Both nodes read the same tables in their unit tests, so each is held to the proved rule and
through it to the other.

## Run

    python3 formal/check.py

needs `lake` (Lean, version in `lean/lean-toolchain`) and `esbmc` 8.9 on `PATH`; the versions and
checksums CI uses are in `.github/workflows/formal.yml`. The tables are replayed on the node's
decision log by `test-signing-ledger`. To print them again after changing a definition:

    cd formal/lean && lake build && .lake/build/bin/vectors decision-log > ../vectors/decision-log.txt

A changed table is a changed protocol: update the Rust node's copy in the same step.

## What is proved

Assume Byzantine validators hold less than one third of the weight, and signatures cannot be
forged. Then in every run (`lean/Simplex/Protocol.lean`):

- **Agreement** (`agreement`): of two finalized candidates one is an ancestor of the other or they
  are the same. A slot finalizes one candidate (`finalized_unique`) and a finalized slot is never
  skipped (`finalized_not_skipped`). Candidates and their parents are those of one session with one
  committee; handing over to the next committee, and the block a candidate stands for, are not in it.
- **Nothing is lost** (`notarized_extends`): whatever is notarized after a finalized candidate
  descends from it.
- **No slot gets stuck** (`can_skip`, `slot_settles`, `parent_exists`): an honest validator can
  always skip a slot it has not voted to finalize; once an honest quorum has done one or the other
  the slot is notarized or skipped; and then there is a parent for the next one. It does not say
  that a quorum ever votes, nor that anything is finalized: a session that skips every slot
  satisfies it.

For one validator over any number of crashes (`Journal.lean`, `Release.lean`, `Signer.lean`):

- **It never signs two conflicting votes** (`never_signs_conflict`): the decision is durable before
  a signature exists (`signed_is_durable`). This is what the protocol proof assumes of an honest
  validator (`log_admits_free`).
- **A signature leaves the node only when it is durable itself** (`released_is_stored`), so a vote
  leaves with one signature only, over all restarts (`released_once`). A node that releases it
  earlier can send two (`early_release_is_unsafe`).

These are proofs about a model of the signing path. The nodes are held to the order by tests that
fail a write or cut the process at each boundary: `test-health-actions signed-failure` here, the
signing coordinator's tests in the Rust node. Both were seen to fail with a release planted before
the second write.

Of the source, for every 64-bit weight and on both compiled paths of `tos/quorum.h`: the threshold
is exactly the least weight of two thirds, `has_quorum` is the same test, and a weight is added to
a sum exactly or refused. The two nodes define `has_quorum` alike where it is used: for a total that
is not zero and a signed weight within it.

## Transfers

`lean/Transfer/Rules.lean` states what one transaction of an account does with money: import of an
external message, rent, credit, gas, one sent message, and a bounce. Accounts may be on different
chains, each with its own prices. For any prices (the first part of a fee being at most the whole),
balances, rent, gas and message sizes, and any set of different addresses:

- **Money is conserved** (`run_conserves`, `Net.Step.conserves`, `Net.Path.conserves`): balances,
  messages in transit and fees add up to the same sum after every transaction, in any order of
  delivery between any accounts. Every fee is counted once; accounts are counted by address, so a
  transfer to oneself is one account. When nothing is in transit the accounts have lost exactly
  the fees (`Net.Path.settled`).
- **Each path does what it should** (`Transfers.lean`): a sent transfer carries the whole amount
  when the wallet pays the forwarding fee, and the amount less that fee when the fee comes out of it; an
  unfunded one sends nothing and costs only import, rent, gas and a fine per cell of the message; a
  refused message changes nothing; a delivered one gives the receiver the amount less rent and gas;
  a failed one returns what is left after gas and the forwarding fee, and what was returned cannot
  bounce again; a failed one that may not bounce stays with the receiver. These theorems assume the
  balance covers the rent.

- **The steps fit together** (`Journey.lean`). The proofs over the source take one transaction and assume things of what it starts
  from. If all the money of a network fits an amount, then before every transaction what the account has and what
  the message brings fit one together (`Net.Path.fits`), and what came back never comes back again
  (`Net.Path.returned_once`). A failed transfer from the first transaction to the last costs both accounts the fees of the
  three transactions and what was left of the two forwarding fees, and nothing else (`failed_transfer`, `there_and_back`);
  one that arrives costs those of two (`arrived_transfer`). Another currency is whole again at the sender (`whole_again`). These are
  theorems of the rules. That the first transaction of the nodes follows them is only proved as far as the single send below.

`Witness.lean` follows a transfer to its end on each main path, so the assumptions can be met. Conservation alone would accept a wrong fee as long
as it is counted; what each fee is follows from the path theorems and from the replay.

`transfer/replay.py` holds both nodes to these rules in 43 cases, with the configuration (version
17) and wallet code of the local network, in both workchains and between them. `transfer/paths.py`
lists the cases with what each asks for and what the protocol prescribes for it: exit code, action result, bounce and
whether the transaction aborts, in every step, and the wallet's sequence number at the end.

- Each node starts from the same snapshot and continues with its own accounts and messages. As both
  must agree on every hash, each step is also a comparison on equal inputs.
- Every balance, fee, message and result must equal what the Lean definitions compute.
- Both nodes must produce the same transaction, account and message hashes.
- Each case is read back from its signed message and accounts and must be the transfer it is called:
  receiver, amount, mode, sequence number, size, chains and path. No case can stand for another one;
  each run tries every pair.
- The configuration and the wallet code are pinned by hash: the two chains have different prices, so a
  transfer between them shows whose prices are taken.
- `--keep DIR` keeps what each node is asked, written before it is asked, and its answer as it came.
- A refusal counts only with its reason. An error inside a node or its driver fails the run. For a
  message whose import is not paid the C++ node says only that it did not take the message in; that
  the money is short follows from the rules, and the Rust node names it.
- Both nodes run without libraries and without previous blocks; the time, logical time and random
  seed of each step are fixed.
- Each run shows that it can fail: an expected balance one unit off must be reported at its case,
  step and field. `--control` makes the whole run fail that way.

`transfer/results.json` keeps the outcome; with `--partial` the sides that are present are held to
it, which is how CI checks the rules and each node in different jobs. The Rust node keeps a copy of
both files.

    uv run python formal/transfer/replay.py --rules formal/lean/.lake/build/bin/transfers \
        --emulator BUILD/emulator/libemulator.so \
        --reference-cli BUILD/test/conformance/conformance-ref-cli \
        --executor RTOS_TARGET/release/examples/txn_execute

`vectors/fees.txt` puts the forwarding, gas and rent formulas at their boundaries: 982 combinations of prices, sizes and
amounts, printed by the definitions the theorems use. `test-fee-table` here and a test in
the Rust node's `block` crate hold the functions both nodes charge by to every row, so a cell or a
bit too few is seen at any of those sizes, not only at the sizes of the 43 cases. The fine for a message
that is not sent is checked by the cases only.

The gas used, the rent basis and the size of the message are inputs of the rules, not results. They are frozen
in `transfer/cases.json`, and both nodes must observe the same. The rules are proved for all
inputs; that the nodes follow them is shown for these cases, and for receiving also by the random runs
described below. Accounts frozen or deleted for debt are in the rules of receiving, not in the cases. Extra currencies, special
accounts, the burn address, several actions in one transaction, and messages above the size limits
are outside the rules, and so is the collection of forwarding fees by the block. No model checker has read the nodes' transaction code: a step that both
nodes get wrong only for a transfer unlike those in the cases would not be seen here.

### One attempt of a send

`crypto/block/send-settlement.h` computes what a plain send comes to: how many cells of the message the
funds let the node read, whether its size is allowed, the fee and its first part, what is debited, what
arrives, what a refusal is fined, and the running amounts of the action phase after it. On targets with
unsigned 128-bit arithmetic, `transaction.cpp` uses these functions for eligible single v17 sends.
It retains the previous handler for other sends and for trials that request fallback.

- `lean/Transfer/Settle.lean` states the steps that concern money and proves that they are `send` of the
  transfer rules for every price, balance, value, mode 0 to 3 and message within the cell limit
  (`settle_is_send`).
- `lean/Transfer/Attempt.lean` adds what `send` does not have: the limits on the size of one message and
  of all messages, laying a message out again, and the running amounts. An attempt that meets no limit
  has the amounts and the message of `send` (`attempt_is_send`), and so has one whose reader stopped for
  lack of funds, whatever it had counted by then (`stopped_is_send`). A message above a limit on one
  message is refused before any question of money (`size_comes_first`); the limits on all messages come
  after it. An end takes no more than the balance and loses nothing (`attempt_sound`,
  `finish_conserves`), and the first layout that comes to an end decides, be it sent or refused
  (`firstEnd_is_first`).
- `lean/Transfer/Printed.lean` writes those definitions as terms of a small language, proves that the
  terms mean them (`settle_is_printed`, `attempt_is_printed`, `finish_is_printed`), and prints them as
  C++ and Rust into `rules/`. `check.py` refuses files that are not what it prints. The printer itself is
  not proved; it writes one operator for each constructor.
- `esbmc/settlement.cpp` proves each function of the header equal to its printed rule, for every price and
  amount in `in_range` and running totals below 2^126. No amount overflows there. For any amounts at
  all, a book is changed by exactly what the end says, without wrapping, or not at all
  (`nothing_wraps_unseen`).
- `vectors/settlement.txt` and `vectors/attempts.txt` hold the same definitions at 8274 and 2688 points and
  `test-send-settlement` replays them, as a check that does not pass through the printer or the model
  checker.
- What a reader counts, whether a message fits a cell, the bits of its root, and the layouts a node tries
  are inputs. A node that runs out of layouts, and undoing the action phase, are not covered.

The Rust node has the same functions, with its own proofs and a copy of the tables.

### Receiving, and what comes back

`lean/Transfer/Receive.lean` states what a message does to the account it reaches, up to the bounce:
rent, including rent owed from before and rent that stays owed; the credit; how much of the value is
left to buy gas; the gas; the fine of an action phase that failed; and the value and fee of the message
that goes back, if what remains pays for it.

- These amounts are those of `run` in the transfer rules, for a contract that fails and for one that
  never starts (`received_is_run`, `received_is_skipped`), so nothing is lost (`received_conserves`).
- What goes back is never more than what came (`returned_within_value`).
- After a bounce the account holds what it held before less the rent (`bounced_restores`). The two nodes
  get there differently: this one takes each amount off in turn, the Rust node puts the old balance
  back. The theorem says that both are the same number.
- An account that cannot pay its rent is frozen above one limit if it has a contract that runs, and
  deleted above another if it has none and holds no extra currencies (`Debt.lean`). Who pays is kept
  (`payer_is_kept`), and who is frozen or deleted has paid all of its TOMI, so that none goes with it
  (`changed_has_nothing`). A frozen account may still hold extra currencies. That is at the end of the storage phase: the value of a message that is credited
  after it is not in this theorem. The printed rules are the same (`fate_is_printed`).
- A message that succeeds keeps what its actions leave (`Succeed.lean`). What they send away and what they
  pay are two free amounts, and money is conserved for all of them (`succeeded_conserves`). With no action and
  with one send this is the transaction of `run` (`succeeded_is_run`, `succeeded_is_send`), so the rules
  of a send give both amounts. The same printed rules make it up (`succeeded_is_printed`).
- Every other currency goes its own way (`Extras.lean`): what a failed message brought goes back whole with a bounce
  that is sent and stays with the account otherwise, and nothing is taken for fees (`carried_conserves`,
  `carriedOn_conserves`). It goes back only with a message (`back_has_a_message`), and an account that is deleted for
  its debt held none (`deleted_held_none`).
- The definitions are printed as `rules/receive.h` and `rules/receive.rs`, as for a send
  (`received_is_printed`).

`test-receive-rules` draws accounts, messages, prices, rent, gas and fines at random, up to the widths a
block can hold, runs them through the real storage, credit, compute and bounce phases in the order of a
block producer, and compares every balance, fee, debt and returned value with the printed rules,
and checks that a bounce goes to the sender. It also sets the balance to where it just pays the rent, and the value of a returned message to the gas and to the least that pays
for the bounce, each with one unit less and one more. It prints how many
transactions took each path and fails if one was not taken. The Rust node runs whole transactions
against the same printed rules. `test-receive-rules CASES SEED` runs a larger sample.

`esbmc/receiving.cpp` proves the same of the source. `check.py` takes `prepare_storage_phase`,
`prepare_credit_phase`, the booking of the fine of a failed action phase, the money part of
`prepare_bounce_phase`, and the order of the phases in both `collator.cpp` and `validate-query.cpp`,
unchanged; a boundary that is missing or not unique fails the check. The end of
`prepare_action_phase`, from where no action is left, is among them. Twenty-four proofs, one for each way to
fail and one for success, with and without the bounce flag, in the order of the producer and of the validator, hold the rent
collected and owed, the credit, the funds and value the contract sees, the final balance, the total
fees, the fees of the action phase and what goes back to the printed rules. They are for every balance, value, debt, rent, gas charge and fine
of 120 bits, where balance and value together, and debt and rent together, stay below 120 bits, and
every price of a bounce below 2^63: the node compares that price as a signed number. They hold for both
limits on debt, for an active, an uninitialized and a frozen account, with and without extra currencies
on the account, and prove its state after the storage phase. The message brings any amounts of other currencies too. In the
model a dictionary of them is two amounts below 2^120: that of one currency, whichever it is, and what the rest come to.
This rests on what `add_extra_currency` and `sub_extra_currency` do, which was read and not proved: they add and
subtract currency by currency and keep no entry for an amount of nothing. That needs both to have none before; the node
checks this of an account when it unpacks it, and of a message before its transaction is made. What the actions of a success leave of them is
an input, no more than there was. Both callers
collect rent from a frozen account too (`force_collect`), and so the branch that spares one below the
limit for deletion is not covered. That the actions of a success took from the balance what they
sent and paid, and that only a send of all that there is asks for a deletion, is assumed; whether a
state is above its limits is an input, and the code, data and libraries that are then put back are proved. Not covered is
the index of an action that is told with a failure; what is written back at the end is not in them, nor how the limits are read from the configuration, nor a check of the limits that
fails for another reason than a state above them. They are of version 17, with
due payments and action fines enabled. The proofs run in unbounded integers, and every amount is shown
to stay below 124 bits, so that no sum wraps. Such integers do not see an unsigned number being cut to
fewer bits, so seven of the proofs, which together run every part of the text except the order of the
validator, are repeated with the real widths. Each proof also has to reach its hard case, and planted
errors in every part have to be refuted. For each receiving and price control, ESBMC 8.9
must exit with status 1 and report the exact expected assertion under the matching source file
and function. Reachability requires the failure of `!hard_case` itself.
The account may also not be there: the end of the constructor, which takes it as one without a state, is among
the text. It then holds nothing and accrues no rent, but can owe what one that was deleted before in the block left behind.
Eighteen more, for the same six endings by either order of the phases, take an external message and a
special account. The account pays for an external message before its rent, which `importing_is_printed` ties to the
rules, and a message that it cannot pay for, or does not accept, or that finds nothing to run, makes no
transaction. There is no credit and nothing goes back. A special account pays neither for the message nor new rent; it is
neither frozen nor deleted for its debt, and a debt that it cannot pay stays as it was. The limits on a state
are not applied to it, so a state above them is a success there. Its gas is any amount here, although the node
charges it none, and that an external message has no value is assumed. They take the text of
`unpack_input_msg` from where the price is known: the count of the message, its limits, which chain sets the price, accounts of
another machine, and the value that is burned at one address are not in them.

`esbmc/prices.cpp` proves `compute_fwd_fees` and `get_first_part` with the 128-bit number of `tdutils`,
for all 64-bit prices, 32-bit sizes and results below 2^64, and `compute_gas_price` for prices and
amounts of gas of 32 bits and a flat price below 2^63, which the node adds as a signed number.

`Transfer/Rent.lean` says what the rent is when the prices change: every second costs what the price in
force in that second says, and the sum is rounded up once. The nodes add up the time of each price
instead. `charged_is_accrued` proves that this is the same for any number of prices, `accrued_is_due`
that with one price it is the rent of the transfer rules, and `accrued_split` that a payment in between
never makes the rent less, and at most one unit more. `esbmc/rent.cpp` holds `add_partial_storage_payment`
and `StoragePrices::compute_storage_fees`, unchanged, to these rules in two steps. One proves what a
price comes to in any seconds, for prices below 2^40, cells and bits below 2^48 and any sum before it
below 2^124. The other takes any amounts below 2^121 for that, which is what those widths allow, and
proves which seconds each price gets, for up to eight prices and all times, and that the sum is rounded
once. A special account, and one that has never paid, owe nothing; `Account::compute_storage_fees`, which says
which of them an account is, is among the text. Both are in integers and are repeated
with real widths, the first where cells, bits and seconds have at most one bit set, the second for up to
three prices, so a number that is cut only from the fourth price on is not seen. That the pieces make the whole is by reading: the second passes the storage and the chain
on to the first, which is asserted. The wide number and the list of prices are models, and the prices
come in the order of their start, as the dictionary has them.

What is a model there: the wide number, `CurrencyCollection`, the phase records, the compute phase, which
charges any fee the balance covers, and the action phase up to where it books its fine. The size of
the message that goes back is any size. The fee for storage is any fee there; `esbmc/rent.cpp` proves its amount. There the message that goes back is proved up to its value and fees;
what is in it follows.

`Transfer/Returned.lean` says what a returned message is made of. Four forms of its body depend on two
flags of the message that came and on the configuration: none, a mark and the start of the body, or a
mark, the body or its root in a cell of its own, and what became of the message. The message
always fits in a cell with the rest below it (`always_fits`), the new form always stays in the root
(`told_in_root`), and the short one need not (`short_may_leave`). The rules are
printed as `rules/returned.h` and `rules/returned.rs`. What is in each field and in which order, and what is
paid for, are not in the rules but in the proof over the source.

`esbmc/returned.cpp` holds all of `prepare_bounce_phase` but its log, and the lines that read the two flags, to these rules, with real
widths. Fifteen proofs, one for each form and for a message that did not run, that ran and failed, and whose actions
failed, prove every field of the header and the body in order, which cells are counted for the price
(those below the body, and at version 12 the extra currencies), that this count is what is recorded and charged,
where the body is put, and that a message that is not sent changes no amount. They are for every body, every amount
below 2^119, every price below 2^63 and versions 12 to 17. What is left of the value is taken for what came, although it can be less after a burn. The flags are those that inbound messages may have. Cells are models: a builder keeps what is written to it in order
and must not be given more than a cell holds. The two addresses have 267 bits, the cells below the body are not looked into, and
how many cells the price counts is any number. Extra currencies are one bit and one cell; that their
amounts come back is not covered. Reading the message, checking and rewriting the address and the final encoding of a cell are inputs, and
so is how much of the body comes back: the lines that take the 256 bits from the configuration are not in it. Whether a
cell is an ordinary one is not looked at.

`Transfer/Kept.lean` says what a transaction leaves of the account: nothing, a balance without a state, the hash
of a frozen state, or the state. An account that is gone held nothing (`nothing_is_lost`), and what is written of
a frozen account always waits for the state it was frozen with (`way_back`), also where the hash is left out because it is the
address. The rules are printed as `rules/kept.h` and `rules/kept.rs`.

`esbmc/kept.cpp` holds `compute_state` and `commit` to them, with `deactivate`, `forget_addr_rewrite_length` and `store_acc_status`.
Five proofs, one for each thing the phases can leave (a deleted account, one without a state, one that froze just now or
before, an active one), prove every field that is written and its order, the state a frozen hash is made of, the status that the
transaction tells, and what the next transaction of the block finds, for amounts below 2^120 and versions 12 to 17. At version 12 an account frozen to its address is found as frozen by the next transaction of the block, where the other node finds one without a state; what is
written is the same. A debt
stays with an account that was deleted for the rest of the block; what is written of it has none. Cells are models as in the proof before, an address is 267 bits, and extra currencies are one bit and one cell. Not covered: the count of the cells and the hash of its
dictionary, which are any, and only an active account is assumed to have such a hash; an account with a rewritten address; that the rewrite of an active account is forgotten (the call is in the text and changes nothing here); the final check of the written account against its
schema; `serialize`, which puts the status and the hashes in the transaction; and that the phases leave one of the five.

In the random test the gas used, the
fine and the size of the message that goes back are taken from the node and not derived. The return of a message whose account state grew too large, more than one storage price period,
and writing the account back are not in it. Extra
currencies, special accounts, and accounts frozen or deleted for their debt are outside of the random test.

## The shielded pool

`lean/Transfer/Pool.lean` states what `crypto/smartcont/tos-shielded-pool-v1.fc` owes and holds: a deposit, a move
between notes, a payment out, a payment that comes back, and money for its floor.

- After each of them that writes a state the pool has what it owes and its floor, except after a payment that came
  back too small for a note (`deposit_backed`, `move_backed`, `withdraw_backed`, `recover_backed`). A payment out takes from what is owed
  the sum and its fee, and the fee is no less than what sending cost.
- Over any number of transactions in any order only rent takes from what backs the notes (`Path.covers`). This counts
  the gas of returns that are too small for a note, which the contract does not check. It asks that a payment out leaves enough
  of the gas that it was charged for to pay for one return. By the bounds in the contract it does: 281,579 of the 1,380,000 units are left, and
  a return is charged 240,000. The prices of gas are the same all the way.
- There is always a leaf for a payment that comes back (`Path.room`).
- A payment that comes back is taken exactly if the pool had, before it came, what it owes and its floor
  (`recover_taken_iff`). So it is taken as long as the rent since a time when the pool was covered is no more than what it then had
  beside, and the cost of one return (`recovery_is_taken`). **Beyond that it is refused, and since a returned message does not
  return again nobody has a note for it** (`rent_can_refuse`). The contract does not know of rent; whoever runs a pool has to keep
  it above its floor.

`esbmc/pool.cpp` proves that the contract does this. `func.py` rewrites the FunC text one for one as C++ and stops at what
it does not know. All handlers, the entry, the reading and writing of the state, the reading of an order and the message of a payment are
that text. For every state, amount, balance and price: each refusal over money or leaves is one that the rules
make, each order that is carried out is one that they allow, and every field of the state, the reserve, the mode and the message are as they say. A note
is worth what is owed for it; the leaves are the notes of the owners that were named; the amounts, the fee, the receiver, the anchor and the keys are those that the proof is asked about; both
nullifiers go in one after the other; no gas is accepted before a return is known to be of the pool; and the limit
of the gas is the one that was paid for. A check that the compiler would leave out, since it is not marked, is refused. Forty-three planted errors are
refuted.

Not covered: the trees, hashes, signatures and the circuit, which are models that can refuse; so it is assumed that a move makes no
value and that a note is spent once. Also the compiler; that a transaction uses no more gas than
the limits allow for (`gas_ceiling_bound.rs`); and that the instruction for the fee of a message gives what the sending is charged. Both nodes run the same code, so there is one proof.

## The money of a block

`lean/Transfer/Block.lean` derives the equation by which both nodes accept the money of a whole block.

- What one block counts as gone with a message, the next counts as come (`queued_then_delivered`). A message that
  passes through leaves what it brought, less the charge (`passing_conserves`).
- A block passes the equation if its transactions conserve money and its messages are recorded as the rules
  say (`block_balances`).
- A block that is accepted makes no money and loses none, with what the validators are owed carried on as the nodes
  ask (`accepted_conserves`).

`esbmc/counted.cpp` proves what `InMsg::get_import_fees` and `OutMsg::get_export_value` count for each kind of
message but the two of discarded ones, which the nodes refuse, at version 12 and later, and what part of a fee is burned, for fees of 64 bits. `esbmc/block.cpp` proves `unpack_precheck_value_flow`,
`postcheck_value_flow` and the lines that read the fees of the shards and the totals of the new state, for a block of the
masterchain, of the basechain and of another chain: a block is accepted exactly if its declared flow is the one of the
rules. Thirty-six planted errors are refuted.

Numbers, cells and dictionaries are models: the sum that a dictionary keeps is any sum, and that it is the sum of
its entries is not proved here. There are two other currencies, one that is named and one for all the rest. What
is to be minted, and what an account of the masterchain destroys, are inputs.

## Messages between shards

`lean/Transfer/Queue.lean` says when a shard counts a message of a neighbour as processed: by a few records,
each of which stands for all messages of some addresses up to a time and a hash.

- A message that counts keeps counting (`never_undone`), and leaving out records that others cover changes nothing
  (`compact_same`).
- What a block processed is at or before the place that it claims (`new_is_claimed`), and what it left comes after it
  (`left_is_later`).
- No message is imported twice (`imported_once`), and one that counts was imported by exactly one block
  (`processed_was_imported`). So a neighbour drops nothing that did not arrive.
- What was imported before a split or a merge is not imported again after it (`once_over_split`, `once_over_merge`). For a
  split this takes over that the masterchain knew of the block that queued a message, as it must for one of another shard.

`esbmc/queue.cpp` proves over the source which addresses a shard has, what a record counts and covers, how records are
left out, which updates of them are accepted, what becomes of them when a shard is split or two are merged, and what is asked of each
message in a queue. `esbmc/walk.cpp` proves the walk over the queues: the queue of every neighbour is given to the merger, and a
block is accepted exactly if it brought each message that the merger gives out and that newly counts, and no other.
Twenty-nine planted errors are refuted.

There are up to three records, and three messages in the queues; the theory is for any number. A hash is a number of 64 bits, since only
its order matters. The merger is a model, so three things about it are taken over: that it gives out every message of every queue that it
was given and that is not disabled, that it does so in order, and that no two messages have one time and one hash. The last is not true of every network: a
message that goes from one shard to a second and on to the sibling of the second waits in the queue of the first and in that of the
second. If the siblings merge then, both copies are for the merged shard. That takes a route of two steps, so shards that are split more often than the zero state allows (`max_split`). Nor is it proved that the time of
a shard's end only grows, which the theorems assume (`Grows`). Dropping messages from the own queue is in
the theory only, and that the records left after a split, a merge or a reduction are the fewest is not proved.

## How a state is written

`lean/Transfer/Encoding.lean` says what an equal root means. A cell is hashed as a text of its bits and the hashes of
the cells in it.

- A label, an amount, a dictionary and the whole state of a shard can each be read in one way only (`label_once`, `bytes_least`,
  `Tree.once`). The label that is written is the shortest (`label_shortest`).
- Dictionaries that find the same under every key are the same cells (`same_finds_same_cells`), so the order in which
  the entries were put in leaves no trace.
- Two texts are equal only if the cells are (`text_once`). So two states with one root are one state, **or two
  different texts among those that were hashed for the two roots have one hash** (`same_root_same_state`). That this
  does not happen is not proved; it is what one asks of the hash.

`esbmc/written.cpp` proves over the source which form a label is given and what is written for it, how an amount is written, and the text that a cell is
hashed as, for every label up to 1023 bits in a cell with room for it, the amounts with a length of three, four or five bits that are below 2^128, and
every ordinary cell and library cell. That an amount of another currency is refused when it is too large is not proved.
Twelve planted errors are refuted.

What the proof takes over is this: that the fields of the state are written in the order of the theory, which was
compared with the schema by reading; that the dictionary puts the edges together as the theory has it, for which only the
labels are proved; and cells that hold pruned ones, whose hashes have levels. What only the masterchain keeps is
one cell in the theory. The rule by which the totals of a dictionary are added is a parameter.

## Why a green result means something

- The assumptions can hold: `Witness.finalizes_two_slots` is a run, with a Byzantine validator,
  that finalizes two candidates.
- The bound is exact: `Witness.one_third_breaks_safety` is a run with exactly one third Byzantine
  that finalizes two candidates in one slot. **A committee of three equal validators tolerates no
  Byzantine one**; four tolerate one.
- The log's rule is needed: `Journal.forgetting_is_unsafe` signs a conflict when a write whose
  outcome is unknown is treated as not made.
- `check.py mutants` changes checked headers and extracted source fragments and plants two unproved Lean declarations.
  Every change must fail its designated check. The command reports the total refused.

## Which guarantee rests on what

| Claim | The proof assumes | What makes it true in the nodes | What checks that | Open |
| --- | --- | --- | --- | --- |
| One history | honest votes do not conflict | the decision log | the complete table of a slot, replayed on both logs | votes of different slots are independent by definition of a conflict |
| One history | a certificate counts each validator once | certificate assembly and verification | unit and certificate conformance tests | no proof over the source |
| One history | a candidate's parent is certified and the gap skipped | the parent rule | Kani on the Rust rule; tests of both nodes | the views the rule is given come from node state, covered by tests only |
| One signature per vote | two durable writes in order | the signing path | write failures and process cuts | no proof over the source |
| Money is conserved | the rules are what a transaction does | the transaction executor | the 43 cases, boundary checks, random receiving transactions and the single-send source proofs | no end-to-end source proof of the transaction |

## What is not proved

- Anything across sessions: that the next validator set starts from what this one finalized.
- That the key signs nowhere else. A second process with the same key, a restored copy of the log,
  or votes from before the log existed are outside the model; the node guards against them with its
  ledger identity and the fence for unknown history, which ordinary tests cover.
- That the actors in `validator/consensus/simplex` take only the steps of the model. The conflict
  rule and the threshold are tied to the source; the parent rule of `PoolImpl` was compared by
  reading, and the guards of the vote actor are covered by ordinary tests.
- That the disk keeps what it has acknowledged. The log is proved over that assumption.
- Anything about time: how soon a slot settles depends on the network and the timeouts. A
  validator whose write of a skip or finalize vote fails does not sign it before a restart, so until
  then it is not one of the quorum `slot_settles` speaks of.
- `checked_add_validator_weight` for a sum already above the cap. The total of a validator set
  starts at zero and grows only through it, so none is; the weights of votes are added without it
  and stay below that total because each validator counts once.
- The signatures (ML-DSA-44), the virtual machine, the notes and the circuit of the shielded pool, and the
  reading of cells. None of these has a proof here.

### Dispatch of a single internal send

The single SendMsg arm now uses crypto/block/send-adapter.h after
message validation on targets with unsigned 128-bit arithmetic. It
retains the original mode, raw extra-currency flag and action count.
Wrapped sends bypass the adapter. A fallback persists across retries. Run python3 formal/check.py bounded mutants
and the test-send-settlement executable. ESBMC proves the v17 eligibility
decision in both directions, including the original mode, zero prior
totals, price selection, full amount widths and translated limits.
A separate proof assumes the arbitrary precision validity, unsigned
fit and big-endian export queries behave as specified. The native test
checks the actual class at negative, invalid and single-bit values
through bit 256. Every attempt row runs with both choices of source and
destination chain. A deliberately invalid price schedule occupies the
unused slot. The native_fields proof checks the two funding sources
and cell statistics with arbitrary field values. The traversal and initial
action decoding still rely on native tests. See below for the scope of
the entry and publication proofs.

Run build/crypto/test-plain-dispatch to compare the real action phase
with a separate calculation starting from validated fixture fields.
The 192 cases cover both chains at each endpoint, two cell prices,
modes 0 through 3, inline and retried messages, size errors before and
after packing, and insufficient funds. Each row starts with fresh state.
These rows exclude StateInit and extra currencies. Twelve additional local
checks exercise StateInit across all four modes. They retry an inline init
by reference, share a cell between code and body, and exhaust a one-cell
budget before reaching the body. They leave the 192-row stream unchanged. The fixture supplies expected counts and builds the expected
message with CellBuilder. The integrated path runs the production counter
and serializer through prepare_action_phase.
Build and run test-plain-probe for a second compilation of transaction.cpp
with test controls. Only this target forces old-path replay and fallback
before reading each layout or committing the result. Each replay starts
from a fresh transaction and checks the outcome, published messages,
balances, counters, time and fee effects. Additional high-bit accounts
exercise full-width admission and debit on either side of the balance limit.
Build and run test-send-paths [seed] [cases] for random sends through both
paths, with the same test controls. It requires the same outcome in every
field of the action phase, and a minimum of cases for each layout and result
that the checked path commits. CI runs it with the fixed default seed.

The ordered SEND fields are ordinal, effective result (1 for skipped),
remaining balance, fine, action fee excluding fine, forwarding fees,
reserve, total cells and bits, and the published message hash or a dash.
CI pins the same digest as the Rust handler test. Neither this fixture
nor the digest proves arbitrary input extraction or production writeback.

### Entry to the checked send path

Run `python3 formal/check.py bounded mutants`. The entry harness extracts
four fragments of `crypto/block/transaction.cpp` in source order. The
first two capture the mode before bounce masking and the presence of
extra currencies before normalization. The other two are the condition
for entering the trial and the release body from unpacking through the
dispatch decision, before the allowance calculation. The checker pins
the intervening lambda prologue and test-only hook, requires unique
boundaries and checks the depth constant against the transaction header.

ESBMC tests both directions of admission against a separate predicate on
the projected action phase, message and configuration. On admission it
also checks both monetary inputs, both mode flags, every price field,
the per-message limits and the aggregate limits. Thirteen negative controls
alter the captured inputs, retry permission, gates, unpack result, prior
charges, price selection, amount sources and limits. A control must violate
the entry harness's result assertions. Compilation failures, solver
timeouts and unrelated failed properties do not count as evidence.

The raw mode, reference count, action kind, retry enable bit, account and
destination chain, validation results and normalized currency fields are
symbolic inputs. The harness trusts the projection of the native types,
the unpacker, sign and presence queries, and successful unsigned byte
export. It assumes the intervening validation preserves both captures.
It proves the decision at this point only. It does not prove that the
caller supplied a correctly decoded action or that every admitted trial
will finish. The next checks examine the trial and retry decisions separately.

### Trial between admission and publication

Four additional ESBMC harnesses use the same transaction source. The
checker splits the contiguous release code from the allowance call to
the last test stop at the integer conversion lambda. It also extracts
the retry calls and the return or fallback after the lambda.

* Layout runs the production retry rearrangement and its error macros.
  On the second attempt an inline StateInit with two or more references
  moves to a child. Otherwise the handler advances directly to the body
  step. The last attempt considers both fields. A nonempty inline body
  moves even if it contains references and no payload bits. Empty and
  already referenced bodies retain their original encoding.
  The check compares tags, widths, counts and opaque ordered payload
  tokens on success. It supplies independent symbolic lengths up to
  the field capacity and zero through four references. It also checks
  an invalid two-bit initializer tag and the first failure at any of
  ten builder calls, including the exact stop position and error −666.
  This assumes the decoded field operations and successful builder
  semantics. The fields need not fit together in a single root.
* Reading checks that the reader gets the allowance, visits present
  init and body in order with deduplication and the root mask, passes
  cumulative counts and the maximum successful depth, and distinguishes
  exhaustion from other errors. An empty return requests fallback.
  An integer returns a result to the caller. Zero signals success and
  −2 requests a retry if another layout is available. Each read supplies
  arbitrary cumulative counts, depth and error status. The already checked
  allowance and end_reading calls are projected to inputs and observations.
* Packing starts with a fitting, unpacked result from reading, an empty
  prior size and 64-bit counts. A successful import interprets 16 bytes
  as an unsigned big-endian amount. The proof checks the net amount,
  remaining fee, validated route and body tokens at the packer. It
  checks early fallback, retry, both validation decisions and every
  field passed to publication, including the fine on error 47. Root
  size is at most 1,023 bits. The production end_packing function runs
  unchanged. The codec supplies independent success bits and a cell token.
* Retry checks the call order, first terminal result, three-layout
  bound and persistence of fallback after the checked handler declines.
  Both handlers supply arbitrary results per layout. An enabled call is
  modeled at the attempt boundary, after the entry checks.

The 44 controls must fail a harness assertion. Inputs at the boundaries
are symbolic. These checks leave the native traversal, codec internals,
native builder internals, error paths in the original handler and composition
of the projected states to separate evidence.

### Cell construction during retry

Three ESBMC checks extract the production constructor, capacity, reserve,
append, store and finalization code from `crypto/vm/cells/CellBuilder.cpp` and
`CellBuilder.h`. They run with unwind five for a maximum of four
references. The checker also verifies the cell bounds in `CellTraits.h`.

* `append_slice` starts with any legal bit and reference counts. It checks
  null input, exact capacity, rejection without writes, the source,
  position and length passed to the bit copier, and all four reference
  slots. The source slice has arbitrary ordered bit and reference
  endpoints within a cell. Input identifiers may repeat.
  The checker extracts the slice accessors and reference prefetch from
  `CellSlice.h` and `CellSlice.cpp`, the pointer constructors from
  `bitstring.h` and the forwarding overload from `bitstring.cpp`.
  At the raw copy call it checks both original pointers, absolute
  offsets, length and bounds. These are the inputs to `copy_bits`.
  For each successful append it checks the ordered reference identities
  and the usage child indices when tracking is enabled. A refused
  append must leave the destination and usage log unchanged.
* `store_field` checks every unsigned width, a signed 64-bit value and
  a possibly null reference. Zero width has a separate case. For widths
  1 through 64, the word supplied to the bit writer must recover the
  selected low bits and have zero padding. This check permits deliberate
  unsigned truncation in the left shift.
* `link_field` checks that the production constructor starts with zero
  bits and references. It runs both five-call expressions from
  `transaction.cpp` with the actual one- and two-bit tags and unsigned
  overflow checking. It follows `special` through `finalize_to`,
  `finalize`, `finalize_novm` and `finalize_novm_nothrow` and checks
  that both calls to `DataCell::create` request ordinary cells.
  It checks the payload and wrapper in creation order, the single child
  reference, the result and the reset after each creation. Payload lengths
  range from zero to 1,023 bits, independently of the original envelope.

All 38 edits must violate assertions in the corresponding harness.
Changing either initial count or forcing `special` to true in either
forwarding call must fail the corresponding initial-state or cell-kind
assertion. The source cell supplies a disjoint 128-byte data array and
four reference identifiers after virtualization at level zero. Creating
a usage wrapper records its child index and preserves that identity.
The model assumes valid decoded endpoints and successful creation
without VM hooks. It ignores the live-instance counter and abstracts
reference ownership. These three proofs stop at the raw bit operations
and cell creation. Separate checks below cover bit contents. Allocation,
exceptions, virtualization, the usage tree implementation and final
serialization remain outside this result.

### Writing a word into a cell

The separate `store_bits` harness checks the bit writer called by
`store_long_top`. It extracts the pointer overload of `bits_store_long_top`
from `crypto/common/bitstring.cpp`, the fixed-width unsigned aliases and
the builtin byte swaps from `tdutils`. It includes the production
`td/utils/as.h` for unaligned loads and stores. This checks the
little-endian builtin path with ESBMC's memory model.

The input is an arbitrary 128-byte buffer, an unsigned 64-bit word,
a starting offset and a width from zero to 64. The write must end
within the 1,023 usable bits. For any selected bit of the buffer,
the result is the corresponding high bit of the word inside the
written interval and the original bit outside it. This includes
padding and the ninth byte of an unaligned 64-bit write. The preceding
builder proof supplies a left-aligned word. This check imposes no
restriction on its low bits.

The unwind bound of 129 covers initialization of all bytes. Unsigned
shifts may discard bits already stored. Thirteen edits must violate
the output assertion, including changes to alignment, byte swaps,
full-byte writes and boundary masks. The check does not cover the
separate slice copier, allocation, VM hooks or other byte orders.

### Copying a slice into a cell

Run `python3 formal/check.py copy` for the copy checks alone. The default
command also runs them. CI uses a separate job with up to four concurrent
ESBMC processes. Each uses Bitwuzla and an unwind bound of 129, including
initialization of both buffers.

The `copy_bits` harness extracts the pointer overload of `bits_memcpy`
from `crypto/common/bitstring.cpp` and uses the same byte swap and
unaligned access definitions as the word writer. The two 128-byte
buffers are independent. Offsets are absolute bit positions, and both
intervals must fit in the first 1,023 bits. At any physical destination
bit, the result must be the original source bit at the translated
position inside the interval, or the original destination bit outside.
This includes zero length, the partially filled last byte and padding.

The 34 groups cover the following disjoint cases.

* Equal offsets modulo eight use the masked edges and byte copy path.
* Unequal offsets with fewer bits than remain in the first source byte
  use the short path.
* Otherwise, after the first source byte, the remaining length is
  `32 * words + tail`. Each word count from 0 to 31 has its own check.
  The tail ranges over 0 to 31 bits and both offsets remain symbolic.

Unsigned shifts discard consumed bits in the accumulator. All 18 content
edits must fail at the observed bit comparison.

A data cell can have fewer than 128 payload bytes. The checker tracks
the allocation and copy expressions in `DataCell.cpp`. In a second run
of all 34 groups the harness moves the source to a suffix of the array.
Only `ceil((from + len) / 8)` bytes remain before the end of the object.
This exercises the shortest payload compatible with the requested end,
including a one-past pointer for an empty slice starting at zero. ESBMC
checks the right bound there. The first run checks the left bound and
content with the pointer at the start of the array. Five separate edits
must cause a bounds violation in the copy or its unaligned word load.
Timeouts and compilation failures never count as detected edits.

Both runs assume the little-endian builtin path, independent buffers
and ESBMC's standard byte-copy model. They do not verify allocation,
overlapping buffers or the validity of arbitrary caller inputs. The
builder checks above cover forwarding for a valid slice.

### Ordinary cell payloads and serialization

Run `python3 formal/check.py data` to check the output of successful
ordinary creation and the encoding without stored hashes. The default
command includes this check. CI runs it separately from bit copying.
The two proofs use Bitwuzla, array flattening, structure scalarization
and an unwind bound of 131. The control runs use the same bound and
native solver arrays. Each of 21 edits must fail at an assertion in
the corresponding harness.

* `created_data` uses the constructor, bit fields, payload and reference
  writes from `DataCell`, together with the getters and level-mask
  operations. The length ranges from zero to 1,023 bits. There are zero
  to four references and all eight level masks are considered. The
  checker compares the entire stored prefix, the stop bit and cleared
  low bits of a partial final byte, and the reference returned at an
  arbitrary unsigned index. It also checks the data offset against an
  independent count of the levels. The model supplies the checked mask
  to the offset declaration extracted from `DataCell::create` and to
  the constructor. One control removes a level from that declaration.
  An aligned payload has no stop byte.
* `wire_data` checks the no-hash path of `DataCell::serialize` with
  arbitrary payload bytes, including every possible result of creation.
  The optional hash branch is replaced by an assertion that it is
  unreachable. For each capacity from zero through 130 it checks the
  return value, both descriptors, every payload byte and the untouched
  suffix. A short buffer must remain unchanged.

The proof starts after successful validation and allocation. It uses
supplied child identities and level masks, a fixed trailer large enough
for all levels and a full cell, and ESBMC's standard memory-copy model.
The three-bit leading-zero model covers inputs zero through seven.
Counters have no effect in the harness. The argument assumes metadata
construction leaves the payload untouched. It does not establish
allocation size or object lifetime, reference ownership, level-mask
derivation from children, digest computation, special cell validation,
or the optional serialization of stored hashes and depths.

### Shared subtrees in the send reader

Run `python3 formal/check.py bounded mutants` with a C++20 compiler.
The storage harness exercises the constructor from `crypto/vm/boc.h`
and the four single-root `add_used_storage` overloads from `crypto/vm/boc.cpp`.
The optional initializer references a parent with one leaf. The body
references both the parent and the leaf in either order. As in the send
reader, the two roots skip both accounting charges, share one cache and
stop on the first failure.

ESBMC varies the 64-bit cell limit, each bit length from 0 through 1,023,
both slice ownership paths, visit order and the ordinary, Merkle proof
and Merkle update tags. Assertions check success, cumulative cells and
bits, returned depths and both cache slots, including partial state on
exhaustion. The bit limit retains its production default. For symbolic
execution the driver copies the moving-slice and cell overloads at each
of two child levels and redirects the recursive calls by name. Any call
past those levels fails an assertion. Loop unwinding assertions remain
enabled. A native driver also runs the extracted recursive source without
renaming over 32,400 combinations of flags, tags, lengths and limits.
Nine source mutations must each violate a storage harness assertion.

The model supplies slice access, fixed identity keys, two map slots and
error propagation. Tags test the depth rule independently of exotic cell
validity. Arbitrary graphs, cell parsing, hashing, allocation and the
composition with the caller remain outside this proof.

### Action-phase publication

`python3 formal/check.py bounded mutants` includes the final writes of the
plain-send lambda in crypto/block/transaction.cpp. The driver requires
unique source boundaries at the last test stop and the lambda end. It
passes that contiguous source unchanged to ESBMC as a temporary include
with test hooks off. Eight controls change the refusal guard, reserve, collected fee,
size, logical time, output identity, skip result and conversion guard.

The proof starts at finish with an empty action phase, a symbolic balance,
a packed send or refusal, and the ignore-errors flag. The fee components
mine and rest are each below 2^120, counts fit u64 and the logical time
has room for one more message. Integer conversion either preserves the
amount or returns null. The message is an opaque token and appending it
is assumed infallible. The proof checks that publication occurs exactly
when funds and conversions allow it. Otherwise the phase is unchanged.
It checks balances, charges, reserve, size, skips, result, logical time,
message count and output token. The entry guard is checked separately above. Traversal, packing, the
RefInt256 implementation, vector allocation and outer transaction remain
outside this publication result. See the native dispatch tests for those boundaries.

### Single-send action completion

The same checker extracts the action loop from the final result check
through the return from action completion. It also includes the production
`cap_failed_action_fine` function. Its harness supplies the published
state described above for a single internal send, with no other actions,
extra currencies, account deletion, libraries or code updates. It assumes
v17, enabled action fines, the v2 extra-currency policy, non-null 120-bit
amounts, a debit or refusal fine within the initial balance, and room for
two increments of logical time. Initial transaction fees are zero, so
the proof observes the increment from this phase.

ESBMC checks successful sends, ignored refusals, hard errors 37, 40 and
47, and a state-limit rollback of each. It checks the result code and
no-funds flag, the capped charge, the committed balance and message token,
the data update and logical time. The initial result code is −1, as in prepare_action_phase.
Six controls change the success reset, no-funds flag,
collection of a skip fine, logical time on rollback, message publication
and final balance. The successful state-limit query is modeled by its
decision, code 50 and restoration of a data token. The harness trusts
the projection between the two extracted fragments, amount and collection
operations, and the absence of a bounce request. It does not establish
the entry conditions, storage-stat computation, external errors, inbound
message accounting or subsequent transaction phases.

### Publication through action completion

The second completion harness passes one action phase through both
extracted fragments. The production publication code supplies the result
and all phase fields consumed by completion. The harness checks the
returned code independently before checking the final state.

Starting at finish, the harness varies the initial balance, debit, fine
and fee components over nonnegative 120-bit amounts, both 64-bit size
counts and logical times with room for two increments. Each of five
conversions may fail independently. A conversion failure or insufficient
funds leaves the phase unchanged and stops the harness before completion.
For handled sends, ignored refusals and hard errors 37, 40 and 47, the
proof checks the committed state with and without a state-limit rollback,
including the capped fine. Nine additional controls perturb publication
and must violate assertions in the combined harness.

The single-action assumptions above apply, with affordability required
only for handled results. This proof assumes the
input to finish and models the message as a token. It does not verify
activation, retry routing, wire encoding, legacy fallback, serialized
balances or allocation of the output vector.
