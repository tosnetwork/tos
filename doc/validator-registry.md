# Validator registry

`crypto/smartcont/validator-registry.fc` is a masterchain contract that stores one
transport address (IPv4 address and QUIC port) for each account that stakes. A validator
registers once and again only when it changes hosts: the key of a row is `validator_id`,
the staking account, which stays the same while the ADNL id changes with every election.

The contract also holds the list of the [relays](#the-list-of-relays), which the validators
sign. How a relay gets into it is described under [Setting up a relay](#setting-up-a-relay).

The contract is not deployed on any network yet. Every node reads the one that configuration
parameter 46 names ([Reading](#reading)); while the parameter is absent, it reads
no contract. It then still decodes the validator sets when they change, and a member of the
current set still asks itself every second for what the [conditions of isolation](#isolation) need.

## Messages and state

```
registry_data#02 salt:uint32 count:uint16 rows:(HashmapE 256 RegistryRow)
  relays:(HashmapE 256 RelayRow) = RegistryData;
registry_row$_ ipv4:uint32 port:uint16 operator:bits256 = RegistryRow;    // key: validator_id
register#52454731 query_id:uint64 validator_id:bits256 operator:bits256
  ipv4:uint32 port:uint16 = InternalMsgBody;
register_ok#52454732 query_id:uint64 = InternalMsgBody;    // the answer to every operation

relay_row$_ ipv4:uint32 port:uint16 operator:bits256 changed_at:uint32 = RelayRow;  // key: ADNL id
submit_relay_change#52454733 query_id:uint64 change:^RelayChange
  signatures:(HashmapE 16 RelaySignature) = InternalMsgBody;   // key: position in parameter 34
set_relay_address#52454734 query_id:uint64 adnl_id:bits256 ipv4:uint32 port:uint16
  = InternalMsgBody;
relay_change#52454c31 registry:bits256 created_at:uint32 adnl_id:bits256 operator:bits256
  ipv4:uint32 port:uint16 = RelayChange;
relay_signature$_ signed_set:bits256 signed_idx:uint16 signature:^Cell = RelaySignature;
```

All accounts are on the masterchain, so only their 256-bit ids are stored. `ipv4` and
`port` are both zero when a row names an operator but no address. Every body and every cell
must end after its last field. There are only internal messages, and the sender pays.

| Get-method | Returns |
| --- | --- |
| `get_row(validator_id)` | `-1, ipv4, port, operator`; four zeros without a row |
| `get_min_value(sweep)` | The least value of a registration at the current prices. Ask with `sweep = 0` to change a row, and with `sweep = -1` for a new row: the table can fill up before the message arrives. Holds for validator sets of up to 21 members |
| `get_relay(adnl_id)` | `-1, ipv4, port, operator, changed_at`; five zeros without a row. With operator zero the relay has been removed |
| `get_min_relay_change_value(n, wide)` | The least value of a relay change with `n` signatures of ML-DSA-44 validators and `wide` of ML-DSA-65 or ML-DSA-87 ones |

## Who can write a row

The sender must be on the masterchain.

| The row | Sender | `operator` in the message | Validator sets |
| --- | --- | --- | --- |
| does not exist | the staking account itself | any account | must be in parameter 34 or 36 |
| exists | the staking account itself | any account | not checked |
| exists | the operator the row names | itself | not checked |

The table has 64 rows. When it is full, a new row first removes every row whose account is
in none of the parameters 32, 34 and 36. Three sets of 21 validators leave at most 62 rows,
so a new one always fits. With larger sets a new row can be refused with 114; the rows that
exist can still be changed.

The least values are for sets of up to 21 members, the cap at launch. The search for the
account costs gas for every member, so above about 30 members a new row sent with the least
value can run out of gas. Then nothing is written and nothing is returned. Send more than the
least value for larger sets; the rest comes back.

A row that was removed is opened again by the staking account
only, so an operator that has been replaced does not come back.

| Exit code | Meaning |
| --- | --- |
| 9 | The body is too short or too long, or the bytes of a signature have the wrong number or encoding |
| 63 | The cell of a relay change, or that of a signature, is exotic |
| 100 | Unknown operation |
| 102 | Only one of the IPv4 address and the port is zero |
| 103 | The contract data has another tag |
| 104 | The file of a relay change has another tag, no ADNL id, or removes a relay and gives an address |
| 105 | A validator set or one of its members has another tag |
| 106 | The file is for another registry |
| 107 | The file is from the future, or 7 days old or older |
| 108 | A file for this relay that is as new or newer has already been carried out |
| 109 | There is no validator at the position of a signature |
| 110 | The sender may not write this row |
| 111 | A signature is wrong |
| 112 | The validators that signed have too little weight |
| 113 | The staking account is not elected |
| 114 | The table is full after the sweep |
| 115 | The sender is not on the masterchain |
| 116 | An operator named somebody else |
| 117 | There are 16 relays, or 32 with the removed ones |
| 120 | The value is below `get_min_value(0)`, or too little for the signatures of a relay change |
| 121 | The table is full, and the value is below `get_min_value(-1)` |

A refused message changes nothing. Its value comes back, less the fees, if the message has
the bounce flag and enough is left to send it.

## The list of relays

A relay is known by its ADNL id. The validators decide who is one, and none of them pays or
sends a message for it:

1. Somebody writes a file, the `relay_change`, and gives it to the validators.
2. Each validator that agrees signs the hash of the file with its consensus key, with the
   request that also signs a vote for a configuration proposal.
3. Anybody collects the signatures and submits them in one message. He pays for it, and the
   rest of the value comes back to him. The contract does not look at who he is.

| Change | Weight that must have signed | Of 4 equal validators | Of 6 |
| --- | --- | --- | --- |
| Add a relay, or replace its row | more than 2/3 | 3 | 5 |
| Remove a relay (`operator` zero) | more than 1/2 | 3 | 4 |

**Who counts.** The key of a signature is the position of its validator in parameter 34 when
the message arrives, so its present weight and key count. `signed_set` and `signed_idx` are
the hash of the set and the position it had when it signed. They only complete the signed
bytes, so a signature stays good through elections while the validator is in the set with the
same key. One wrong signature refuses the whole message.

The `signature` cell is `length:uint32 bytes:^Cell`. The contract does not read the length: the
bytes have to be exactly those of the suite, in the one permitted encoding, whatever it says.

**How long a file is good.** From `created_at` until 7 days later.

**Which file wins.** For one relay the newest file that was carried out, whatever the order
of signing and submitting. Of two files of the same second the first one carried out wins. A
signature cannot be taken back, but a newer file can be carried out: also the removal of a
relay that is not in the list, which makes all older files for it worthless. For this purpose
a removed relay keeps its row, with operator zero, until every older file has expired. The
next change after that forgets it. It never goes earlier to make room.

**The operator** of a relay changes its address with `set_relay_address`, without the
validators. That does not change `changed_at`, so he cannot get in the way of a removal.

**Limits.** 16 relays, and 32 rows with the removed ones. A relay that is in the list can
always be removed, because that takes no other row. `tosctl` counts in the same way before it
writes, signs or sends a change. When all rows are taken it says when the oldest removed relay is
forgotten.

**What is signed** has the same domain as a vote for a configuration proposal. The two are
kept apart by the first byte of the cell: a proposal starts with `f3`, a relay change with
`52`, and each contract refuses the other. The node sees a hash only and cannot tell them
apart. **So never sign a hash that somebody gives you.** Sign a relay change only with
`tosctl registry relay sign`, which shows what is in the file.

### Changing the list

| Command | Who | What it does |
| --- | --- | --- |
| `tosctl registry relay list` | anybody | Shows the relays |
| `tosctl registry relay propose --adnl <id> --operator <account> --address <a.b.c.d:port>`, or `--adnl <id> --remove` | who wants the change | Writes the file. Sends nothing |
| `tosctl registry relay sign <file> --node <name>` | a validator | Shows the content, what the list says now and how long the file is good. Asks, lets the node sign, checks the signature and writes it into a file. Uses no wallet |
| `tosctl registry relay submit <file> <signature files> --wallet <name>` | who wants the change | Checks and counts the signatures, sends one message and reads the result back |
| `tosctl registry set-address --wallet <name> --relay <id> --address <a.b.c.d:port>` | the operator of the relay | Changes the address with that wallet. `--node <name>` in place of `--wallet` takes the wallet that this node is bound to |

All sign the same file, because the time at which it was written is part of it. People send
the files to each other; the tool does not. Both kinds of file are public.

`sign` refuses a file for another registry, one that has expired, one from more than five
minutes in the future, one that the list has overtaken, and one with any content it does not
know. It always asks and has no `--yes`: the node sees only a hash, so a person has to read what it
stands for. The node signs for the validator set it knows; when that is not the set
of the chain, which happens at a change of the set, the command asks the node again and never
writes a signature that does not fit.

`submit` names each signature that does not count, and says why: it is for another change, its
validator is not in the present set, or it is wrong under the present key. When the weight is
not enough it sends nothing and names the validators whose signature is missing. Otherwise it
takes only as many as are needed, and those that keep the message short. These need not be the
fewest: two short signatures can take less room than one long one. A message can carry some 13 to
25 signatures, depending on the suites and the wallet; a longer one is not sent.

The choice goes by an estimate of the length. In 2300 random sets the estimate was up to 450
bytes off, and no other choice of the numbers per suite was shorter. The complete message is
measured afterwards, so in a rare case it may be refused although another choice would fit.

When the validator set changes while the message is on its way, the registry refuses it with
9, 109, 111 or 112. Repeat the command: it counts by the new set. A validator that has left does
not count, and one with a new key has to sign again.

For the messages of `submit` and `set-address --relay` the rules under
[Changing one's own address](#changing-ones-own-address) hold: never twice, one at a time for
each relay, and an earlier one whose result is unknown is looked for first. The lock is one for
each row. It does not hold back other uses of the wallet that pays, for example a stake or a
change of another relay: if two messages take the same sequence number, only one of them is
sent, and the command that lost says `not sent`.

## Registering

`validator-registry-register.fif` writes the message:

```
fift -s validator-registry-register.fif <salt> <staking-account> <operator> <a.b.c.d:port|none> <query-id> [<filename-base>]
```

- `<filename-base>.body.boc` is the body, for a wallet that sends to the registry itself.
- `<filename-base>.msg.boc` is the complete internal message. The owner of a
  single-nominator pool passes it to `single-nominator-pool/send-raw-msg.fif` with mode 64
  and sends the result to the pool. The rest of the value returns to the pool, not to the
  owner's wallet.

**First registration.** After the election (parameter 36 is set), the owner names the
operator, with an address or with `none`. The operator then sets the address and changes it
from then on. An account that is not elected cannot register in advance.

**Another operator.** The row and the pool are changed by two independent transactions.

1. The owner registers the new operator with the current address. The old one can no longer
   change the address, but still stakes for the pool.
2. After that is confirmed, the owner sends the pool's change of validator address.

In the other order the old operator keeps the row until the second transaction.

**Pools of several nominators** (`nominator-pool`) cannot send this message, so an account
of that kind cannot register.

### Changing one's own address

The operator changes the address with one command, on the host of the node:

```
tosctl registry set-address --node <name> --address <a.b.c.d:port>
```

`--clear` in place of `--address` removes it. The port is the QUIC port: the node's port plus
1000 unless another one is configured. The command shows the old and the new address, warns
when the node itself advertises another one, asks, and sends one message with about 0.04 TOS,
of which the unused part returns. `--yes` skips the question.

It sends nothing when the row already holds the address and names this wallet, for `--clear`
when the account has no row, when the owner has not named this wallet, when parameter 46 is
not a known deployment, and while an election is open in which the account has not staked: both
messages would use the same sequence number of the wallet.

A wallet that stakes itself, without a pool, owns its row. Two things follow:

- It opens the row with this command. The registry takes a first row only from an account in
  the current or the next validator set, so before that the command stops without sending.
  Repeat it once an election has chosen the account.
- It takes the row back from an operator it had named. The command then sends a message also
  when the address is unchanged, and shows `operator: -1:<old> -> -1:<new>` before it asks.

| Result | What to do |
| --- | --- |
| `Done` | Nothing: the row was read back |
| `refused` | The registry did not accept the message. The text names the reason |
| `not sent` | Nothing was changed. Correct the cause and repeat |
| `unknown` | The message may still take effect. Repeat the same command after two minutes: it looks for the earlier message first |

The command never sends a message twice. It notes each one in a file beside the configuration
and does not send another while the last one could still arrive, because an old message that
arrives late would undo the new address. A second run for the same account that starts
meanwhile stops at once. Both hold only for runs with the same configuration file, so use one
file per staking account. The record belongs to the network of the message, by its global id: a
configuration that points to another network later has a record of its own there.

**Endpoints of one network.** Before anything else the command asks every endpoint of the
configuration for the global id of its network. It stops when two of them name different ones. An
endpoint that does not answer is named in a warning and is not used by this run, neither for
reading nor for sending.

**An endpoint that lags.** The endpoints of the configuration take turns, and one of them can be
behind. The command notes the newest state of the registry and of the wallet at every read,
and neither pays nor reports success by an older one. It asks again for about half a minute, and
then stops with `nothing is sent` and `older state`: repeat it later, or take the endpoint that
lags out of the configuration.

The file keeps these times for each account, independent of the last message: they count also after
a run that sent nothing, or that another wallet paid for. It holds at most 64 accounts and forgets
none for a new one. A command that needs one more stops and says what to do.

If the known time is too high because a wrong endpoint once named it, no waiting helps. Take
that endpoint out of the configuration first, and then repeat the command with
`--forget-earlier`. It shows the last message, the known time and the newest one that the
endpoints show now, asks for a confirmation that `--yes` cannot give, and then starts from the
present state. The old record stays beside the new one, with `earlier-<number>` in its name.

**An earlier message whose result stays unknown.** That a message has expired does not settle
it: the wallet may have taken it before, and what the wallet has sent on does not expire. The
command goes on only when the chain shows one of these:

- the wallet still has the old sequence number in a block after the expiry, so it never took
  the message;
- the wallet has used the number, and its history shows what became of the message.

A node that has thrown that history away cannot show the second. Then no waiting helps, and a
person has to decide:

1. The error names the wallet, its sequence number, the message and the registry. Look the
   message up in an explorer, or ask a node that keeps the whole history.
2. When it has reached the registry, or the wallet has not sent it on, repeat the command with
   `--forget-earlier`. It asks for a confirmation that `--yes` cannot give. If the message does
   arrive later, it replaces the address set now: read the row again and correct it. The old
   record is kept here too.

### Moving nodes

**Move one node at a time, and wait before the next one.** `Done` only means that the registry
holds the new address. The others dial it once they have applied that block, but one that
lags, or runs a release that does not dial by the registry, may go on dialling the old address,
and until it dials the new one it can only answer what the moved node asks it. Until the
conditions below hold, count the moved node as missing, although it runs: when a second node of
a set of four was stopped in that state, the chain stopped.

**Change three things, in this order**, for a validator and for a relay:

1. **The node's own configuration** (`addrs` in `config.json`). The option `--ip` only counts when that file is
   first made. While the node still runs, use `validator-engine-console`, with the node's UDP port and with the
   categories that `get-config` shows for the old entry:

   ```
   add-addr <new a.b.c.d:port> [ 0 1 2 3 ] [ ]
   del-addr <old a.b.c.d:port> [ 0 1 2 3 ] [ ]
   ```

   The node writes the file itself. Where `get-config` shows an `engine.quicAddr`, change that too, with
   `add-quic-addr` and `del-quic-addr`; an `engine.addrProxy` is added with `add-proxy-addr`. If the node no longer
   runs, edit the file, and only then: a running node replaces it with what it has in memory. `ip` in it is a
   signed number:
   `python3 -c 'import ipaddress as i; n=int(i.IPv4Address("<a.b.c.d>")); print(n-(n>>31<<32))'`.
2. **The node's place.** Stop it, move it, and start it at the new address.
3. **The registry**, with `tosctl registry set-address`.

With only the registry changed the node looks healthy, because the validators reach it. But it announces the old
address to everybody who finds it by its ADNL id or in the DHT, its own queries get no answer, and a relay is cut
off from the public.

To see that it is right: for a validator, `set-address` gives no `warning: the node itself advertises ...`, and
afterwards `show-registry` says `reason=none` and shows the new address as `configured`. For a relay neither
compares the two: look at `addrs` in `get-config`, which must hold the new address and not the old one.

**Restart the node after every change of its address**, also when the change itself needs no
restart, and only once the old address no longer leads to it. A connection from before the
change says nothing about the new address, and the log does not show which address the other
side dialled. Only a start at the new address separates the two.

Go on with the next node only when both hold:

1. **The others have reached the moved node.** For each connection that is opened to it, its log
   has a line

   ```
   Create inbound [<own identity>;<identity of the other node>]
   ```

   at the default level. Count only lines from after that start. There must be one from every
   other validator that is running, with the identities of parameter 34 (there in hex, here in
   base64). The one with its own identity twice does not count. The log does not say when a
   connection ends either: if another node or the network may have been down since its line,
   restart the moved node and count again before the next node is stopped.
2. **The set can bear one more node away.** Take the running validators, leave out every moved
   one that does not meet the first condition and the one to be stopped next. A moved node that
   was not restarted since the change, or that the old address still leads to, does not meet
   it, whatever its log shows. The rest must hold more than two thirds of the weight of
   parameter 34. Of four equal validators the rest has to be all three, so nobody may be
   missing.

If the lines do not come, do not stop another node. Give the moved one its old address back, if
it still can have it, and register that; or wait for a version that asks again for an address
that does not answer.

## Amounts

Measured at the genesis prices with 21 validators in each set, on the transaction executor
(`test/pq-contracts/test_validator_registry.py` and `test_registry_relays.py` beside it, which
assert upper limits a little above these numbers):

| Message | Gas | Cost, TOS |
| --- | --- | --- |
| The operator changes a row, 1 row | 7,226 | 0.0041 |
| The operator changes a row, 64 rows | 11,601 | 0.0063 |
| New row beside 63 others, last member of parameter 36 | 46,574 | 0.0238 |
| New row with a sweep, last member of parameter 36 | 366,484 | 0.1837 |

The least value is 0.0305 TOS, and 0.2505 TOS for a new row in a full table. What is not
used is returned.

| Relay change | Gas | Cost, TOS |
| --- | --- | --- |
| Add the second relay, 5 signatures of ML-DSA-44 | 47,922 | 0.0245 |
| Remove a relay, 4 signatures of ML-DSA-44 | 41,036 | 0.0210 |
| The operator moves a relay | 7,660 | 0.0043 |

With 21 validators, 63 rows, and a full list whose removed relays are all forgotten in the same
message:

| Signatures | Gas, ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| 1 | 100,141 | 109,597 | 115,097 |
| 5 | 128,043 | 175,323 | 202,823 |
| 11 | 177,061 | 277,077 | 337,577 |
| 15 | 221,113 | 342,953 | 425,453 |
| 21 | 287,241 | 441,817 | 557,317 |

The value is checked in advance for 420,000 gas and for each signature for 13,000, or 25,000
with one of the wider suites: 0.243 TOS with 5 signatures of ML-DSA-44, 0.473 TOS with 21 of
ML-DSA-87. `get_min_relay_change_value` gives the least value. It is enough for every list and up
to 21 signatures, and most of it comes back: the first number covers ADNL ids that are chosen to
make the list as expensive as possible. Such a change took 856,551 gas with 21 signatures of
ML-DSA-87; a transaction has 1,000,000.

**The size of the message is the limit, not the gas.** The external message to the wallet of
the sender may have 65,535 bytes (`max_ext_msg_size` in parameter 43), with the signature of
that wallet. It holds this many signatures of validators:

| Wallet of the sender | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Ed25519 | 25 | 18 | 13 |
| ML-DSA-87 | 23 | 17 | 12 |

With 21 equal validators an addition needs 15. So check this table before the validators change
to ML-DSA-87 or become more. The limit is not one of this contract: another contract could
collect the signatures from several messages and send them on in one internal message.

The contract never pays for gas from its own balance; it only pays its
storage rent:

| Rows | Rent of a year, TOS |
| --- | --- |
| 6 | 21.4 |
| 21 | 32.7 |
| 21, and 2 relays | 34.1 |
| 21, and 16 relays with 16 removed ones | 57.3 |
| 63 | 64.3 |
| 63, and 16 relays with 16 removed ones | 89.1 |

### Paying the rent

**Top up with a plain deposit before the balance runs out**: value with an empty body and
without the bounce flag. Anyone can send it, and it also settles a debt. A registration
or a relay change does not top up the contract, and a message with the bounce flag does not pay
overdue rent, whatever its value.

The debt is checked when a message arrives, not when the balance runs out:

| Debt | What a message that does not pay it does |
| --- | --- |
| up to 0.1 TOS | It is handled as usual |
| above 0.1 TOS | It freezes the contract, and comes back if it has the bounce flag and enough value |
| above 1 TOS, already frozen | It **deletes** the contract with all rows |

A plain deposit that covers the debt keeps a contract that is not frozen yet, however late
it is. A frozen one also needs its last code and data, as the StateInit of the plain deposit;
then all rows are back. That deposit must also leave something for gas: exactly the debt
clears it but leaves the contract frozen. With the bounce flag the same message would delete it once the debt
is above 1 TOS. Since any message from anyone can do that, count on restoring only up to
1 TOS of debt. With 21 rows that is about 10 days after the freeze becomes possible: with
10 TOS, the contract can be frozen from about day 113 and deleted from about day 123.

After a deletion the last state is refused, because it does not fit the address. Only the
empty table can be deployed there again, and every owner has to authorize an operator again.

## Address and deployment

A reader does not trust the contract at an address because of its code alone: the same code
can be deployed with rows already in it. It computes the address from the code hash, the
code depth and the canonical initial data (tag 2, a salt, count 0, no rows, no relays), and takes no
other contract. As the contract cannot replace its code, every row at that address was
written by the rules above.

`crypto/smartcont/validator-registry-vectors.json` holds the code hash and depth, the
initial data and addresses of salt 0 and salt 1, the address of a state with a row in it
that must be refused, and encoded messages. The build generates the same file in
`crypto/smartcont/auto/`, and the contract tests compare the two. After a change to the
contract, copy the generated file over the checked-in one; every address in it changes.

```
fift -s new-validator-registry.fif <salt> [<filename-base>]
```

writes the StateInit (`.init.boc`), the address (`.addr`) and the value of parameter 46 that names it
(`.param46.boc`). Anyone can deploy it, with the same result.

Parameter 46 holds one byte `01` and the 256 bits of the address. It is changed by an
ordinary proposal: more than three quarters of the weight of the validator set, in as many
rounds as parameter 11 asks for. A round is the time of one validator set. Two rounds, as in
the genesis template, need votes under two consecutive sets, so the first set that can finish
it is the next one.

Check the value before anybody votes. The configuration contract does not know its form; with
another one, for example without the first byte, the vote never takes effect.

```
tosctl vote offer check --hash <proposal> --global-id <network>
```

does that for a proposal, and is to be repeated before every vote. It succeeds only if the
proposal is open, ordinary and for parameter 46; the value has the exact form and names an
address that the tool computes itself; the account there is active, with the code of this
contract, data with the same salt and at least 50 TOS; the network is the expected one; and a
bound proposal is bound to the present value. It shows every check, with the computed address
and the salt, and what cannot be read has failed. Take `<network>`, the `global_id`, from the
announcement and not from the node that is asked. The command sends nothing and needs no
wallet. It cannot see which release the nodes run: call `show-registry` in the console of each.

It verifies no proofs. The block, the account, the `global_id` and the present value are taken on
the word of the endpoints in `chain_rpc` of the configuration, the proposal on that of the node's
control server. Both have to be the operator's own node: a public endpoint that lies about the
account makes a bad proposal look good.

- The first deployment has salt 0.
- A replacement uses the next salt. Release the readers that know it, deploy it, change
  the parameter, and let every owner register again.
- **Never point the parameter back to an earlier registry.** It still lists operators that
  have been replaced since. To go back, deploy the earlier code with a new salt.

## Reading

A node reads the registry from every masterchain state it applies and keeps the result as one
snapshot. It dials the members and the relays at the addresses of a usable snapshot, whether or not
they can be found in another way. It never writes: it signs nothing, sends nothing and pays for nothing.

The first condition that holds gives the status:

| Status | Meaning |
| --- | --- |
| `too_many_members` | The header of a validator set names more than 21 validators |
| `unset` | Parameter 46 is absent or zero |
| `wrong_contract` | Parameter 46 is not the address of a deployment this node knows |
| `not_active` | There is no such account, or it is not deployed or frozen |
| `unreadable` | The code, the data, the row of a member or the list of relays cannot be read, or more than 16 relays or 32 rows of relays are there |
| `ok` | The rows of the members and of the relays were read |

A node computes the addresses it accepts from the code hash, the code depth and the salts
compiled into it, so parameter 46 alone cannot make it trust another contract. A replacement
with a new salt needs a release that knows the salt first.

The rows of the members of parameters 32, 34 and 36 are read, and those of all relays that are not
removed. If a relay has the ADNL id of a member, the address of the member counts. A row counts as registered
when it holds a public IPv4 address and a port. The snapshot also says:

- the block it was read at, and the value of parameter 46 there;
- whether parameter 35 or 37 is present. Such a set replaces the members the rows were read
  for, so the snapshot is not usable then;
- whether the node is still catching up, from its start until it is first in sync, and again
  when it has known of a key block for 60 seconds without applying it. The addresses may then
  be old. A key block that is applied in time changes nothing, and a chain that stands still
  is not this case. For that reason a validator of the current set that starts with a state
  less than 300 seconds old counts as in sync at once.

While no block comes, the snapshot is given out again every 30 seconds with the same block and
the same time of reading.

`--registry-allow-private` makes the node accept private addresses in rows. It is for test
networks on one host or in one private network only. Multicast addresses and `255.255.255.255`
are refused all the same, because an isolated node could not limit its transport to them.

## Status of a node

`show-registry` in `validator-engine-console` prints what the node has read and what it means
for the node itself. It needs no right to change the node.

```
status=ok block=1234 dial_only=no
contract=-1:2E234BC2454284B725A7CB54CA8CB0A42431EB113726CD05B268FD207B341DD3 balance=99000000000
not_registered=5500000000000000000000000000000000000000000000000000000000000000
relay=7700000000000000000000000000000000000000000000000000000000000000 address=203.0.113.7:30303 usable=yes
validator=5500000000000000000000000000000000000000000000000000000000000000 operator=-1:6600000000000000000000000000000000000000000000000000000000000000
registered=none configured=8.8.8.8:30303 reason=no_address
```

`reason` compares the row of the node's own staking account with the QUIC address at which
others dial the node's transport identities in parameters 34 and 36. That is the address of
`add-quic-addr` when one is configured, and otherwise the node's address with its port plus
1000:

| Reason | What to do |
| --- | --- |
| `none` | Nothing: it is registered as configured, or the account is in neither set |
| `catching_up` | Wait: `dial_only=yes`, the state is an old one. It is shown and not judged |
| `no_row` | The owner names an operator |
| `ambiguous_config` | Correct the node's configuration: these identities must advertise exactly one address, the same for all, and a public one with a port. An address whose port plus 1000 is 65536 has none |
| `no_address`, `mismatch` | The operator sets the address |
| `alternate_set` | Wait: parameter 35 or 37 is present, so no node relies on the registry until it is gone |
| another status | The registry itself is not usable, whether or not the account has a row. `unset`: this network has none |

`not_registered` lists every member of the three sets without a usable address. There is a line
`relay` for each relay of the registry; one that is not usable has no address, or one that nobody
can dial.

Two metrics, without labels, accounts or addresses, tell the operator to act:

| Metric | Value | What to do |
| --- | --- | --- |
| `registry_own_mismatch` | 1 if `reason` is anything but `none`; 0 while the node is catching up and while parameter 46 is absent | See the table above. A registration takes a few minutes, so alert after ten |
| `registry_contract_balance` | Nanotos; absent unless the status is `ok` | Top it up below 25 TOS |

## Isolation

A validator that is started with `--validator-isolation` can leave the public network and talk only to the members of the three validator
sets, to the relays of the registry and to the members of its custom overlays. Two commands of `validator-engine-console` belong
to it:

| Command | Effect |
| --- | --- |
| `isolation-status` | Shows the state and every condition that is not met. Changes nothing |
| `set-isolation off` | The node returns to the public network at once and stays there, also after a restart. It needs neither the chain nor the registry |
| `set-isolation auto` | Allows isolation again. It also ends the six hours below |

```
state=public
transport=open
unmet=option: not enabled at the start
unmet=reachable: 3 of 7 members are proven, this node included; 5 are needed; missing: ...
unmet=waiting: ...
```

`state` is `public`, `leaving` or `isolated`. `transport` is what the ports are set to, followed
by the ones that have not taken it over yet: after `off`, `open, still outstanding: DHT` means
that the node is public but others cannot look it up yet.

An answer that is missing counts as a condition that is not met:

| Condition | What has to hold |
| --- | --- |
| `option` | The node was started with `--validator-isolation` |
| `not-off` | `set-isolation off` is not in force |
| `no-public-duty` | No public forwarding, no external masterchain nodes, and `--archive-ttl` not above its default |
| `every-shard` | The node was started without `-M` (`--not-all-shards`) |
| `registry` | The snapshot is usable, and the node is not catching up |
| `member` | The node is in the current set, and in the next one if the current one ends within ten minutes |
| `registered` | Every member of the current set has a usable row, and the node's own row is as it is configured |
| `in-step` | The newest masterchain block, the newest block of every shard and the block this node has fully applied are less than 60 seconds old |
| `relay` | A [relay in the registry](#setting-up-a-relay) with a usable address has been seen within 60 seconds. To leave the public network, it has to have been seen at that address |
| `internal-sources` | In the internal overlay of the masterchain and of every shard, a member that serves downloads there (protocol version 3.3 or later) has answered a ping sent within the last 60 seconds. Members of an older release do not count |
| `reachable` | This node and other members of the current set have reached each other at the registered addresses within 60 seconds: with this node, at least two thirds of the members by count. Asked for only before the node leaves |
| `waiting` | All of this has held for ten minutes, and for six hours after a node returned because it was not `in-step` |

A member that is down keeps no other node public. A member without a registered address keeps
all of them public, so register before you are elected. Isolated nodes cannot reach a member that is
registered with a wrong address.

A node started with `-M` (`--not-all-shards`) stays public. It follows only some of the shards, and
to make a block it also needs the outgoing messages of the neighbouring ones. It can only ask
others for those, and no node answers that request, in the public overlays or in the internal
ones. Without the option a validator follows every shard and has them itself.

Look at `isolation-status` on a node without the option first: it shows the same conditions, and
the node changes nothing. Once all of them hold, the node leaves the public overlays, and then
limits QUIC to the addresses of the members and relays, closes its native ADNL ports and turns
its DHT off. Its log says so, and says why whenever it returns.

If a node in isolation no longer meets one of them, except `reachable` and `waiting`, it returns
to the public network by itself.

`off` is stored as the empty file `validator-isolation-off` in the database directory. If it
cannot be written, the node is public all the same and the command says that a restart may
isolate it again.

### Setting up a relay

A relay is a public full node, not a validator, that is also a member of the internal overlays. It
passes user messages from the public to the validators, and blocks from the validators to the public.
Isolated validators have no other link to the public, and no validator can be its own relay
(`no-public-duty`). **Before anybody switches isolation on, have at least two relays, run by different
people on different hosts.**

A change of the list concerns four roles. One person can have several of them.

| Role | What to do | How to check the result |
| --- | --- | --- |
| **Operator** of the relay | Run an own full node, without external masterchain nodes, with a fixed public IPv4 address from which its own connections come too. Start it with `--public-rebroadcast` and `--accept-certs-from '*'`. State its ADNL id (below), its address and a masterchain wallet, the *operator account* | The node's log: `Relays in the internal network by masterchain block <n>: added {...}` |
| **Proposer** | `tosctl registry relay propose --adnl <id> --operator <account> --address <a.b.c.d:port>`. Open an issue in the GitHub repository `tosnetwork/tos`, titled with the relay's id, and attach the file | The command shows what is in the file |
| **Validator** | Take the file from the issue and check it as described below. `tosctl registry relay sign <file> --node <name>`. Add the signature file to the issue as a comment. This needs no wallet and costs nothing | After the submission `show-registry` has a line `relay=<id>` with `usable=yes` |
| **Submitter**, anybody | `tosctl registry relay submit <file> <signature files> --wallet <name>`. It says whose signature is missing. The masterchain wallet needs the amount that the command shows and the fees: it attaches 20 percent more than the registry's getter asks for. With 5 signatures of ML-DSA-44 at genesis prices that is 0.2916 TOS for a least value of 0.243 TOS; about 0.03 TOS is used and the rest returns. If the wallet has too little, top it up and repeat the command | The command reads the row back; `tosctl registry relay list` |

- **The id** is the full-node ADNL id, `fullnode` in the relay's `config.json`. The commands need it in
  hexadecimal: `echo '<fullnode>' | base64 -d | xxd -p -c 32`. The port is the QUIC port: the node's
  port plus 1000, unless `add-quic-addr` set another one.
- **The issue** is the one place for the files of a change; the operators' Discord channel only gets the
  link. The files hold no secrets. They are binary, and GitHub takes them only as text: attach
  `base64 <file> > <file>.txt`, one text for each file, no archive. To use one, save it into a new, empty
  directory and turn it back with `base64 -di <file>.txt > <file>`. Use only your own `tosctl` and your own
  configuration (`--config`), and nothing else from the issue.
- With the block that has the change, every validator admits the relay, can dial it a second or so later,
  and signs the certificates with which it may publish in the
  [public overlays](../overlay/README.md#optional-public-relay). Nobody restarts anything. A validator that
  is catching up with the chain signs for no relay of the registry until it has caught up.

**Before you answer `y`** compare what `sign` shows on your own machine. What the issue says does not count.

1. The id and the address are those of the relay, and the operator account is that of the person who runs
   it. Ask that person in a second way, not through the issue.
2. `change:` says what you want. `add this relay` means that it is not in the list yet; `replace the entry`
   means that it is.
3. `good until:` leaves enough time for the others to sign.

**Limits.** A file and its signatures are good for 7 days. Adding or changing needs more than two thirds of
the weight, removing more than half. There are 16 relays at most. After a change of the validator set
`submit` counts by the new one: collect what is missing from its members.

**Another address.** The operator of the relay sets it alone, with the operator account: `tosctl registry
set-address --wallet <name> --relay <id> --address <a.b.c.d:port>`. An isolated validator then lets in the
new address and no longer the old one, so another relay has to work meanwhile. This is the last of three steps:
first change the relay's own configuration and start it at the new address, as in [Moving nodes](#moving-nodes).

**Removing a relay** goes the same way, with `propose --adnl <id> --remove`. From that block on, the validators
take nothing more from it; what they had accepted is finished. It stays out: only a new signed change lets it in
again. Its last certificates for the public overlays end within an hour, unless a validator still names it with
`--auto-sign`.

**Does a relay work?** `isolation-status` of a validator needs one relay with a usable address that has
asked it something in the last 60 seconds. As long as the validator is public, the relay also has to ask from the
registered IP address, because an isolated validator lets in no other. Otherwise it says what is missing:

| `unmet=relay:` | What to do |
| --- | --- |
| `none in the registry` | The validators have to add a relay |
| `<id> without a registered address` | The operator of the relay sets its address |
| `<id> not seen` | The relay is down, has not caught up, or cannot reach this validator. An isolated validator says so too when the relay is not at its registered address |
| `<id> seen, but not at its registered address <a.b.c.d:port>` | The relay asks from another IP address than the registered one. Its operator corrects the registry, or the network of the relay |

The port is not checked: with a wrong port the relay is let in, but the validators cannot dial it.

While one relay works, nothing shows how another one does. So before isolation is switched on, test each
one alone: stop the others for more than a minute, and look at `isolation-status` on every validator. Later,
the validators may go public for a time when one relay is retired and the other turns out not to reach them.

**When no relay works for a minute**, the validators return to the public network by themselves, go on
validating there, and leave it again once all conditions have held for ten minutes. Until the return, and for some
ten seconds after it, user messages can get lost although the node that took them has answered well. A timeout says
nothing: the message can be on chain a few seconds later, or never. So look first whether the account has
taken it, for example by its number, and send it again only if it has not.

A public node gets blocks again some seconds after the return. One of an older version may need minutes, because it
keeps asking sources that are gone; a restart ends that.

## Rollout

How a network that runs a release without the registry gets to isolated validators. There are four steps,
each for all validators before the next one begins. `test/integration/isolation_rollout.py` rehearses them with
the commands given here, `$console` standing for

```
validator-engine-console -a <ip>:<console port> -k <client key> -p <server public key> -c "<command>"
```

which ends with an exit code other than 0 when the node refuses the command or does not know it.

One `tosctl` command at a time can use a vault. A second one ends with `Vault is already open or cannot be locked`
and has done nothing: wait for the first, and repeat it. A running `tosctl service` keeps its vault all the time.
Stop it for the commands of steps 2 and 3 that use a wallet of that vault, but not while an election is open in
which it has not staked yet, and start it again afterwards.

### 1. Upgrade the nodes, one at a time

1. Stop one validator, put the new `validator-engine`, `validator-engine-console` and `tosctl` in place of
   the old ones, and start it with the same database and the same options, with
   `--json-rpc-address 127.0.0.1:<port>` for step 2 if it is not among them. Do not give it
   `--validator-isolation` yet.
2. Wait until it is in step with the chain and has made a block. Only then begin with the next one. The network
   needs more than two thirds of the weight of the validators: count those that are already down.
3. Upgrade the relays and the public nodes too.

The two releases work together, and a change of the validator set may fall between two upgrades. **Going back**
is possible as long as parameter 46 is not set: stop the node, put the old programs back, start it.

- First take `--validator-isolation` and `--registry-allow-private` out of the start command. The old release does
  not know them, and does not start with them.
- The lists `fast_sync_member_certificates` and `fast_sync_overlay_clients` are gone from `config.json` as soon as
  the new release has written the file. If the old release needs them, keep a copy of the file.
- The old release reads a `custom-overlays.json` that has the fields `quic_ip` and `quic_port`, but drops them
  when it next writes the file. Enter them again after the next upgrade.
- The old release answers `add-custom-overlay` and `del-custom-overlay` with `[Error : -1 : ]` although it has done
  it. Look with `show-custom-overlays`, and do not repeat the command.

### 2. Deploy the registry and set parameter 46

> **From here on nobody can go back.** As soon as parameter 46 is set, a validator with the old release makes
> no masterchain blocks and accepts none. Never put the old release back after that, on any validator. The
> cure for one that was forgotten is the upgrade.

**Before anybody votes, ask every validator** with the new console:

```
$console "show-registry"
```

`status=unset` means that this node knows the registry. An old node answers with an error. No tool can do this for
you: `tosctl` does not know which release a validator runs. It only refuses to propose parameter 46 without
`--assume-all-validators-upgraded`, with which you say that you have asked all of them.

**Deploy the contract.** Anybody can, from a wallet on the masterchain. Send 60 TOS or more: nobody
should vote while the contract holds less than 50 TOS.

```
fift -s new-validator-registry.fif 0 registry
tosctl wallet send --from <wallet> --to <address> --amount 60 \
    --state-init-boc "$(base64 -w0 registry.init.boc)"
```

The script prints the address, in the form `-1:<64 hex characters>`. Anybody can compute it again.

**Propose** the value that the script has written, from a wallet on the masterchain:

```
tosctl vote offer create --param 46 --value-boc-file registry.param46.boc \
    --assume-all-validators-upgraded --wallet <wallet>
```

**Check, before each vote.** Each validator lets its own `tosctl` look at the proposal, and votes only if
the command succeeds:

```
tosctl vote offer check --hash <hash> --global-id <network> --format json
```

It computes the address itself and checks the proposal, the contract there and its balance, as described
[above](#address-and-deployment). For a proposal with another address, or in another network, it says `do not vote`
and names the failed checks. If only the node does not have the proposal yet, repeat the command. Keep the
report.

The endpoint in `chain_rpc` and the control server have to be those of the validator's own node. For the
first, start the node with `--json-rpc-address 127.0.0.1:<port>`; the restart of step 1 is the time to add it.

**Vote.** The node signs with its consensus key, and any wallet of the operator on the masterchain sends that to the
configuration contract. Use another wallet than the one that stakes, or wait until the stake is accepted:

```
$console "create-proposal-vote 0x<hash> vote.boc"
tosctl wallet send --from <wallet> --to -1:5555555555555555555555555555555555555555555555555555555555555555 \
    --amount 1 --bounce --body-boc "$(base64 -w0 vote.boc)"
tosctl vote offer diff --hash <hash>
```

What is not used comes back. The last command shows the rounds that are won. With two rounds, as at the
genesis, all vote once, wait until the validator set has changed (parameter 34) and half a minute more, check again
and vote once more. A vote in the same set counts only once. A vote is signed for the set that the node knows at
that moment. If the set changes before the vote arrives, the contract refuses it, although the wallet says
`Transfer sent`. So do not vote in the last minutes of a set. If `Voters` has not grown a minute after your vote and
the round is not won, vote again.

**Confirm.** Within a minute after the last vote `show-registry` says `status=ok` on every validator, with
`reason=no_row`, because nobody is registered yet. The chain goes on, and nobody is isolated.

**Going back** is possible until the last vote: nobody votes any more, and the proposal expires. After it, only
another vote could take the parameter away.

### 3. Register the addresses and the relays

1. The owner of each staking account names the operator ([Registering](#registering)).
2. Each operator sets the address, one command for each validator, not while an election is open in which it has not
   staked yet:

   ```
   tosctl registry set-address --node <name> --address <a.b.c.d:port>
   ```

3. The validators add at least two relays ([Setting up a relay](#setting-up-a-relay)):

   ```
   tosctl registry relay propose --adnl <id> --operator <account> --address <a.b.c.d:port> --out <file>
   tosctl registry relay sign <file> --node <name> --out <signature file>
   tosctl registry relay submit <file> <signature files> --wallet <name>
   ```

**Confirm** with `show-registry` on every validator: `reason=none`, no line `not_registered`, and every relay with
`usable=yes`. **Going back:** `tosctl registry set-address --clear` and a relay change with `--remove`. That
isolates nobody and stops nothing.

### 4. Turn the isolation on, one validator at a time

1. Look at `isolation-status`. Before the restart only `option` and `waiting` may be missing. Test each relay
   alone, as described [above](#setting-up-a-relay).
2. Add `--validator-isolation` to the start command and restart the node.
3. Wait until it is in step and has made a block. Then go on with the next validator.
4. Ten minutes after all conditions hold the node leaves the public network by itself, and `isolation-status` says
   `state=isolated` and `transport=limited`. While something is missing it stays public and says what.

**Going back** needs no restart, no vote and no other validator, and holds also after a restart:

```
$console "set-isolation off"
```

The node is public again within seconds. `set-isolation auto` allows the isolation again; the node then waits ten
minutes as before.

## Release note (for the release that adds the registry)

> Update `validator-engine-console` and `tosctl` together with the node. The entries of a custom
> overlay (`engine.validator.customOverlayNode`) have two new fields, `quic_ip` and `quic_port`. A
> console or a `tosctl` without them can neither add nor show the custom overlays of a node that has
> them, nor the other way round. A `custom-overlays.json` without the fields is read as before.
>
> Configuration parameter 46 names the validator registry. Vote it in only when **every** validator
> runs this release or a later one. An older node finds no meaning for 46 and refuses the whole
> configuration, so that validator can neither make masterchain blocks nor accept those of others.
> `tosctl vote offer create --param 46` refuses unless `--assume-all-validators-upgraded` is given.
>
> Only the validators and the relays in the registry are members of the internal overlays. The member
> certificates of these overlays are gone, with the console commands `add-fast-sync-overlay-client`,
> `del-fast-sync-overlay-client`, `import-fast-sync-member-certificate` and
> `sign-overlay-member-certificate`. A node that had one needs a place in the registry.
> The lists `fast_sync_member_certificates` and `fast_sync_overlay_clients` in `config.json` are read
> without effect and are gone when the node or `tos-pq-consensus-key` next writes the file; the operator
> has nothing to do.
>
> The following holds for every node, also without a registry:
>
> - Upgrade nodes that are still catching up first, or let them finish. An older node that loads a saved
>   state gives it up at the first refusal of an upgraded one, and starts again.
> - A public overlay admits at most 10 peers per IPv4 address. With more than eleven nodes behind one
>   address some may get few or no broadcasts. They follow by downloading blocks.
> - A full-node slave does not start with `--public-rebroadcast`: take the option out of its start command.

## Limits

- The rows are as safe as the wallets that write them. Those are Ed25519 wallets, which a
  quantum computer could forge. Whoever controls one can change or clear the address of that
  validator, but cannot sign for it: a connection still checks the identity of the peer.
- A validator can register any address, and can change it in every block at its own expense.
  Readers must apply only the latest state.
- Addresses are public and stay in the chain's history after they are cleared.
