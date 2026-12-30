# Validator registry

`crypto/smartcont/validator-registry.fc` is a masterchain contract that stores one
transport address (IPv4 address and QUIC port) for each account that stakes. A validator
registers once and again only when it changes hosts: the key of a row is `validator_id`,
the staking account, which stays the same while the ADNL id changes with every election.

The contract also holds the list of the [relays](#the-list-of-relays), which the validators
sign. Nodes do not read that list yet: until they do, a relay is set up as described under
[Setting up a relay](#setting-up-a-relay).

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

It sends nothing when the row already holds the address, when the owner has not named this
wallet, when parameter 46 is not a known deployment, and while an election is open in which
the account has not staked: both messages would use the same sequence number of the wallet.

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
file per staking account.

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
   arrive later, it replaces the address set now: read the row again and correct it.

### Moving nodes

**Move one node at a time, and wait before the next one.** `Done` only means that the registry
holds the new address. The others dial it once they have applied that block, but one that
lags, or runs a release that does not dial by the registry, may go on dialling the old address,
and until it dials the new one it can only answer what the moved node asks it. Until the
conditions below hold, count the moved node as missing, although it runs: when a second node of
a set of four was stopped in that state, the chain stopped.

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

writes the StateInit and the address. Anyone can deploy it, with the same result.

Parameter 46 holds one byte `01` and the 256 bits of the address. It is changed by an
ordinary proposal: more than three quarters of the weight of the validator set, in as many
rounds as parameter 11 asks for. A round is the time of one validator set. Two rounds, as in
the genesis template, need votes under two consecutive sets, so the first set that can finish
it is the next one.

Check the value before anybody votes. The configuration contract does not know its form; with
another one, for example without the first byte, the vote never takes effect.

- The first deployment has salt 0.
- A replacement uses the next salt. Release the readers that know it, deploy it, change
  the parameter, and let every owner register again.
- **Never point the parameter back to an earlier registry.** It still lists operators that
  have been replaced since. To go back, deploy the earlier code with a new salt.

## Reading

A node reads the registry from every masterchain state it applies and keeps the result as one
snapshot. It dials the members at the addresses of a usable snapshot, whether or not they can be
found in another way. It never writes: it signs nothing, sends nothing and pays for nothing.

The first condition that holds gives the status:

| Status | Meaning |
| --- | --- |
| `too_many_members` | The header of a validator set names more than 21 validators |
| `unset` | Parameter 46 is absent or zero |
| `wrong_contract` | Parameter 46 is not the address of a deployment this node knows |
| `not_active` | There is no such account, or it is not deployed or frozen |
| `unreadable` | The code, the data or the row of a member cannot be read |
| `ok` | The rows of the members were read |

A node computes the addresses it accepts from the code hash, the code depth and the salts
compiled into it, so parameter 46 alone cannot make it trust another contract. A replacement
with a new salt needs a release that knows the salt first.

Only the rows of the members of parameters 32, 34 and 36 are read. A row counts as registered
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

`not_registered` lists every member of the three sets without a usable address.

Two metrics, without labels, accounts or addresses, tell the operator to act:

| Metric | Value | What to do |
| --- | --- | --- |
| `registry_own_mismatch` | 1 if `reason` is anything but `none`; 0 while the node is catching up and while parameter 46 is absent | See the table above. A registration takes a few minutes, so alert after ten |
| `registry_contract_balance` | Nanotos; absent unless the status is `ok` | Top it up below 25 TOS |

## Isolation

A validator that is started with `--validator-isolation` can leave the public network and talk only to the members of the three validator
sets and to the relays of its custom overlays. Two commands of `validator-engine-console` belong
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
unmet=reachable: ...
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
| `relay` | An [approved relay](#setting-up-a-relay) with a configured address has been seen within 60 seconds |
| `internal-sources` | In the internal overlay of the masterchain and of every shard, a member has answered a ping sent within the last 60 seconds |
| `reachable` | This node and every other member of the current set have reached each other at the registered addresses within 60 seconds. Asked for only before the node leaves |
| `waiting` | All of this has held for ten minutes, and for six hours after a node returned because it was not `in-step` |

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

An isolated validator talks to no public node. A relay does that for it: a public full node, not a
validator, that is also a member of the internal overlays. It passes user messages from the public
to the validators, and blocks from the validators to the public. A validator with
`--public-rebroadcast` meets `no-public-duty` no longer, so it cannot be its own relay. Nor can a
node with external masterchain nodes (`full_node_slaves` in its configuration): it refuses to
start with that option.

A relay is known by its full-node ADNL id. `config.json` of the relay holds it as `fullnode`, in
base64, which is also the form the file below needs. The commands and options need it in
hexadecimal:

```sh
echo '<fullnode>' | base64 -d | xxd -p -c 32
```

1. Start the relay with `--public-rebroadcast` and `--accept-certs-from '*'`. The option also takes
   the ADNL id of one validator, but that id changes with every election. The relay needs a fixed
   public IPv4 address, from which its own connections must come too: an isolated validator
   accepts that address and no other.
2. Start each validator with `--public-relay <relay id>` and `--auto-sign <relay id>`, once for
   each relay, 16 at most. The first approves of the relay. The second lets it publish in the
   public overlays, see [overlay/README.md](../overlay/README.md#optional-public-relay).
3. Tell each validator where to dial the relay, because it can no longer look that up. That needs a
   custom overlay that names the relay with `quic_ip` and `quic_port`:

   ```json
   {
     "name": "relays",
     "nodes": [
       {"adnl_id": "<validator, base64>", "msg_sender": false, "msg_sender_priority": 0,
        "block_sender": true, "quic_ip": "", "quic_port": 0},
       {"adnl_id": "<relay, base64>", "msg_sender": false, "msg_sender_priority": 0,
        "block_sender": false, "quic_ip": "192.0.2.7", "quic_port": 31303}
     ],
     "sender_shards": [],
     "skip_public_msg_send": false,
     "use_quic": true
   }
   ```

   Here `192.0.2.7` stands for the relay's address. `quic_port` is the relay's own port plus 1000,
   unless `add-quic-addr` set another one there. List every validator and every relay, and give the
   same file to all of them with `add-custom-overlay <file>` in `validator-engine-console`. The
   validators need no address in it: theirs come from the registry. An entry with only one of the
   two fields, or with an address that cannot be the one of a single host, is refused.
   `show-custom-overlays` then ends the line of the relay with `(QUIC 192.0.2.7:31303)`.
4. Make the relay a member of the internal overlays: on a validator,
   `add-fast-sync-overlay-client <relay id> <slot>`. A validator has five slots, 0 to 4, and each
   relay needs one of its own there. From then on, also after a restart, the validator sends the
   relay a certificate every minute, and each one holds for an hour. Do this on several
   validators, or better on all: a certificate counts only while its signer is in the previous,
   the current or the next validator set.

A relay that is a member asks the validators in turn whether they answer, a few of them every one
or two seconds. Each such question in the masterchain overlay counts as seeing it.

`isolation-status` on the validator shows whether that works, before the node is isolated too. The
condition is met when there is no line `unmet=relay` any more. That says that some approved relay
works, not which one. Otherwise the line says what is missing:

| `unmet=relay:` | What to do |
| --- | --- |
| `none configured` | Step 2: the validator was started without `--public-relay` |
| `<id> without an address` | Step 3: no custom overlay of this validator gives that id an address |
| `<id> not seen` | Step 4, or the relay is down, has not caught up, or cannot reach this validator |

One relay that meets both conditions is enough, so have at least two, on different hosts. When the
last one has not been seen for 60 seconds, or its overlay is deleted, the validator returns to the
public network by itself, and its log says `Isolation: back to the public network, relay: ...`. It
goes on validating there. Once a relay is seen again, the ten minutes of `waiting` start anew. The
six hours do not apply.

**When every relay is gone**, the validators return to the public network after a minute. Until then
user messages are lost, though the node that took them has answered well: a node hands on a message
once. In the first ten seconds or so after the return a message can still get lost, and the public
node may answer with a timeout. A timeout says nothing: the message can be on chain a few seconds
later, or never. So look first whether the account has taken the message, for example by its number,
and send it again only if it has not.

A public node that knew the validators before they were isolated, and has run ever since, needs some
time after the return until it gets blocks again. In a test with six validators, isolated for eleven
minutes, that was 8 seconds. It is a measurement and no promise: it depends on the network, and on
how many sources still answer. It does not grow with the time the validators were isolated.

With a public node of an older version it can. That one lowers its opinion of a source with each
ping that is not answered, without a limit, and does not ask it as long as another one looks much
better, even if that has just died. In the same test it got no blocks for 57 seconds after the
return, and in an earlier one for about 85. A node that is more than two minutes behind refuses its
users. A relay that works again ends that, and so does a restart of the node.

**Is one particular relay ready?** Nothing shows that while another one works: no line of
`isolation-status`, no metric and no other command names a relay that is well.
`get-overlays-stats` is no proof either: a relay can be missing there, and `last_in_query` counts
other questions too and starts with the time at which the relay was noticed. So test each relay
alone: start the validator with only that one in `--public-relay`, and wait until `unmet=relay` is
gone. Then start it with the whole list. A validator is public after each start, so this has to
be done before it is isolated, or costs its isolation for that time. It shows that the relay reached
this validator then, and nothing about later: the validator counts only the last 60 seconds, and a
restart forgets what it has seen.

**Replacing relay A by relay B** needs B as a prepared spare:

- the validator was started with `--public-relay` and `--auto-sign` for B as well as for A;
- a custom overlay gives B its address, and B is a member of the internal overlays (steps 3 and 4);
- B has passed the test above once.

This does not guarantee that the validators stay isolated. No command shows today whether B reaches
a given validator now, so retiring A may mean a time in public. A validator that has seen neither
relay for 60 seconds returns to the public network by itself and goes on validating there. It
leaves again by itself when all conditions, with B seen, have held for ten minutes. So stop A at a time when that is acceptable,
and look at `isolation-status` on every validator more than a minute later. If it says
`unmet=relay`, B does not reach that validator: start A again, or repair B. Keep A as it is, with
its overlay entry and its membership, until every validator does without it.

An identity that was not approved at the start needs a restart of the validator. It is public after
that until all conditions have held for ten minutes again. So do steps 1, 3 and 4 for the new relay
first, and restart one validator after the other, with the old relays still in the list.

To change the custom overlay, first add one with another name and the new list, and then delete
the old one with `del-custom-overlay <name>`. The other way round the validator has no relay in
between and returns to the public network. A relay that is in both has the same address in both.

**Removing a relay for good.** No command revokes a certificate. `del-fast-sync-overlay-client
<relay id>` only stops this validator from issuing further ones:

1. Give that command on every validator that was given `add-fast-sync-overlay-client` for the
   relay. One that is left out goes on renewing the membership.
2. Wait an hour. The last certificate of each validator holds for 3600 seconds from its issue, or
   until its signer is in none of the three validator sets. One that was made by hand with
   `sign-overlay-member-certificate` holds until the time given there.
3. Replace the custom overlay by one without the relay, as above. This is separate from the
   membership and does not end it. The allowlist of an isolated validator holds IPv4 addresses,
   not identities. The address is refused only once the transport has taken over the new list, and
   only if no member of the three validator sets has registered the same address and no other
   custom overlay names it.
4. Take its `--public-relay` and `--auto-sign` out at the next restart. Until then the validator goes
   on approving of it and signing its certificates for the public overlays, each for another hour.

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

## Limits

- The rows are as safe as the wallets that write them. Those are Ed25519 wallets, which a
  quantum computer could forge. Whoever controls one can change or clear the address of that
  validator, but cannot sign for it: a connection still checks the identity of the peer.
- A validator can register any address, and can change it in every block at its own expense.
  Readers must apply only the latest state.
- Addresses are public and stay in the chain's history after they are cleared.
