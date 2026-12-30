# Quantum self-pay wallets

This is a separate contract and ABI from the module/fee-vault Quantum wallet,
which is being retired; self-pay is the single Quantum wallet. The iOS and
Android v1.0.4 wallets use it. It is not released: the open gates are listed in
the [release status](wallet-quantum-release-status.md).

## Create, restore, and fund a wallet with tosctl

Use the opt-in Quantum wallet tools for Ubuntu 24.04 on x86-64 or arm64. The
archive includes `bin/tosctl` with `pq-wallet` and the matching native
`bin/tos-proof-verify`. Apple silicon users can obtain the equivalent
`tos-wallet-tools-arm64-macos` Actions artifact for a tag, targeting macOS
15.0 and later. Actions retains this download for 14 days. Select the
commit and verify the archive as described in
the [release policy](tos-release-policy.md#quantum-wallet-tools).

Set `TAG` to the approved release tag and `PLATFORM` to
`linux-x86_64`, `linux-arm64`, or `macos-arm64`. Use the trusted
archive SHA-256 from the verification step as `WALLET_ARCHIVE_SHA256`.

```sh
archive="tos-wallet-tools-$PLATFORM.tar.gz"
wallet_tools="$HOME/.local/tos-wallet-tools/$TAG"
wallet_tosctl="$wallet_tools/bin/tosctl"
wallet_proof_verify="$wallet_tools/bin/tos-proof-verify"
printf '%s  %s\n' "$WALLET_ARCHIVE_SHA256" "$archive" | shasum -a 256 -c - &&
  mkdir -p "$HOME/.local/tos-wallet-tools" &&
  mkdir "$wallet_tools" &&
  tar -xzf "$archive" -C "$wallet_tools" &&
  (cd "$wallet_tools" && shasum -a 256 -c SHA256SUMS)
```

Call the extracted tools by their absolute paths. Both CLI builds can
report the same version. The wallet build shows `--type` in the create help
and recognizes both self-pay commands.

```sh
"$wallet_tosctl" --version &&
  "$wallet_tosctl" wallet create --help | grep -F -- '--type' &&
  "$wallet_tosctl" wallet self-pay-restore --help &&
  "$wallet_tosctl" wallet self-pay-send --help
```

For a source build, compile the proof verifier in the same checkout and
enable the existing wallet feature.

```sh
cmake --build build --target tos-proof-verify
cargo build --manifest-path tosctl/src/Cargo.toml --target-dir build/wallet-cargo \
  --locked -p tosctl --features pq-wallet
wallet_tosctl="$PWD/build/wallet-cargo/debug/tosctl"
wallet_proof_verify="$PWD/build/lite-client/proof-verify/tos-proof-verify"
```

Use an encrypted vault configured for your local `tosctl`. Obtain the
intended chain's signed global ID (ConfigParam 19), AUTH namespace
(ConfigParam 48), independently verified zerostate, and lite-server
configuration before creating an address.

The AUTH namespace is the field `network_tag` of ConfigParam 48: the 32 bytes
that follow the one-byte constructor tag of that parameter's cell, written as
64 hex digits. The lite client prints the parameter with its fields:

```sh
./lite-client/lite-client -C global.config.json -c "getconfig 48"
```

Take the digits after `network_tag:x`. Read the global ID in the same way with
`getconfig 19`.

```sh
"$wallet_tosctl" wallet create --name my-quantum-wallet --type quantum --algorithm mldsa44 \
  --quantum-global-id "$GLOBAL_ID" --quantum-namespace "$AUTH_NAMESPACE_HEX" \
  --quantum-identity wallet-identity.json --mnemonic-backup-file wallet-words.txt
```

`--type quantum` defaults to ML-DSA-44. Select `--algorithm mldsa87` for a
v2 wallet or `--algorithm mldsa65` for a v3 wallet. Both require global
version 17 for external payments.
Creation derives the address offline. Verify your target chain meets the v17
payment prerequisites before funding it. The command derives a separate
SLH-DSA rescue key, prints the public wallet address, and saves both secret
roles in the vault unless `--only` is given (below). A wallet that owns a
staking pool is not made this way: see
[The two keys on two machines](#the-two-keys-on-two-machines).
Keep the 24-word backup offline. Keep the original public
identity with it, including the public keys and the network and subwallet IDs
that reproduce the same address. Protect the backup from other users and
processes. The command saves it to a new private file.

To rebuild the encrypted vault records, use the identity file and the words
with the same wallet command and the configuration for the replacement vault.

```sh
"$wallet_tosctl" wallet self-pay-restore --quantum-identity wallet-identity.json \
  --mnemonic-backup-file wallet-words.txt
```

The command checks the address from the wallet's first keys in the identity
file, and takes the words when they derive the first keys, the keys of the
file's `current` section, or those of a change recorded in its `candidate`
section (see [the identity file after a change](#the-identity-file-after-a-change)).
After a migration, use the new words with the identity file that names the new
keys. The first words are refused with such a file: they derive keys that the
wallet no longer obeys. Words that fit none of the three are refused. The
command compares with the identity file and not with the chain; `prepare` and
`sign` check the keys the wallet really has, by proof, before every signature. A restore
never replaces or removes a record that is already in the vault.

`wallet create` and `self-pay-restore` store both keys unless `--only daily`
or `--only rescue` is given. With it the vault receives that one key; the
other exists in the 24 words alone until it is restored somewhere. Both keys
follow from the same 24 words: `--only` decides what a vault holds, not what
the words can restore. A machine that is given the words can make both keys,
whatever `--only` says. To give a signing machine the daily key without the
words, see
[Hand the daily key to the signing machine](#hand-the-daily-key-to-the-signing-machine).

Send funds to the printed basechain address and leave a balance for fees.
Construct a payment locally after that deposit is finalized. Provide a proof
verifier configuration with live state, lite-server endpoints and your trusted
zerostate anchor. Create the anchor using
`"$wallet_proof_verify" anchor --zerostate /absolute/path/to/zerostate.boc`. Use
absolute paths for `executable`, `anchor_file`, `liteserver_config`, and
`live_state_file` in the JSON configuration. Set `executable` to the
absolute path in `wallet_proof_verify` and set `live_max_age_seconds` to
60. The command checks the chain parameters and the wallet's
authenticated account at one checkpoint. If the account is funded and
uninitialized, the first payment includes the original StateInit and deploys
the wallet. Later payments verify the installed code and use the proven nonce
for the selected signing role.

```sh
"$wallet_tosctl" wallet self-pay-send --quantum-identity wallet-identity.json \
  --proof-config proof-verifier.json --recipient "$RECIPIENT_RAW_ADDRESS" \
  --amount-nanotos 1000000000 --output payment.boc
```

The CLI checks both CP21 budgets independently before signing.

| Payment | Minimum pre-ACCEPT credit | Minimum paid execution limit |
| --- | ---: | ---: |
| v2 ML-DSA-87 PRIMARY | 32,000 | 34,000 |
| v3 ML-DSA-65 PRIMARY | 26,000 | 29,000 |
| v2 or v3 SLH-DSA RESCUE | 25,500 | 30,500 |

At an unadjusted CP21 credit of 20,000, neither PRIMARY nor RESCUE payments
work for v2 or v3 wallets. A chain that serves these wallets must raise the
basechain CP21 credit to at least the PRIMARY figure of the profile it
supports; that credit also covers RESCUE. The paid execution limit must meet
the RESCUE figure as well, which is the higher one for v3.

Add `--rescue` to pay with the enrolled SLH-DSA key. A rescue payment
uses the current proven authority, epoch
and rescue nonce, including in rescue-only mode while the enrolled rescue
key remains installed. The wallet contract reads the network's AUTH policy
(ConfigParam 48) for the daily key only, so `--rescue` neither asks for a
proof of that parameter nor needs it to exist. `self-pay-send --rescue`
takes v2 and v3 wallets; for a v1 wallet use `wallet owner prepare --rescue`,
described below.

To submit immediately, add `--broadcast --network-pin network-pin.json` when
building the payment. Use a new output filename and a network pin that matches
the trusted zerostate. The pin is a JSON file with these five fields; the two
hashes are those of the zerostate anchor, in hex:

```json
{
  "network_id": "tos:<your name for the network>",
  "global_id": 0,
  "zero_state_root_hash": "sha256:<64 hex digits>",
  "zero_state_file_hash": "sha256:<64 hex digits>",
  "workchain_id": 0
}
```

 The command saves the exact BOC before submitting and
prints the message hash. Verify the finalized transfer by that hash before
preparing another payment. The signed payment expires 120 seconds after the
proven checkpoint. Keep the live proof verifier's maximum age below that
window.

The branch chain CI rehearses this flow on disposable chains for v16 ML-DSA-44
and v17 ML-DSA-87 and ML-DSA-65 at CP21 32,000. Separate v17 runs deploy and pay
through each newer profile's rescue key at CP21 25,500. The v3 rescue run also
checks that the CLI rejects a PRIMARY payment at that credit. Each run creates a
wallet with the CLI, funds it from the disposable Genesis wallet, and
broadcasts the first payment with a pin derived from the chain's local
zerostate. It restores the backup into a second vault before broadcasting the
next payment. The retained evidence binds both exact CLI messages to the
finalized wallet transactions and the recipients' balances.

## Order a staking pool from an offline machine

A self-pay wallet can own a single-nominator pool. The pool knows only the owner's
address: whoever holds the wallet's daily key can withdraw the principal, name another
operator and replace the pool's code. Use a separate wallet for this purpose. Do not pay
everyday bills with it, do not install it on a phone, and keep its daily key only on a
signing machine that has no network and an encrypted disk. Keep the rescue key off that
machine and the 24 words on paper; see
[The two keys on two machines](#the-two-keys-on-two-machines).

A new owner wallet needs no step of its own to become active. Send it funds; its first
owner order carries the wallet's code and deploys it. Do not use `self-pay-send` to
activate it: that payment is unknown to the signing ledger.

`wallet owner` splits an order into three commands:

| Command | Machine | What it does |
| --- | --- | --- |
| `prepare` | online | Reads proven state and writes a request directory with its proofs |
| `sign` | offline | Checks the proofs, rebuilds the request, shows it, asks, and signs |
| `submit` | online | Sends exactly the signed bytes and reads the result at the target account |

The orders are `deploy-pool` (with the first deposit), `deposit`, `withdraw`,
`change-operator` and `transfer` (to an active account in workchain 0 or in the
masterchain, or to another self-pay wallet named by its identity file; see
[Pay an account or another wallet](#pay-an-account-or-another-wallet)). Three more
operations change the wallet itself: `pause`, `lock` and `migrate`. They go the same way;
see [Pause, lock and new keys](#pause-lock-and-new-keys).

### The two keys on two machines

The daily key signs the orders. The rescue key pauses, locks and migrates the wallet, and
signs orders when the daily key must not. A vault that holds both gives whoever gets it
both powers, so an owner wallet has two offline machines: the daily signing machine holds
the daily key only, and a second one, the rescue machine, holds the rescue key only.

Both keys follow from the same 24 words, so a machine that has read the words could have
made both keys. The words therefore never reach the daily signing machine. The wallet is
made on the rescue machine, and the signing machine is given the daily key alone, in a
transfer file.

Make the wallet on the rescue machine, without `--only`:

```sh
"$wallet_tosctl" wallet create --name my-owner-wallet --type quantum --algorithm mldsa87 \
  --quantum-global-id "$GLOBAL_ID" --quantum-namespace "$AUTH_NAMESPACE_HEX" \
  --quantum-identity wallet-identity.json \
  --mnemonic-backup-file "$WORDS_DIRECTORY/wallet-words.txt"
```

The command writes the 24 words to that file and never to the screen. Whoever has the
words has both keys, so the file does not stay on the machine:

1. Let `WORDS_DIRECTORY` be a new directory of your user alone on a filesystem that lives
   in memory, for example `mkdir -m 700 /dev/shm/owner-words`. A words file that was
   written to a disk can outlive its deletion.
2. Write the words on paper by hand, twice, and keep the two papers apart from each other
   and from both machines.
3. Prove a paper before you fund the wallet. Still on the rescue machine, type the words
   from the paper into a new file of mode 0600 in such a directory and run:

   ```sh
   "$wallet_tosctl" wallet self-pay-restore --quantum-identity wallet-identity.json \
     --mnemonic-backup-file "$WORDS_DIRECTORY/typed-words.txt" --only rescue
   ```

   It answers `restored the wallet's first keys`. Words that do not derive both keys of
   the identity file are refused, so the answer covers the daily key as well. The record
   that is already in the vault is checked and left as it is.
4. Destroy the words files.
5. Hand the daily key to the signing machine and take it out of this vault, as
   [the next section](#hand-the-daily-key-to-the-signing-machine) describes.
6. Keep the rescue machine offline, switched off and locked away, with its vault and its
   signing ledger. Never type the words on the daily signing machine, and never restore a
   key there with `self-pay-restore`: a machine that has read the words is a machine that
   could hold the rescue key.

#### Hand the daily key to the signing machine

Two commands carry the daily key, and only the daily key, from the machine that made it
to the signing machine. Neither reads the network, and neither takes the 24 words.

```sh
# Offline, on the rescue machine. The passphrase is typed twice and not shown.
"$wallet_tosctl" wallet owner export-daily-key --quantum-identity wallet-identity.json \
  --output daily-key.transfer --remove-from-vault

# Offline, on the daily signing machine, with the public identity file and the transfer
# file. The passphrase is typed once.
"$wallet_tosctl" wallet owner import-daily-key --quantum-identity wallet-identity.json \
  --transfer-file daily-key.transfer
```

`export-daily-key` writes a new private file that names the wallet, the network, the
algorithm of the daily key, whether it is the wallet's first daily key or a later one,
and the public key, and holds the key itself sealed under the passphrase (Argon2id, then
AES-256-GCM). The named fields are sealed with the key: a file in which one of them was
changed does not open. The command has no way to write a rescue key. It reads the file
back from the disk and opens it before it does anything else. With `--remove-from-vault`
it then takes the daily key out of this machine's vault; without it the last line says
that the key remains. Choose a passphrase of twelve bytes or more (at most 1024), and
carry it apart from the file. Removing the record does not erase earlier copies of the vault file
that a disk or a backup may still hold.

`import-daily-key` asks for the passphrase and stores the key only when all of this
holds: the file opens, it names this wallet and this network, the algorithm is that of
the wallet's daily key, the public key is the daily key that the identity file names as
current (or that of a change recorded in it), and the sealed key gives exactly that
public key. It then makes one signature with the stored key and verifies it with the
public key of the identity file. Any other file, and a wrong passphrase, is refused and
nothing is written. A vault that holds a rescue key of this wallet takes no daily key.
An existing record is never replaced, and the same file a second time changes nothing.
Destroy the transfer file after the import.

To check what a vault holds:

- `"$wallet_tosctl" key ls` prints `Keys: (N)` and one row per record, with the
  algorithm and a `Role` column: `daily` or `rescue` for a key of a self-pay wallet. The
  row cuts a long name, so the full name of such a record follows on a line of its own,
  `record self-pay:<address>:<algorithm>`; a key that a migration installed has the first
  32 digits of the SHA-256 of its public key after the algorithm. After the hand-over the
  rescue machine shows one `rescue` row for the wallet and the signing machine one `daily`
  row. Apart from `--remove-from-vault` and `key rm`, the commands never remove a key, so a
  vault that received new keys in a migration shows more.
- On the daily signing machine, `wallet owner new-keys` with two new file names must be
  refused with `this vault does not hold the wallet's current rescue key. ... nothing was
  written`. Do not try this on the machine that holds the rescue key: there it succeeds,
  and adds two unused keys to the vault.
- The first `sign` on a machine, for a wallet that has been used, says after the words
  `new ledger` for which key the answer is recorded: `for the daily key only: this vault
  does not hold the rescue key`, or `for the rescue key only: this vault does not hold the
  daily key`.
- `sign` for a request of the key that the vault does not hold shows the order, asks for
  the operation name, and then ends with `this machine's vault does not hold the wallet's
  current rescue key` (or `daily key`). Nothing is signed.

Each machine has an owner configuration and a signing ledger of its own. What follows from
two ledgers is described under [the signing ledger](#the-signing-ledger); what a
migration does to the two vaults under
[Machines and keys after a migration](#machines-and-keys-after-a-migration).

### Files to provision

Add the pools to the wallet's public identity file, on both machines:

```json
"pools": [{ "name": "main", "initial_operator": "-1:<64 hex digits>" }]
```

`initial_operator` is the operator the pool was, or will be, created with. It fixes the
pool's address together with the wallet address and the pool code, so do not change it when
the operator changes later. The commands compute the address and never read it from a file.

Write an owner configuration on each machine. Copy it by a trusted way, never together
with a request.

```json
{
  "schema": "tos-owner-config-v1",
  "global_id": 0,
  "namespace": "<ConfigParam 48 tag, 64 hex digits>",
  "ledger": "/absolute/path/owner-ledger.json",
  "proof": {
    "executable": "/absolute/path/tos-proof-verify",
    "anchor_file": "/absolute/path/anchor.json",
    "timeout_seconds": 60
  },
  "online": {
    "liteserver_config": "/absolute/path/global.config.json",
    "live_state_file": "/absolute/path/live-state.json",
    "live_max_age_seconds": 60
  }
}
```

The signing machine's file must not have the `online` section; `sign` refuses it.

The daily key comes from the vault that `VAULT_URL` names. These commands accept only a
vault in a local file (`file://`) and refuse a remote one. The directories that hold the vault
and the ledger, and those above them, must not be writable by other users or by a group; use
`chmod go-w` where needed. Each of these directories must also belong to root or to the user
who runs the command. A refusal names the directory, its mode and its owner.

This rules out some places to run the signing machine's commands. Inside an unprivileged
user namespace, and in containers set up that way, the directories above the working
directory appear to belong to an unmapped user, and the check refuses them. Run `sign`
and `new-keys` as an ordinary user on the machine itself.

`submit` also needs the general `tosctl` configuration on the online machine:
`tosctl-config.json` in the current directory, or the file named by `--config` or
`CONFIG_PATH`. `tosctl config generate` writes one, with a placeholder address in its
`chain_rpc` section. Replace the placeholder: the section must name an
endpoint of the same network that serves the transaction history of the wallet, the pool
and the recipients of transfers:

```json
"chain_rpc": { "urls": ["https://<your endpoint>/"] }
```

Check that this file is there and that the endpoint answers before you sign, because the
validity of a signature runs from the moment of the proven state. Without the endpoint the
signed order cannot be sent and its result cannot be read.

### Check an identity file before funding

A wallet's address follows from its birth identity: the format of the identity file (which
fixes the wallet code and the daily algorithm), `global_id`, `namespace`, `wallet_id`, and
the first daily and rescue keys. The `address` written in the file is a statement, and
money sent to a stated address that the keys do not give is out of reach of those keys.
Before anybody pays a new wallet, check its public identity file:

```sh
"$wallet_tosctl" wallet owner check-identity --quantum-identity wallet-identity.json
```

The command reads that one file and nothing else. It needs no configuration, no
`VAULT_URL`, no ledger, no keys and no network, and it writes nothing, so it runs on any
machine that has the file. It applies the checks that `prepare`, `sign` and `submit` apply
to the identity file itself, with the same code: the format, the sizes of the keys and of
the namespace, the pools, the `current` and `candidate` sections, and that the stated
address is the one the birth identity produces. It does not compare the file with an
owner configuration, and it proves nothing about the chain or about who holds the keys.

| Exit status | Meaning | Output |
| --- | --- | --- |
| 0 | Every check passed, and the stated address is the derived one | One line of JSON on standard output |
| 3 | Every other check passed, and the stated address alone is wrong: it is not the one the birth identity gives | One line on standard error with both addresses |
| 1 | Any other refusal, whatever the stated address is: the line cannot be written (its reader has gone), no file, not a regular file, an empty, cut or oversized file (more than 32,768 bytes), not JSON, missing or unknown fields, an unsupported format, a key or namespace of the wrong size, an invalid pool or authority | One line on standard error with the reason |
| 2 | The command line is wrong | The usage text on standard error |

Status 3 is given only after the pools and the `current` and `candidate` sections have
passed as well, so it says that nothing but the stated address is wrong. A file with a
wrong address and another defect is refused with status 1 for that defect.

Pay only after status 0, and pay the `derived_address` of the line:

```json
{
  "report": "tos-owner-identity-check-v1",
  "result": "ok",
  "schema": "tos-quantum-self-pay-identity-v2",
  "wallet_version": 2,
  "algorithm": "ML-DSA-87",
  "rescue_algorithm": "SLH-DSA-SHA2-128s",
  "global_id": 42,
  "namespace": "4242424242424242424242424242424242424242424242424242424242424242",
  "workchain": 0,
  "wallet_id": 49,
  "derived_address": "0:aa3d42414bfe467e815b6883a61b08123717690b7d37df2ade54b2ab863862a8",
  "stated_address": "0:aa3d42414bfe467e815b6883a61b08123717690b7d37df2ade54b2ab863862a8",
  "primary_key_sha256": "647ec2aec95bda92a029f97cb433bf9c16ff5afd7b780779f0b1499139a98d03",
  "rescue_key_sha256": "0d6ba19b62531ccb0deb8804313eca283c69560f66f1b7b8a2c1592ae8c35c6b",
  "initial_authority": true,
  "current_authority": {
    "primary_key_sha256": "647ec2aec95bda92a029f97cb433bf9c16ff5afd7b780779f0b1499139a98d03",
    "rescue_key_sha256": "0d6ba19b62531ccb0deb8804313eca283c69560f66f1b7b8a2c1592ae8c35c6b",
    "policy": 1
  },
  "candidate": false,
  "pools": [
    {
      "name": "main",
      "initial_operator": "-1:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
      "address": "-1:2bd28917e6d25ab55e2dc77835b3acd2f857450a116513ed5b9544b635e58c2a"
    }
  ]
}
```

The command prints this as a single line, with the fields in this order; it is spread
out here for reading. The example is a throw-away test identity of no network.

| Field | Content |
| --- | --- |
| `report` | `tos-owner-identity-check-v1`, the format of this line. Fields are only ever added |
| `result` | `ok`. A refusal prints no such line |
| `schema` | The format of the identity file |
| `wallet_version`, `algorithm`, `rescue_algorithm` | What that format fixes: version 1, 2 or 3 with `ML-DSA-44`, `ML-DSA-87` or `ML-DSA-65`, and `SLH-DSA-SHA2-128s` |
| `global_id`, `namespace`, `wallet_id` | As in the file; `namespace` is the network tag in lowercase hex |
| `workchain` | The workchain of the derived address, always 0 |
| `derived_address` | The address computed from the birth identity |
| `stated_address` | The `address` of the file, equal to `derived_address` on this line |
| `primary_key_sha256`, `rescue_key_sha256` | SHA-256 of the first daily key and of the first rescue key, in lowercase hex |
| `initial_authority` | `true` when the keys the file names as obeyed now are the birth keys with policy 1: the file has no `current` section, or one that repeats exactly those. `false` when its `current` section names other keys or policy 2, that is, the file records a pause or a migration |
| `current_authority` | The fingerprints and the policy of the keys the file says the wallet obeys now; with `initial_authority` `true` they are the birth fingerprints and policy 1. Nothing proves them here |
| `candidate` | `true` when the file has a `candidate` section: a pause or a migration was signed or sent from a machine with this file and no proof has decided it yet. `false` when there is none |
| `pools` | Each pool of the file with its `name`, its `initial_operator` and the pool `address` computed from the pool code, the derived wallet address and that operator |

The refusal with status 3 reads, on one line:

```text
command failed: the identity file states the address "<as in the file>" but its wallet id, network and birth keys give <derived address>
```

It repeats at most 128 characters of the stated address. `name`, `pools`, `current` and
`candidate` do not enter the address; every other field of the file does.

The command makes no decision about `initial_authority` and `candidate`; both only repeat
what the file holds. The file of a wallet that was never used has `initial_authority`
`true` and `candidate` `false`. Any other pair means that this copy of the file has been
through a pause or a migration, or was written by hand; the address is the same either
way, and whoever pays decides what to make of it.

Hex in the file is read by its bytes. The birth keys and the namespace may be written with
capital letters, and the file then passes with the same address; the line prints
`namespace`, the addresses and every fingerprint in lowercase whatever the file's
spelling, so they can be compared as text. The stated `address` and the keys of the
`current` and `candidate` sections have one spelling, lowercase, and are refused otherwise
(a stated address in capitals with status 3).

Only a regular file is read, directly or through a symbolic link. A pipe, a directory or a
device is refused with status 1 at once, and the command never waits for one. The two keys
have different sizes, so a file with the keys in each other's place is refused with
status 1 for the size of a key, not with status 3.

### One order from start to end

The first order on a machine starts that machine's ledger. `prepare` and `sign` each take
`--new-ledger` once, on the machine they run on: `prepare` prints a warning, `sign` asks for
the words "new ledger". Without the option the first use stops when the ledger is opened.
This is the first enrolment of a machine only; a ledger that was lost is a different case
with its own steps, described under recovery below.

```sh
# Online, first use of this machine only.
"$wallet_tosctl" wallet owner prepare --new-ledger --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --operation 2027-01-deposit-1 --output request-1 \
  deposit --pool main --amount-nanotos 250000000000000

# Offline, first use of this machine only, with the directory request-1 on removable media.
"$wallet_tosctl" wallet owner sign --new-ledger --quantum-identity wallet-identity.json \
  --owner-config owner-offline.json --request request-1 --output signed-1.json
```

Every later order leaves the option out:

```sh
# Online.
"$wallet_tosctl" wallet owner prepare --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --operation 2027-01-deposit-1 --output request-1 \
  deposit --pool main --amount-nanotos 250000000000000

# Offline, with the directory request-1 on removable media.
"$wallet_tosctl" wallet owner sign --quantum-identity wallet-identity.json \
  --owner-config owner-offline.json --request request-1 --output signed-1.json

# Online, with signed-1.json.
"$wallet_tosctl" wallet owner submit --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --signed signed-1.json
```

The other orders replace the last line of `prepare`:

```sh
deploy-pool --pool main --amount-nanotos 250000000000000
withdraw --pool main --amount-nanotos 1000000000000
change-operator --pool main --new-operator "$NEW_OPERATOR"
transfer --to "$RECIPIENT_RAW_ADDRESS" --amount-nanotos 1000000000
transfer --to-identity their-wallet-identity.json --amount-nanotos 1000000000
```

`--operation` is your own name for one piece of business, up to 64 letters, digits, dots,
underscores and dashes. Keep the same name when you prepare the same business again: the
ledger uses it to stop a second payment. The ledger binds the name, not the signature: the
signed message of a deployment, a deposit or a transfer does not contain it. One signed
request belongs to one name. `sign` and `submit` refuse a request that their ledger knows
under another name, and the first name that `submit` records for a request on a machine
stays with it there. `submit` also refuses a signed file whose name already belongs to
another request that may have executed. Each machine has its own ledger; one ledger cannot
check a name that only the other one has recorded.

`prepare` prints the path of the request, then for an order to a pool a line
`pool <name> <address>` with the address it computed, then `request_hash`. Look at that
address in a block explorer before you carry the request to the signing machine. `sign`
shows the same address again, computed on the signing machine.

`prepare` also notes in its ledger under which name it prepared the request. `submit` on
that machine refuses a signed file that gives the request another name. Such a note is not a
signature: it takes no nonce, it does not stop another request, and preparing the name again
replaces it. A request that was prepared on another machine has no note and is treated as
before.

`sign` prints every value it is about to sign: the order, the destination, the amounts, the
key, the nonce, the deadline and the age of the state. Compare them with what you intended,
then type the operation name. No option skips this step. `--new-ledger` asks one more
question first; read [the signing ledger](#the-signing-ledger) before you answer it.

A signature is valid for 1,800 seconds after the proven state unless `--valid-for` says
otherwise (600 to 3,600). `sign` refuses when fewer than 300 seconds are left, so carry the
request to the signing machine without delay and keep that machine's clock right.

### What the signing machine checks

It trusts its own identity file and configuration and nothing that is written in the
request. It verifies the proofs against its own zerostate anchor, takes the authority, the
epoch and the nonce from them, builds the complete request again, and signs only when the
received bytes are identical. A different destination, amount, mode or flag, a second action,
attached code, another currency or a trailing byte is refused.

### Pay an account or another wallet

`transfer` names its recipient in one of two ways. They exclude each other.

| Form | Recipient | If the recipient does not take it |
| --- | --- | --- |
| `--to 0:<64 hex digits>` | An account in workchain 0 that is proven active when the request is prepared | The payment comes back (bounceable) |
| `--to -1:<64 hex digits>` | The same in the masterchain | The payment comes back (bounceable) |
| `--to-identity <file>` | Another self-pay wallet of this network, named by its public identity file. It may be active, not initialized, or have no account yet | **The payment does not come back** (not bounceable) |

A typed address must be written in lowercase hex. `prepare` refuses a typed address that is
not proven to be an active account, in either workchain, with `the recipient is not proven
to be an active account; a wallet that is not active yet is paid by --to-identity`. It
refuses every other workchain, and a payment of the wallet to itself. The title of the order
on the signing screen names the workchain: `transfer in workchain 0`, or `transfer to the
masterchain (workchain -1)`.

#### A wallet named by its identity file

Use this for a wallet that has not been used yet, such as a new owner wallet that needs its
first funds. Such a wallet has no code on the chain, so nothing could send a mistaken
payment back. The address is therefore never typed. Give `prepare` the public identity file
that the recipient's `wallet create` wrote:

```sh
"$wallet_tosctl" wallet owner prepare --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --operation 2027-01-fund-new-owner --output request-2 \
  transfer --to-identity their-wallet-identity.json --amount-nanotos 5000000000
```

From that file only the birth identity is read: the format (which fixes the wallet version),
`global_id`, `namespace`, `wallet_id`, and the first daily key and first rescue key
(`primary_key`, `rescue_key`). These six items fix the address for good. The tool computes
the address from them and refuses the file when its `address` is another one (`the identity
file does not give the address its birth identity produces`) or when it belongs to another
network than the paying wallet (`the identity file belongs to another network`). The
sections `name`, `pools`, `current` and `candidate` are not read; any other field is
refused.

`prepare` proves the state of the recipient's account at the block of the request. It
accepts an active account, an account that is not initialized, and proven absence of any
account. It refuses a frozen account: the payment would be credited to it and stay out of
reach. When the proven account owes storage fees, it also refuses an amount below that
debt plus 1 TOS, and names the debt and the least amount: `the recipient owes <d> nanotos
of storage; a payment of <a> nanotos would be consumed by that debt and the account could be
deleted. Send at least <m> nanotos`. A smaller payment would go to the debt, and the
network deletes an account that is not initialized and left empty.

The request carries the six items and no address. The signing machine computes the address
again from them and shows:

```
              order  transfer to a wallet named by its birth identity (workchain 0)
          recipient  0:<the address computed on this machine>
recipient birth daily key (SHA-256)  <fingerprint of the first daily key>
recipient birth rescue key  <the first rescue key>
               NOTE  these are the keys the address was created from; after a key change the wallet obeys other keys
            WARNING  not bounceable: this payment will not come back
       wallet sends  5.000000000 TOS (5000000000 nanotos) to 0:<address>, mode 3, not bounceable
    ...
    recipient state  the online machine reports the recipient as not active yet (not verified on this machine)
            WARNING  no trusted recipient file was given: compare the address with a reference you obtained yourself
```

**What you must compare, and against what.** The computation proves that the address
belongs to the identity in the request. It does not prove that this identity is the wallet
you mean to pay: whoever controls the online machine can put the complete, valid identity
of another wallet into the request, and everything on the screen is then consistent for that
other wallet. Only a reference that did not travel with the request tells the two apart:

- Best: put the recipient's identity file on the signing machine yourself, by a way you
  trust (the same care as for the owner configuration), and give it to `sign`:

  ```sh
  "$wallet_tosctl" wallet owner sign --quantum-identity wallet-identity.json \
    --owner-config owner-offline.json --request request-2 --output signed-2.json \
    --recipient-identity trusted/their-wallet-identity.json
  ```

  `sign` then compares the address and all six birth items with the request. A difference
  in any of them ends with `the request pays another wallet than the trusted recipient file
  names` and nothing is signed. This refusal comes before the ledger is opened, so with
  `--new-ledger` it starts no ledger. When they agree the screen says `recipient matches the
  trusted file <path>`. The option is refused for a request that was not made with
  `--to-identity`.
- Without that file: compare the address on the screen, character by character, with the
  address you obtained from the recipient yourself, for example read to you from the
  screen of the machine that created that wallet. The two fingerprints help to recognise
  the wallet; the address is what the money goes to.

The keys on the screen are the wallet's birth keys. They are shown because the address
follows from them. A wallet whose keys were replaced since still has this address and
obeys other keys.

The line about the recipient's state repeats what the online machine wrote into the request
(`recipient_reported`: `active` or `not_active`). The signature does not cover it and the
signing machine cannot check it. It is information, not a safeguard.

#### How such a payment is settled: credit only

A wallet that is not active runs no code when it is paid, so there is no executed
transaction to wait for. For a payment made with `--to-identity`, and only for it, `submit`
proves two facts and nothing else:

1. the transaction in which the paying wallet used this request sent exactly the message of
   this order, and
2. the recipient's account has a transaction whose inbound message is that same message.

It then reads the result from transaction 2. A balance that grew, or the fact that nothing
came back, proves nothing and is never used.

| Result | When |
| --- | --- |
| `confirmed` | Transaction 2 was found, it credited more than 0, and the account is `uninit` or `active` afterwards |
| `failed` | Transaction 2 was found and credited 0, or left the account `frozen` or `nonexist`. Also when the wallet's own transaction is proven to have sent nothing. The money does not come back; read `detail` before you pay again |
| `unknown` | Transaction 1 or 2 was not found: not yet there, further back than the 256 transactions searched, the endpoint does not serve the history, or the recipient has no account now |

The storage phase of transaction 2 runs after the credit and takes what the account owes:
the fee since it last paid and any earlier debt. The payment is credited in full and the
charge is reported beside it; the recipient keeps `credited_nanotos` less
`storage_charged_nanotos`. Read both numbers. When an old debt consumes the whole payment,
the network deletes the empty account in the same transaction; such an account has no
history to read, and the result stays `unknown`. `prepare` refuses the payments it can
foresee this for (see [Limits](#limits)).

An ordinary transfer (`--to`) is judged as before: the recipient's transaction must have
executed completely.

### Results

`submit` prints one JSON line on standard output: the result. Only `confirmed` ends with
exit status 0. Standard error carries the rest: when the message is sent for the first time,
the answer of the endpoint, and after every result other than `confirmed` a line that the
command failed, with the reason. A script reads the result from standard output alone.

| Result | Meaning | What to do |
| --- | --- | --- |
| `confirmed` | The target account shows the effect | Nothing |
| `failed` | The wallet used the request, and the target shows that the order did not happen | Read `detail`; give a new order under a new name |
| `already` | The wallet was in the state the operation leads to before the request ran (`pause`, `lock`, `migrate` only) | Nothing; the request changed only the epoch |
| `expired` | The deadline passed and the wallet never used the request | Prepare it again under the same name, unless `detail` says that the operation went on with another request; then submit that request's signed file |
| `unknown` | The evidence does not decide it | Run `submit` again with the same signed file |
| `open` | The wallet has not used the request and its deadline has not passed (`--no-broadcast` only) | Send it with `submit` without `--no-broadcast`, or wait |

`submit` finds the wallet's transaction by the signed request, also when somebody sent a
copy of the message under another message hash. It looks at the newest 256 transactions of
each account. If the order is older than that, the result stays `unknown`. Then look at the
accounts in a block explorer: first the wallet, for the external message whose body holds
the `request_hash` that `prepare` printed, then the pool or recipient, for the message the
wallet sent in that transaction. While the wallet's nonce of that key is still the one in the
signed file, the request was not used.

After `unknown`, never prepare the business under another name. The pool pays at most its
balance less 1 TOS, so `detail` of a withdrawal shows the amount that really arrived.

A pause, a lock or a migration voids every request that was signed before it and not
executed. `submit` cannot tell such a request from one that executed further back than it
searches, so its answer stays `unknown`, and neither `prepare` nor `sign` takes the name
again. No result releases the name. Finish or let expire what is open before you change the
wallet's keys.

#### The result line for programs

The line is one JSON object. A program reads these fields and not the sentence in `detail`:

| Field | Value |
| --- | --- |
| `operation` | The operation name of the file that was given |
| `request_hash` | The hash of the request, as `prepare` printed it |
| `order` | `deploy-pool`, `deposit`, `withdraw`, `change-operator`, `transfer`, `pause`, `lock` or `migrate` |
| `result` | One of the results above |
| `message_hash` | The hash of the signed message; `null` when a request directory was given |
| `authority_changed` | `true` when the proven wallet is in another epoch, or under other keys, than the request was made for; `false` when it is not; `null` when the answer came from the ledger and no wallet state was read |
| `detail` | A sentence for a person |

A `confirmed` order that moves an amount adds it in nanotos, as decimal text:

| Order | Fields |
| --- | --- |
| `deploy-pool`, `deposit`, `transfer` | `requested_nanotos`: the amount of the order. `credited_nanotos`: what the target account was credited with |
| `withdraw` | `requested_nanotos`: the amount of the order. `pool_paid_nanotos`: what the pool took from its own balance. `arrived_nanotos`: what the wallet was credited with, which also holds the rest of the attached value |

A transfer made with `--to-identity` is settled by its credit alone and says so. It adds
these fields whenever the recipient's transaction was found, for `confirmed` and for
`failed`:

| Field | Value |
| --- | --- |
| `settlement` | `"credit-only"` |
| `requested_nanotos` | The amount of the order |
| `sent_nanotos` | The value the message carried when it arrived |
| `credited_nanotos` | What the recipient's transaction credited |
| `storage_charged_nanotos` | The storage fee and earlier storage debt that the same transaction took from the recipient's balance |
| `recipient_executed` | `true` when the recipient ran its code to the end; `false` for a wallet that is not active |
| `recipient_status` | The recipient's account right after the transaction: `uninit`, `active`, `frozen` or `nonexist` |

`order` is `transfer` for both forms; `settlement` is absent for an ordinary transfer.

Other orders and other results have none of these fields. A withdrawal of more than the
pool can pay is `confirmed` with a smaller `pool_paid_nanotos`. To take everything, order an
amount that no pool holds: `requested_nanotos` repeats it as it was ordered, so the line
still shows that everything was asked for.

#### Bind a submission to its request

`--expect-request <request_hash>` takes the hash that `prepare` printed, in 64 lowercase
hex digits. `submit` rebuilds the request of the file it was given and compares. When the
file holds another request, it stops with an error before it reads the ledger: nothing is
sent, nothing is recorded, and standard output stays empty. A program that keeps several
requests passes this option every time, and compares `operation` and `request_hash` of the
result line with what it asked for.

```sh
"$wallet_tosctl" wallet owner submit --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --signed signed-1.json --expect-request "$REQUEST_HASH"
```

#### Look without sending

`--no-broadcast` reads the outcome once and sends nothing to the endpoint, whatever the
state. It does not wait, and it does not record the request as sent. Use it to find out what
became of a request before you decide anything else: after an interrupted run, before a
check that would refuse the business now although the order has already executed, and when
the signed file may no longer be wanted. A request that could still be sent answers `open`.

A look judges by a newly proven wallet state. When that state is older than the newest one
the ledger has seen, the command stops with an error and gives no result: the source of
the proofs is behind. Run it again later.

```sh
"$wallet_tosctl" wallet owner submit --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --signed signed-1.json --no-broadcast
```

Without the signed file, give the request directory instead. `--request` works only
together with `--no-broadcast`, and not together with `--signed`:

```sh
"$wallet_tosctl" wallet owner submit --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --request request-1 --no-broadcast \
  --expect-request "$REQUEST_HASH"
```

Only `request.json` of the directory is read; its proofs and its checkpoint are not used.
The command rebuilds the request from your identity file and from the operation, the order
and the terms written in the file, and goes on only when the result is, byte for byte, the
request stored in the file. A file with an edited deadline, nonce or order is refused and
nothing is recorded.

A look with the signed file may record what it proves, as `submit` does: a request that the
wallet has moved past is kept under its name, and an expiry is noted. A look with the
request directory records one thing only: the proof that this request expired unused. The
ledger keeps that proof apart from the signed requests, and every later `submit` of the
request, with either file, answers `expired` from it and sends nothing, also after another
request has used the nonce.

### The signing ledger

Each machine records every signed request before the signature leaves it, and the newest
wallet state it has seen. The ledger refuses:

- an older state than one it has seen;
- a second request for a nonce until the first one has provably expired;
- an operation that was used, or that may still be used, also through the other key;
- an operation whose request was signed before a pause, a lock or a migration and was
  not proven expired before it;
- the same order under another name while the first is open;
- a second process at the same time.

A missing ledger is an error, because an empty one would forget these facts. Do not use
`self-pay-send` for a wallet with a ledger: the ledger does not see its payments.

The ledger is a file that the tool trusts. It is not sealed: the tool checks its format and
its wallet, and cannot notice an entry or a mark that was changed or removed by hand, or an
older copy put in its place. Whoever can write the file can make `sign` skip a question.
What protects it is where it lives: on the signing machine, which is offline, readable and
writable by your user only, and in your backups of that machine. Never edit it. If you
doubt it, treat it as lost and follow the steps below.

These rules hold within one ledger. A second signing machine, a replacement machine or an
old copy of the ledger does not know what the first machine signed. If the daily key signs a
payment on one machine and the rescue key signs the same payment on another, both can be
executed. So use one signing machine for each key, and never two machines for the same
key.

An owner wallet keeps its two keys on two machines
([The two keys on two machines](#the-two-keys-on-two-machines)), so it has two ledgers, and
the rule that neither ledger can enforce is yours. Sign a payment with the rescue key only
while the daily key is paused, or after every request of the daily key for the same
business has shown its result or expired. A pause, a lock and a migration pay nothing;
they need no such wait, and the first one of them on the rescue machine may start its
ledger with `--new-ledger` at once. Once one of them is confirmed, a request of the daily
key that has not been executed can no longer be executed, but nothing is proved about a
request that was executed before it. So a payment that takes the place of one the daily
key may already have made is signed only after you have checked on the chain whether the
first one was executed, also while the wallet is paused and after a migration: a result of
`unknown` is not "not paid", and an expired request does not undo a payment.

When you must change a signing machine:

1. Copy the current ledger file to the new machine, and stop using the old machine.
2. If the current ledger is lost, wait until the deadline of every earlier signature has
   passed, which is at most 3,600 seconds after it was made. Then check on the chain what
   was executed. Only then start a ledger with `--new-ledger`.

`prepare --new-ledger` only prints this warning, because it signs nothing.
`sign --new-ledger` shows the warning and asks you to type `new ledger`. If the first order
is refused before it is signed, repeat the same command. Once a ledger holds a signed order,
`--new-ledger` is refused. When the wallet has been used already, the new ledger starts from
the state the chain shows, and its first entry records that you said so.

#### When the wallet was used without this ledger

The wallet moves a nonce only when it executes a signed request, and starts a new epoch
only when it executes a pause, a lock or a migration. `sign` therefore compares the proven
state with its ledger: every nonce the wallet used since the place up to which the ledger
answers for that key needs a request in the ledger, and every new epoch needs a pause, a
lock or a migration in it. A request that you signed here counts whether or not you ever
sent it or read its result. When something is missing, `sign` stops before it signs:

```text
the wallet's proven state shows requests that were not signed with this ledger: the daily
key's nonce went from 4 to 6 in epoch 0; 1 of these requests were not signed with this ledger
```

This has one of two causes, and you must find out which before you go on:

- You signed for this wallet on another machine, with `self-pay-send`, or with a ledger that
  is not this one, for example an older copy. Then nothing is wrong with the keys. Look at
  the wallet's transactions in a block explorer until you can name every one of them.
- You did not. Then somebody else holds a key of this wallet. Do not adopt anything. From a
  machine you trust, use the rescue key to `pause` the wallet or to `migrate` it to new
  keys, as described under [Pause, lock and new keys](#pause-lock-and-new-keys). If the
  rescue nonce or the epoch moved, the rescue key itself is exposed: move the funds out
  with whichever key still works.

Only in the first case, run the same `sign` command again with `--adopt-chain-state`. It
lists what the ledger cannot account for, says for which keys your answer is recorded (those
in this machine's vault), and asks you to type `adopt chain state`, then the operation name
as usual. The ledger then starts again from the state the chain shows, and keeps a record
of the decision: the time, the state before and after, the list, and for each of those keys
the place the ledger answered from before and answers from now. A decision made on a
machine with one key says nothing about the other key. The
option is refused when there is nothing to adopt, so it cannot become a habit. No option
skips the question.

The place up to which a ledger answers moves in two ways only: a `sign` run that found
nothing missing for a key in its vault, and your typed decision. Looking does not move it.
`prepare` and `submit` store the newest state they see, and so does a `sign` run that is
refused before this comparison or that cannot load its key; what they saw stays unexplained
until one of the two happens. A `sign` run that found nothing missing has moved the place
when it shows you the order, also when you then decline to sign: everything up to there was
explained by requests of this ledger, so nothing is lost by it. A decision that you decline
by not typing the words moves nothing. In particular:

- Running `prepare` or `submit` with the signing machine's ledger does not make `sign` forget
  what was missing.
- A request that reached a ledger in a signed file, through `submit`, explains nothing,
  whether `submit` sent it or found it executed, with or without `--no-broadcast`. Anybody
  who holds a key can make such a file. Only a request that `sign` recorded in this ledger,
  or your typed decision, explains a use of the wallet.
- A request that `sign` recorded and that is known to have expired unused explains nothing
  either. It does not matter how the ledger learned it: from a state it took over, or from
  a look with `submit --no-broadcast --request`. If the nonce that such a request left free
  is used later, somebody else signed for it, and `sign` asks.
- So the ledger of the online machine has seen every state and answers for none: every
  request in it came in a signed file. Put in the place of the signing machine's ledger, it
  makes `sign` ask about the whole history. Do not use it there.
- If the signing machine's ledger was put back from an older copy and `submit` was then run
  with it for an order that this machine had signed after the copy was made, the order is
  in the ledger as one that came in a file. `sign` asks once; this is the first case above,
  and you adopt.
- A ledger written before this check existed answers for each key from the newest request
  of that key that was signed with it and is not known to have expired, not from the newest
  state it has seen. For a key
  without such a request, `sign` asks once.
- A key that comes into a machine's vault later is asked about the wallet's whole history
  at its first `sign`, because this ledger never answered for it.

What this check cannot see:

- A request that was signed elsewhere and has not executed yet. It can still execute until
  its deadline, at most 3,600 seconds after it was signed. Wait that long after the last
  signature made elsewhere before you adopt.
- What happened in an epoch that ended before the proof. It sees that the epoch ended.
- A request made elsewhere for a nonce for which this ledger holds a request that it has
  not seen expire. Each of them explains the nonce.
- `submit` and `prepare` do not sign, so they do not stop. Only `sign` does.
- A request of a key that this machine's vault does not hold. A machine that keeps only the
  daily key is not asked about the rescue key's requests or about a pause, a lock or a
  migration, and a machine that keeps only the rescue key is not asked about daily
  requests: they were made elsewhere by arrangement. Each machine answers for its own keys,
  so keep one ledger per key that is used. Not being asked answers nothing: the ledger
  keeps the question for the first `sign` run whose vault holds that key.

When a pause, a lock or a migration was made elsewhere, the identity file of the signing
machine does not name the wallet's present authority, and `sign` refuses for that reason
first. Bring the identity file of the machine that made the change, as described under
[The identity file after a change](#the-identity-file-after-a-change); `sign` then stops
for the ledger as described here.

### The rescue key

`--rescue` on `prepare` asks for the rescue key's signature. Every wallet version supports
it: v1, v2 and v3 run the same rescue check. The wallet contract does not read the network's
AUTH policy (ConfigParam 48) for this key, so a missing or different policy is shown and
does not stop the order. The daily key requires a matching policy. The one rescue operation
that needs the parameter is `migrate --policy 1`, because the contract installs a working
daily key only under the network's policy; without the parameter `prepare` refuses it, and
`migrate --policy 2`, `pause`, `lock` and payments work.

A v1 wallet on a chain of version 17 or later needs the same CP21 budget for its rescue key
as v2 and v3 wallets: a credit of at least 25,500 and a paid limit of at least 30,500.
`prepare` and `sign` refuse the order when the proven parameter is lower, because the
request would run out of gas before the wallet accepts it. Before version 17 the default
credit of 20,000 is enough.

### Pause, lock and new keys

Three operations change who may sign for the wallet. The address and the pools stay the
same in all of them. The wallet takes each of them from the rescue key only, so `prepare`
asks for the rescue key's signature with or without `--rescue`, and `sign` must run on the
machine whose vault holds the rescue key.

| Operation | What it does | Can it be undone | Choose it when |
| --- | --- | --- | --- |
| `pause` | Switches the daily key off. Both keys stay as they are; only the rescue key signs | Yes, by `migrate --policy 1` | The daily key may be exposed and you need time, or the signing machine is out of your hands for a while |
| `migrate` | Replaces the daily key and the rescue key by two new ones | Only by another `migrate`, signed by the new rescue key | A key is lost, exposed or old, or you want to switch a paused daily key on again |
| `lock` | Disables the daily algorithm of this wallet for good. No daily key will work again, also not after a migration | No | The algorithm of the daily key itself is broken. Not when one key is exposed: use `pause` or `migrate` for that |

Every one of them moves the wallet to a new epoch. All requests signed before it that the
wallet has not executed are void from then on; sign them again if you still want them.
When the signing machine's ledger holds a request of the daily key whose result it does not
know, `sign` prints a `WARNING` line with its name before it asks for the confirmation. It
does not refuse, so that a pause is always possible; read the result of that request with
`submit` first when there is time.

```sh
# Offline, on the machine whose vault holds the rescue key, once per migration: 24 new
# words, both new keys in this machine's vault, and a public file that names them.
"$wallet_tosctl" wallet owner new-keys --quantum-identity wallet-identity.json \
  --mnemonic-backup-file new-words.txt --output new-keys.json
```

Copy `new-keys.json` to the online machine. Write the 24 words of `new-words.txt` on paper
and check the copy before you go on: after the migration they are the only backup of the
wallet's keys, and the old words derive keys that the wallet no longer obeys. Keep the old
words as well until the migration is confirmed.

The last line of `prepare` is one of:

```sh
pause
lock
migrate --successor new-keys.json --policy 1
migrate --successor new-keys.json --policy 2
```

A migration always names its policy. With policy 1 the new daily key signs payments; the
wallet installs it only while the network's AUTH policy (ConfigParam 48) matches, and never
in a locked wallet. With policy 2 the new daily key is stored and switched off, as after a
pause, and only the new rescue key signs.

Before `sign` asks anything about a migration it makes a signature with each of the two new
private keys from its own vault, over a statement that names the wallet and the complete
new authority, and verifies both. So `sign` for a migration runs on the machine where
`new-keys` ran. A key that this machine cannot sign with is not installed:

- a new rescue key of all zeros is refused by `prepare` and by `sign`;
- a new key of either role that was changed on the way, by one digit or entirely, has no
  private key in the vault, and `sign` refuses it.

**A wrong rescue key is the loss of rescue for good.** The wallet does not check it; these
commands do. Do not build a migration by any other tool.

This check on the signing machine is the only proof of possession that these commands use.
They do not deploy or read the on-chain possession probe that
[Deployment, possession and recovery](#deployment-possession-and-recovery) describes: the
person who signs the migration here is the person who made the new keys, on the same
machine, so the machine can try both private keys itself, at no fee and without publishing
the new public keys before the migration. The probe serves a client that must convince
somebody else, or that cannot bring both new private keys to one place.

**A lock is permanent.** `sign` shows what it disables and asks for the words
`lock for good` before it asks for the operation name. After a lock only
`migrate --policy 2` is possible, and the wallet is run by its rescue key alone from then
on.

`sign` shows the keys and the policy the wallet has now and those it will have afterwards.
Compare the new rescue key and the fingerprint of the new daily key with what `new-keys`
printed.

#### The identity file after a change

The identity file has two parts. The fields that `wallet create` wrote are the wallet's
first keys. They fix the address and never change; do not edit them. After a confirmed
pause or migration the commands add a `current` section with the keys and the policy the
wallet obeys now, and they sign and check by that section. Each machine rewrites its own
copy of the file; do not copy the file over a newer one.

A pause or a migration that is signed or sent is kept in the file as a `candidate` first.
It becomes `current` only when a proof shows it installed:

- `submit` reads the wallet's transaction and the proven state after it. It answers
  `confirmed` only when the keys, the policy, the disabled algorithms, the epoch, the
  nonces and the message counter are all what the operation leaves behind.
- A machine that did not read that result, such as the signing machine, takes the
  candidate over at the next request for this wallet whose proof shows the wallet with
  exactly the candidate's keys and policy in a later epoch.

A new epoch alone proves nothing. A migration that the wallet refuses, for example to
policy 1 without a matching AUTH policy, also uses up the request and moves the epoch,
and the wallet keeps its old keys. `submit` answers `failed` then, the candidate is
dropped, and the old keys remain the current ones. Until a candidate is decided, the old
keys stay in the vault and in the file; the commands never delete a key.

When a proof shows the wallet with keys that are neither the current ones nor the
candidate's, the commands refuse the wallet and change nothing: the file cannot tell whether
the recorded change was installed and then replaced by another request, or never installed.
The current section, the candidate and every key stay. To go on you need the identity file
of the machine that made the later change, and the words of the wallet's present keys.

A signing run that is interrupted can leave a candidate that no signature exists for. It
gives no authority: orders are still signed by the current keys, and the entry is replaced
by the next pause or migration that is signed, or dropped once a proof shows a later epoch
with the current keys.

#### Machines and keys after a migration

The design keeps the daily key and the rescue key apart: the daily signing machine holds the
daily key only, and the rescue machine holds the rescue key. A migration touches both, in
this order.

1. **Rescue machine, before.** Restore the wallet's present rescue key there if it is not
   there (`self-pay-restore --only rescue` with the present words). Run `new-keys`. This
   vault now holds the present rescue key and both new keys; `new-keys` refuses a path
   without a vault and a vault without the wallet's rescue key, and writes nothing then.
   Copy the new words to paper.
2. **Online, rescue machine, online.** `prepare ... migrate`, `sign`, `submit`, until
   `submit` answers `confirmed`. Take the identity file of the online machine, which now
   names the new keys as `current`, as the trusted copy from here on, and keep a copy of it
   with the new words. The new words are useless for a restore without an identity file
   that names their keys.
3. **Daily machine.** On the rescue machine, write the new daily key into a transfer
   file with `export-daily-key --successor new-keys.json --output new-daily.transfer`,
   and add `--remove-from-vault` to take it out of that vault at the same time. Copy the
   identity file of step 2 and the transfer file to the daily machine and run
   `import-daily-key` there; the new words are not typed on it. Its vault then holds the
   old daily key and the new one; it signs with the new one. The import may also be done
   before `submit`, with the identity file of the rescue machine, which has the change as
   a `candidate`, or before `sign`, with `--successor new-keys.json`; the daily machine's
   file then follows at its first request. Before `sign` the export refuses
   `--remove-from-vault`: `sign` proves both new keys from the rescue machine's vault.
4. **Check, with the key that signs from now on.** After `migrate --policy 1`: sign and
   submit one small order with the new daily key on the daily machine. After
   `migrate --policy 2` the new daily key is switched off and `prepare` refuses an order
   without `--rescue`; sign and submit one small order with `--rescue` on the rescue
   machine instead, and skip step 3 or do it later, since the daily machine signs nothing
   for such a wallet. Only then is the new key known to work where it will be used.
5. **What may go, and when.** Nothing before `submit` has answered `confirmed` and the
   check of step 4 for the policy used has worked. After that: the old words and the old identity copies give no power over the
   wallet any more, and may be destroyed, together with the vault records of the old keys
   (the commands leave them where they are; they do no harm). The rescue machine's vault
   holds the new daily key beside the new rescue key until it is taken out. To return to
   one key per machine, run `export-daily-key --successor new-keys.json
   --remove-from-vault` there after step 4, if step 3 did not, and destroy the file it
   writes once the daily machine has the key. Never destroy the new words: they are then
   the only backup of both keys.

If the migration fails or expires, the old keys remain the wallet's keys. Destroy nothing;
the unused new keys and words may be kept for the next attempt or destroyed.

A wallet whose signing machine is lost, before or after a migration, gets a new one
without the words leaving the rescue machine. There, with the identity file that names the
wallet's present keys, type the present words into a file in memory and run
`self-pay-restore --only daily`; then `export-daily-key --remove-from-vault`, and
`import-daily-key` on the new machine with a new vault and, as
[the signing ledger](#the-signing-ledger) describes, a ledger started with `--new-ledger`
after the deadlines of all earlier signatures have passed.

When the wallet was already in the state the operation leads to, `prepare` refuses with
`already in that state`, and `submit` answers `already` for a request that executed all
the same. Neither is a confirmation of a change.

### When the account is frozen or gone

An account pays for its storage. When it owes more than it holds, the chain freezes it: the
code and the data are dropped, and only their hash stays. A frozen account that goes on
owing is deleted. Keep a balance in the wallet, and look at it from time to time.

**Keep the wallet's state.** A frozen account comes back only when a message carries the
exact state it was frozen with: the wallet's code and its data after the last request it
executed, with the keys, the epoch and the nonces of that moment. The chain keeps the hash
and not the state, so you must have it:

- The ledger of the online machine keeps the wallet's data each time `prepare` or `submit`
  reads the wallet. If you always use that machine, it has the right state.
- After every order, or at least after every `pause`, `lock` or `migrate`, also write the
  state to a file and keep it with the identity file. It holds nothing secret:

```sh
"$wallet_tosctl" wallet owner keep-state --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --output wallet-state-2027-01-15.json
```

The state changes with every request the wallet executes, also with one that
`self-pay-send` or another machine sent. A file from before the wallet's last request does
not restore it.

**Restore a frozen wallet.** No order restores a frozen wallet, and the commands refuse
every order for it. The chain takes a state from an owner-signed message only when that
state gives the address, and only the wallet's first state does. A frozen account is
restored by an ordinary transfer that carries the kept state, from any funded wallet. It
needs no key of the frozen wallet. First let the tool check the state:

```sh
"$wallet_tosctl" wallet owner restore-state --quantum-identity wallet-identity.json \
  --owner-config owner-online.json --wallet-state wallet-state-2027-01-15.json \
  --output wallet-state-init.txt
```

It proves that the account is frozen, takes the state from the file, or from this machine's
ledger when `--wallet-state` is left out, and writes the output only when the wallet's code
with that data gives exactly the frozen hash that the proof shows. It prints the address,
the hash, and the epoch and nonces the restored wallet will have. When no state with the
frozen hash is at hand, it refuses and names the hash it needs. The wallet's first state
never restores an account that has executed a request.

Then send funds to the wallet's address with that file as the state of the message, enough
for the storage fees the account owes and for its next order. With a wallet that `tosctl`
manages:

```sh
"$wallet_tosctl" wallet send --from "$FUNDED_WALLET" --to "$WALLET_RAW_ADDRESS" \
  --amount-nanotos 2000000000 --state-init-boc "$(cat wallet-state-init.txt)"
```

A transfer without the state, or with another state, credits the funds and restores
nothing. After the transfer the wallet is active with the keys, the epoch and the nonces it
had, and the three steps work again; an order that was signed before the account was frozen
can still be sent while its deadline holds. Restoring moves nothing out of the wallet,
whoever does it.

**A deleted account.** When the account does not exist, the commands refuse and send
nothing. Storage fees had taken all it held before it was deleted; what its pools hold is
still there, and the pools still obey this address. An address that is funded again can be
deployed only with the wallet's **first** state, which installs the first keys and starts
the nonces at zero. These commands never do that: a wallet whose account was deleted is
not deployed again, and the commands keep refusing. The pools keep obeying that address,
and this tool has no supported way to recover them. Contact the team before you do
anything, and above all before you send funds to the address.

Do not let it come to this: keep at least 1 TOS in the wallet at all times, also in a
wallet that you do not use, so that storage fees never freeze or delete the account.

If you ever replaced the first keys because they may be exposed, whoever holds them can
deploy the account without you once it is funded. Do not fund the address, and withdraw
nothing to it.

**Warning.** The refusal rests on what a machine knows. A machine with a new ledger and an
identity file that names only the first keys cannot tell an account that was deleted and
funded again from a wallet that was never used, and would prepare and sign a first order
for it. Do not start a new ledger for a wallet whose account was deleted.

### Limits

- `sign` cannot prove that a pool does not exist yet. A `deploy-pool` order for an existing
  pool of yours adds a deposit to it.
- The commands work for a wallet whose keys are the `current` ones of the identity file,
  or its `candidate`. A wallet whose keys were replaced without this file is refused.
- A restore needs an identity file that names the keys of the given words. Reading the
  wallet's present keys from the chain when every such file is lost is not supported by
  these commands yet.
- A frozen account is restored only with the state it was frozen with, by a transfer from
  another funded wallet. Nobody can compute that state from the chain, and the owner
  commands do not send that transfer themselves; see
  [When the account is frozen or gone](#when-the-account-is-frozen-or-gone).
- A machine with a new ledger and an identity file that names only the first keys cannot
  tell an account that was deleted and funded again from a wallet that was never used.
- A transfer pays workchain 0 and the masterchain only. A typed address must be an active
  account; an account that is not active is paid only as a self-pay wallet, by its
  identity file.
- A payment made with `--to-identity` cannot come back, whatever the recipient's state.
  The signing machine cannot verify that state, and without `--recipient-identity` it
  cannot verify that the identity in the request is the wallet you mean.
- `prepare` refuses a payment that a proven storage debt would consume. It cannot see a
  debt that arises between `prepare` and the execution. When the recipient's account is
  deleted in the transaction that credits it (such a debt that the payment does not
  cover), or later, the account has no history to read and the result stays `unknown`. The payment is gone all the same. Look at the paying
  wallet's transaction in a block explorer, and do not pay again before you know why.
- The proof of the recipient's state at `prepare` is not carried to the signing machine.
  A recipient can be frozen between `prepare` and `submit`; the result is then `failed`.
- `submit` can confirm a pause, a lock or a migration only on the machine that sent it,
  because it compares with the state it read before sending. Elsewhere the answer is
  `unknown`, and the identity file follows at the next request, as described above.

## Identity and wire format

All integers use big-endian bit encoding. Every listed cell is ordinary and
level zero. Parsing consumes the complete cell. Addresses are standard,
non-anycast basechain addresses. The descriptor's signed global ID must match
the VM global ID; the 256-bit namespace must be explicitly selected for the
actual network. Public test namespaces are not production defaults.

| Cell | Fields in order |
| --- | --- |
| State | version:uint8=1, seqno:uint32, wallet_id:uint32, retired:uint16, epoch:uint64, primary_nonce:uint64, rescue_nonce:uint64, authority:^Cell |
| Authority | version:uint8=1, global_id:int32, namespace:bits256, daily:uint8=1, primary:^Cell, rescue:bits256, policy:uint8 |
| Request | magic:uint32=0x51535031, global_id:int32, namespace:bits256, wallet:MsgAddressInt, authority_hash:bits256, role:uint8, epoch:uint64, nonce:uint64, deadline:uint32, kind:uint8, payload:^Cell |
| External body | request:^Cell, signature:^Cell |

The ML-DSA-44 public key is a canonical 1,312-byte chain with 127-byte
non-final chunks. Signature chains use the VM verifier's canonical byte-chain
rules. The rescue key is a 32-byte SLH-DSA-SHA2-128s public key. Policy 1 is
READY, policy 2 REQUIRED; only retired bit 1 is defined. No classical signer,
arbitrary algorithm, extension dictionary or fee signer can authorize this
contract. The request hash is signed directly as 32 bytes, using context
`TOS-QSP-MLDSA44-v1` for role 1 and `TOS-QSP-SLH128S-v1` for role 2.

PRIMARY may only execute in READY, with neither local nor CP48 retirement
effective. Missing/malformed CP48 rejects PRIMARY. RESCUE does not require
CP48 and can execute, configure, lock or migrate. Deadlines must be strictly
after chain time and at most 3,600 seconds ahead.

| Kind | Payload | Successful effect |
| --- | --- | --- |
| 0 execute | tag:uint32=0x45584543, actions:^Cell | V5 AUTH action list; role nonce and seqno increment |
| 1 configure | tag:uint32=0x434f4e46, mode:uint2=2 | REQUIRED; seqno and epoch increment, role nonces reset |
| 3 lock | tag:uint32=0x4c4f434b, suite:uint8=1 | Permanently retire suite 1; epoch increments, role nonces reset, seqno retained |
| 4 migrate | tag:uint32=0x4d494752, successor:^Authority | Install successor at the same address; epoch increments, seqno and role nonces reset |

Migration preserves all retirement bits. The successor must use the same
network and supported suite. A READY successor requires both current local
and global permission. REQUIRED successors remain installable without CP48.
Neither migration nor an internal message can replace wallet code.

## Acceptance and failed operations

The contract checks request identity, permission, nonce, deadline and counter
bounds, then verifies the signature. It constructs a fallback with the next
counters and the existing authority/retirement, sets c4, COMMITs and finally
ACCEPTs. An unaccepted transaction cannot persist the fallback. This order
removes the accepted-but-uncommitted gas-exhaustion window.

Payload and action validation use the wallet's paid gas after acceptance.
An authenticated invalid operation can therefore be charged once. Its
fallback persists and exact replay is refused. Failed configure consumes its
seqno increment. Failed lock leaves seqno and retirement unchanged. Failed
migration retains the pre-migration seqno and authority; it consumes epoch
but does not install the successor. Successful migration alone resets seqno.
Lock/migrate remain available at saturated execute nonce or seqno. An
exhausted epoch rejects controls before acceptance; no counter wraps.

**Committed compute success is not operation success.** Clients must inspect
the exit result and authenticated final state before displaying a successful
lock or migration. Epoch advancement alone is insufficient.

The reused V5 action engine allows at most 255 sends, requires mode +2,
rejects SETCODE and destruction, and limits ext_out modes to +1/+2. Internal
messages (including bounces, old AUTH and self-messages) only deposit funds.

## Deployment, possession and recovery

Generate and back up the original StateInit/address before receiving funds.
Pre-fund that address, then submit a signed external message with StateInit;
the account pays its deployment and execution fees. No fee vault is involved.

The `wallet owner` commands of this guide prove possession of new keys on the
signing machine itself and do not use the probe described here; see
[Pause, lock and new keys](#pause-lock-and-new-keys). `tosctl` has no command
that deploys or reads the probe. The following paragraphs specify the probe
contract for clients that need a proof that others can check on the chain.

The separate immutable possession probe demonstrates that both successor
keys work. Its state is `version:uint8=1, verified:bit, immutable:^Cell`.
The immutable cell contains `magic:uint32=0x51505031, global_id:int32,
namespace:bits256, target_wallet:MsgAddressInt, challenge:bits256,
deadline:uint32, authority:^Cell`. The challenge must be nonzero and newly
generated by the client. Derive the probe address with `verified=0`.

An internal body carries PRIMARY and RESCUE signature references. Each signs
the hash of `magic:uint32=0x51505031, probe_code_hash:bits256,
immutable:^Cell`, using `TOS-QSP-POP-MLDSA44-v1` or
`TOS-QSP-POP-SLH128S-v1`. One transaction verifies both, within the one-SLH
attempt limit, and permanently sets verified. It never emits messages or
authorizes the wallet. Duplicate delivery is idempotent; external entry is
rejected. Funds sent to this probe pay verification; any remainder stays at
the probe, so clients must quote/fund its bounded cost rather than transfer
the wallet balance.

Clients must authenticate the probe's account at the address derived from
the original unverified StateInit, pin the code hash and entire immutable
identity, and require verified. A getter or an arbitrary verified account is
not sufficient evidence. A user controlling RESCUE can intentionally install
unusable keys; possession proof is a client readiness requirement, not an
additional wallet authority.

After same-address rotation, backup must retain the **original** StateInit,
address and network alongside current recovery keys/authority. New keys
alone derive a different address. Restoration must authenticate the current
installed authority and refuse stale recovery material. `self-pay-restore`
does the first half from the identity file, which keeps the original keys and
names the current ones, and refuses the first words once other keys are
current; the signing commands authenticate the installed authority by proof.

The public mobile identity envelope is `magic:uint32=0x51534931,
address_hash:bits256, birth_state_init:^Cell`; the workchain is always zero.
It contains no private keys. Decoders pin the wallet code, require the exact
five-bit StateInit flags `00110`, two references, and canonical version-one
wallet data with zero seqno, epoch, nonces and retirement. They reconstruct
the wallet from its birth authority and wallet ID, and compare the entire
StateInit hash with the recorded address. Bound serialized input to 16 KiB.
An identity envelope does not prove ownership or current authority: restore
still checks the expected network, independently known address and current
authenticated chain state before accepting recovery keys.

## Reproduction and current evidence

Build native `func`, `fift`, `emulator`, the public test signers in
`test/rescue-fee-gate/tools/build.sh`, and the Rust `tos_executor` example
`pq-tx-parity`. Set `FUNC_PATH`, `FIFT_PATH`, `EMULATOR_PATH`, `MLDSA_TOOL`
and `SLH_TOOL`; then run:

```sh
python3 test/wallet-quantum/test_self_pay.py --output /tmp/qsp \
  --rust-driver /path/to/pq-tx-parity
python3 test/wallet-quantum/test_self_pay_recovery.py --output /tmp/qsp-recovery \
  --rust-driver /path/to/pq-tx-parity
python3 test/wallet-quantum/export_self_pay_vectors.py --output /tmp/qsp-mobile/vectors.json
```

The runners compile current source, use real signatures, assert exact errors
and state, measure adjacent CP21 admission-credit boundaries, run signature
and COMMIT deletion controls, and compare complete native/Rust transaction
transcripts. The recovery runner feeds the wallet's actual outgoing message
into probe deployment and proves new-root payment at the original address.
The release-wallet CI suite runs both on x86-64 and ARM64.

The mobile exporter executes all five operation vectors and asserts their
compute/action results and exact final state before writing public keys,
signatures, code, request/identity hashes and the source/tool digest manifest.
Both mobile implementations consume the same JSON fixture. Native signing
tests also collapse the two new signing domains in an isolated build, showing
that the wrong-domain rejection check detects the defect.

The initial local candidate on base `99d907411` measured PRIMARY 13,269 gas,
RESCUE execute 19,546, configure 19,868, lock 19,816 and migrate 19,798
through acceptance at CP21 credit 20,000. These are candidate measurements,
not protocol constants: rerun after compiler/source changes. Full migration
costs more than admission credit because successor validation is paid after
acceptance. The remaining admission margin is small and must remain a release
gate. Fixture configuration is v16; live-genesis acceptance is still pending.

Nothing changes for this wallet at version 16: the SLH-DSA check keeps its
4,500 gas base charge there, and the figures above stand. From version 17 the
base charge is 9,000. The native emulator, run with the same configuration at
version 17, measures 24,046 gas before acceptance for a v1 RESCUE payment
(19,546 at version 16), with PRIMARY unchanged at 13,269. A v1 wallet used on
a version 17 chain therefore cannot use RESCUE at a CP21 credit of 20,000,
where the request runs out of gas before acceptance and no transaction is
committed. It can at a credit of 32,000.


## ML-DSA-87 wallet profile (v17)

The v2 profile uses a separate StateInit and address. Its state and authority
version is 2, its request magic is `0x51535032`, and its fixed PRIMARY suite
is 6 with a 2,592-byte public key and a 4,627-byte signature. The role contexts
are `TOS-QSP-MLDSA87-v2` and `TOS-QSP-SLH128S-v2`. The local retirement bit
is bit 6. ConfigParam 48 supplies the namespace. Its existing retirement
fields govern suite 1, so an 87 wallet uses its own rescue-controlled local
lock for suite 6. The receiver requires global version 17 for external
messages. The v1 bytecode hash remains
`4f4d4d55622992eeee9b4db05c2b447ca05d9c49e6ad5d027c7f9b16d759b93b`.

With the v17 base charges of 12,000 gas for suite 6 and 9,000 gas for
SLH-DSA, the sandbox measured the following minimum initial credits for
these transaction shapes.

| Signed operation | Pre-ACCEPT gas credit |
| --- | ---: |
| PRIMARY first payment with StateInit | 28,603 |
| PRIMARY subsequent payment | 28,603 |
| SLH-DSA RESCUE configure with StateInit | 25,416 |
| SLH-DSA RESCUE lock with StateInit | 25,364 |
| SLH-DSA RESCUE payment after lock | 25,094 |
| SLH-DSA RESCUE migrate on a deployed wallet | 25,346 |

No tested recovery operation fits in the unadjusted 20,000 basechain gas
credit: at 20,000, and at 25,093, a RESCUE payment runs out of gas before
acceptance, so no transaction is committed and the replay guard is unchanged;
at 25,094 the same message pays. All of them fit in the CLI's 25,500 RESCUE
credit, and PRIMARY payments require the sandbox's higher test credit. The
sandbox verifies that configure puts the account in rescue-only mode and a
subsequent migration authorizes both new keys at the original address. It also
verifies that a paid out-of-gas first payment keeps the replay guard and emits
no transfer. For the CLI, wallet creation, restoration from the original
identity and mnemonic, first payment with StateInit, and subsequent payment
from the restored vault are one release check. Enable 32,000 basechain gas
credit through governance on the target chain for v2 PRIMARY payments;
that credit also covers the v2 rescue command, which needs at least 25,500.
The wallet contract does not change network fee parameters.

The hosted PQ election workflow includes a separate four-validator wallet
rehearsal using the repository's deployment fee schedule. It proves the
prefunded account and 20,000 gas credit, submits the
signed first payment, and checks that it ran out of gas before acceptance.
The validators vote to change only the CP21 credit field to 32,000. After
proving adoption, the rehearsal resubmits the same BOC and verifies the
committed input, deployed code and recipient balance against chain proofs.

## ML-DSA-65 wallet profile (v17)

The v3 profile has its own StateInit, address and identity schema
`tos-quantum-self-pay-identity-v3`. It uses state and authority version 3,
request magic `0x51535033` and local retirement bit 5. The fixed PRIMARY
suite is 5 with a 1,952-byte public key and a 3,309-byte signature.
The contexts are `TOS-QSP-MLDSA65-v3` for PRIMARY and
`TOS-QSP-SLH128S-v3` for RESCUE. The wallet checks the signed network
domain and requires v17. ConfigParam 49 controls validator admission.
The v3 code hash is
`f51ba3f47d6bf7a6ca8087b281c31b2363361def54ec3c7bb8c01675fe9dc0a3`.

The sandbox runs the pinned receiver with the v17 tariff. It brackets
each budget independently and verifies that the transaction sends the
exact amount and credits the recipient. The single-transfer cases cover
first payments with StateInit, deployed wallets, both signing roles,
standard basechain and masterchain destinations, and amounts encoded in
three, four and eight bytes.

| V3 role | Measured minimum pre-ACCEPT credit | Measured minimum paid limit |
| --- | ---: | ---: |
| PRIMARY | 23,103 | 26,545 |
| RESCUE | 25,094 | 28,536 |

The CLI adds headroom with the separate preflight budgets above. At
20,000 credit neither v3 role can deploy or pay. At 25,500 credit the v3
RESCUE key can deploy and pay if the paid limit meets its requirement; at
26,000 credit PRIMARY can as well. At 32,000 credit both roles have sufficient
credit for the tested single-transfer path. Confirm the paid limit and
available balance before funding the wallet. To restore, use the
original v3 identity with the original 24-word backup. The identity
selects the correct derivation and recreates the same wallet address.
