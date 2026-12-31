# tosctl -- TOS Node Operator Tool

`tosctl` is the operator CLI and automation daemon for TOS validator nodes. It replaces legacy operator shells and the scattered collection of shell scripts, Python utilities, and standalone binaries with a single Rust tool.

`tosctl` manages nodes, wallets, pools, elections, voting, backups, alerts, and observability from one configuration file and one binary.

## Prerequisites

- A running TOS `validator-engine` with `--json-rpc-address` enabled (typically `127.0.0.1:2011`)
- The validator-engine control server port accessible from the host running `tosctl`
- A secrets vault (file-backed or HashiCorp Vault) for key storage
- Rust toolchain (for building from source) or the published Docker image

## Installation

### NixOS

The repository-root flake provides an x86_64 Linux package for the standard CLI.
See [the NixOS installation guide](../assembly/nix/tosctl/README.md) for pinned
builds, profile/system installation, feature boundaries and the real-VM test.

### Build from source

```bash
cd src
cargo build --release -p tosctl
```

Binary location:

```
src/target/release/tosctl
```

### Docker

```bash
docker pull ghcr.io/gtosnetwork/tos-rust-node/tosctl:v0.1.1
```

tosctl keeps its configuration (which can hold inline keys) and a file-backed
vault in one directory that only you can modify: it refuses to write into a
directory that is group- or other-writable, owned by another user, or reached
through a symbolic link. Create it once:

```bash
export TOSCTL_HOME="$HOME/.tosctl"
mkdir -p "$TOSCTL_HOME" && chmod 700 "$TOSCTL_HOME"
```

The container runs as your user (`--user`) so that the files it writes are
owned by you, and the whole directory is mounted (a single bind-mounted file
cannot be replaced atomically).

Shell alias for convenience:

```bash
alias tosctl='docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$TOSCTL_HOME":/tosctl \
  -e VAULT_URL="$VAULT_URL" \
  -e CONFIG_PATH="/tosctl/config.json" \
  ghcr.io/gtosnetwork/tos-rust-node/tosctl:v0.1.1 \
  tosctl'
```

With the file-backed vault, keep the vault in the same directory:

```bash
export VAULT_URL="file:///tosctl/vault.json?master_key=$MASTER_KEY"
```

## Quick Start

```bash
# 1. Generate a default configuration file
tosctl config generate --output tosctl-config.json
export CONFIG_PATH=./tosctl-config.json

# 2. Set up vault and create keys
tosctl key add --name "node0-adnl-key" --extractable
tosctl key add --name "wallet0-key"

# 3. Add your node (control server endpoint + public key)
tosctl config node add \
  --name node0 \
  --control-server-endpoint 127.0.0.1:2004 \
  --control-server-pubkey "kGViQgAAAAB..." \
  --control-client-secret-name "node0-adnl-key"

# 4. Add a validator wallet
tosctl config wallet add \
  --name wallet0 \
  --secret-name "wallet0-key" \
  --version V3R2 \
  --workchain -1

# 5. Point chain RPC at the validator-engine JSON-RPC server
tosctl config chain-rpc set --url "http://127.0.0.1:2011/"

# 6. Bind wallet to node
tosctl config bind add --node node0 --wallet wallet0

# 7. Deploy the wallet contract (needs >= 0.1 TOS balance)
tosctl deploy wallet --node wallet0 --all

# 8. Enable elections and start the daemon
tosctl config elections enable node0
tosctl service -c tosctl-config.json
```

## Configuration

tosctl reads its config from `tosctl-config.json` by default. Override the path with:

- `--config` / `-c` flag on any command
- `CONFIG_PATH` environment variable

### Config structure

```json
{
  "nodes": {
    "node0": {
      "server_address": "127.0.0.1:2004",
      "server_key": { "type_id": 1209251014, "pub_key": "<base64>" },
      "client_key": { "name": "node0-adnl-key" },
      "timeouts": 5
    }
  },
  "wallets": {
    "wallet0": {
      "key": { "name": "wallet0-key" },
      "version": "V3R2",
      "subwallet_id": 42,
      "workchain": -1
    }
  },
  "pools": {
    "pool0": {
      "kind": "snp",
      "address": "-1:pool_contract_address",
      "owner": "-1:owner_address"
    }
  },
  "bindings": {
    "node0": {
      "wallet": "wallet0",
      "pool": "pool0",
      "enable": true
    }
  },
  "chain_rpc": {
    "urls": ["http://127.0.0.1:2011/"],
    "api_key": null
  },
  "elections": {
    "policy": "split50",
    "policy_overrides": {},
    "max_factor": 3.0,
    "tick_interval": 40
  },
  "http": {
    "bind": "0.0.0.0:8080",
    "enable_swagger": true,
    "auth": {
      "operator_token_ttl": 86400,
      "nominator_token_ttl": 86400,
      "min_password_length": 8
    }
  },
  "log": {
    "level": "INFO",
    "output": "console",
    "path": "logs/service.log",
    "rotation": "daily",
    "max_size_mb": 50,
    "max_files": 10
  },
  "tick_interval": 40
}
```

### Key sections

| Section | Purpose |
|---------|---------|
| `nodes` | ADNL control server connections to validator-engine instances |
| `wallets` | Validator wallets with keys stored in vault or inline |
| `pools` | Single-nominator (`snp`) or core pool configurations |
| `bindings` | Links a node to a wallet and optional pool for elections |
| `chain_rpc` | JSON-RPC endpoint URLs (validator-engine embedded server) |
| `elections` | Stake policy, max factor, tick interval |
| `http` | REST API bind address, Swagger, JWT auth |
| `log` | Logging level, rotation, output target |

Wallet key values can be either a hex private key string or a vault reference (`{ "name": "secret-name" }`). Node client keys follow the same pattern.

## Command Reference

### `tosctl config` -- Declarative configuration management

Manage the `tosctl-config.json` file without editing JSON by hand.

```
config generate          Generate a new default config file
config node add|ls|rm    Manage node control server entries
config wallet add|ls|rm  Manage wallet entries
config wallet send       Send TOS from a configured wallet
config pool add|ls|rm    Manage pool entries
config bind add|ls|rm    Link nodes to wallets and pools
config chain-rpc set     Set JSON-RPC endpoint URL
config elections ...     Enable/disable elections, set stake policy
config log ls|set        View and update logging settings
```

### `tosctl host` -- Host lifecycle, modes, and settings

Manage the local host environment, runtime modes, and operator settings.

```
host about               Version and environment info
host status              Host and node summary
host settings get|set    Read/write local operator settings
host mode status         Active runtime modes
host mode enable|disable Toggle validator, liteserver, collator modes
host update              Refresh package/source metadata
host upgrade             Perform host-side upgrade
host archive download    Download archive blocks
host benchmark           Run performance benchmarks
```

### `tosctl backup` -- Backup and recovery

```
backup create            Create a node backup
backup restore           Restore from a backup
backup verify            Verify backup integrity
```

### `tosctl wallet` -- Wallet operations

Imperative wallet lifecycle and transfers (separate from declarative `config wallet`).

```
wallet create            Create a new wallet
wallet activate          Activate a wallet on-chain
wallet ls                List wallets with balances
wallet import            Import an existing keypair; never replaces a stored key
wallet mnemonic-generate Generate a recoverable TOS mnemonic and TVM address
wallet mnemonic-import   Recover a wallet from a TOS mnemonic
wallet sign              Sign exact bytes with a configured Ed25519 wallet
wallet verify            Verify an Ed25519 signature over exact bytes
wallet test-fixture      Write real test-only identities to a mode-0600 JSON file
wallet test-fixture-import Import one fully verified test-fixture role into custody
wallet export            Export a wallet key (expert only)
wallet rm                Remove a wallet
wallet set-version       Migrate wallet contract version
wallet send              Send TOS to an address
wallet send --via-proxy  Send through a proxy contract
wallet broadcast-prepared Broadcast the exact BOC emitted by send --build-only
```

`wallet send --valid-until <unix seconds>` writes that absolute expiry into
the signed message instead of the default (local clock + 120 s). The value
must be a decimal u32 that leaves at least 10 s and at most 3600 s from the
local clock: the wallet refuses a body once `valid_until <= now()`, so a
closer deadline cannot be delivered, and the wallet contracts set no upper
bound, so the one-hour cap keeps the window in which an undelivered message
can still execute bounded. V1R3 bodies carry no expiry, so `--valid-until`
and `--build-only` refuse a V1R3 wallet. The same inputs (wallet, seqno,
destination, amount, body, bounce, state init, `--valid-until`) give the same
message bytes.

Without `--build-only`, `wallet send` broadcasts and then waits only
`SEND_TIMEOUT` (15 s) for the wallet seqno to change. A "Transaction timeout
expired" error therefore does **not** mean the message was not delivered: it
can still execute until its `valid_until`. Decide "not delivered" only from
finalized state after `valid_until` has passed with the seqno unchanged.

`--build-only` prints one JSON object, schema `tosctl.wallet-prepared-send.v2`
(the domain commands' `--build-only` print the same envelope):

| Field | Type | Meaning |
|---|---|---|
| `version` | string | `tosctl.wallet-prepared-send.v2` |
| `valid_until` | integer (u32 unix seconds) | the expiry signed into the message, read back from its body; the `--valid-until` value when given, otherwise the default |
| `message_boc_base64` | string | the exact external message BOC, standard Base64 |
| `wallet` | string | the configured wallet name |
| `payer` | string | the wallet address |
| `destination` | string | the destination address |
| `amount_nanotos` | integer | the transferred value |
| `body_hash` | string | representation hash of the internal message body (`wallet send`: `tvm-cell-sha256:<hex>`; domain commands: bare hex) |
| `state_init_hash` | string or null | `wallet send`: `tvm-cell-sha256:<hex>` of the attached StateInit, or `""` when none; domain commands: `null` |

Automation that needs a crash-safe broadcast boundary can first use
`wallet send --build-only` to construct and sign an external message, validate
the returned versioned JSON, then submit those exact bytes with
`wallet broadcast-prepared --message-boc-stdin --yes
--acknowledge-unpinned-manual-broadcast`, writing the standard
Base64 bytes to stdin. This avoids exposing a bearer-executable BOC in process
arguments; the legacy `--message-boc` form remains available for interactive
use. The broadcast command does not rebuild or sign the transaction and sends
to the configured primary RPC endpoint exactly once. The RPC client uses a
bounded direct connection and ignores ambient proxy variables, so an
unconfigured process-level proxy cannot receive the bearer BOC. A matching
locally computed cell hash means only that the endpoint accepted the request, not that
the transaction executed or finalized. Transport failure, malformed response,
or hash mismatch produces a typed V2 `unknown` result; reconcile the exact
transaction against finalized chain state before any byte-identical retry.
This command is deliberately labelled and gated as a legacy/manual operation:
it has no owner-pinned full network domain and no custody journal, so it must
not be used as the production Agent relay service. The Agent economic custody
path requires an authority-signed full network pin, persists that pin with the
exact BOC, rechecks the configured primary immediately before the sole write,
and fails closed when portable shard/masterchain finality proof is unavailable.

For Agent gas sponsorship, `agent account economic-payment-corroborate` remains
the nonterminal, lower-assurance observation command. It can prove that a
strict majority of an owner-frozen RPC set saw the exact submitted message and
the destination transaction that applied its exact credit. A source outbound
message alone is not destination-credit evidence. This path cannot claim
validator-authenticated portable finality. The distinct owner-policy terminal
command is:

```text
tosctl agent account economic-payment-sponsorship-corroborated-terminal \
  --wallet <provider-wallet> \
  --stable-action-id sha256:<64-hex> \
  --agreement-payment-request-cbor /absolute/private/payment.cbor \
  --finality-profile-cbor /absolute/private/finality-profile.cbor \
  --corroboration-snapshot /absolute/private/manifest.json \
  --corroboration-snapshot-identity sha256:<64-hex> \
  --sponsorship-release-profile-digest sha256:<64-hex> \
  --config /absolute/tosctl-config.json
```

Both CBOR inputs must be owner-private exact RFC 8949 Core Deterministic
protocol encodings. The Action Authority signature must bind the exact
finality-profile CBOR digest, the release-profile digest, and the frozen
snapshot identity.
The selected profile URI must be
`tos.sponsorship.client-corroborated-terminal.v1`. Sponsorship prepare uses the
generic Agent Account task-send operation with an `SPN1` referenced commitment
containing the exact PaymentRequestV3 digest and stable action ID; a legacy
bodyless native send cannot be reused for another Agreement. Destination
delivery requires the exact inbound message, an exact credit-first credit
phase, and no bounce phase. Destination application compute may abort on the
optional commitment body without undoing that already applied non-bounced
credit; the evidence reports the abort separately and does not describe it as
successful application execution.

The command performs no signing or chain write. Once it independently finds
the exact winner, it atomically stores bounded replayable evidence and advances
the custody high-water mark before stdout; a crash can therefore replay the
same result without another RPC query. Its terminal JSON therefore reports
`chain_side_effect=false` and `custody_side_effect=true`; unknown results report
both as false. This built-in Adapter proves only
confirmation depth 1 and emits
`terminal_evidence_class=client_corroborated`, state
`corroborated_terminal`, and
`validator_authenticated_portable_proof=false`. This is a selected local
policy terminal, not validator or chain finality. It emits no portable proof
locator and cannot satisfy `autonomous-decentralized` readiness. Expected
nonterminal results return exit-zero JSON with state `unknown` and exactly one
of `not_found`, `not_mature`, or `temporarily_unavailable`; binding, profile,
snapshot, quorum-conflict, custody, and evidence-integrity failures remain hard
errors.

A requester can independently re-query the Provider proof using its own frozen
RPC configuration without sharing RPC credentials or opening Provider custody:

```text
tosctl agent account economic-payment-sponsorship-proof-verify \
  --proof-bundle-cbor /absolute/private/provider-proof.cbor \
  --agreement-payment-request-cbor /absolute/private/payment.cbor \
  --finality-profile-cbor /absolute/private/finality-profile.cbor \
  --corroboration-snapshot /absolute/private/client-manifest.json \
  --corroboration-snapshot-identity sha256:<64-hex> \
  --sponsorship-release-profile-digest sha256:<64-hex>
```

The Provider and requester snapshot identities may differ because local paths
and credentials differ. Their released profile descriptor, network, endpoints,
and operator provenance must be identical. The verifier has no wallet,
custody, signing, broadcast, or journal access.

Terminal-negative sponsorship and relay components use a separate, bounded
absence-proof profile. The stock lower-assurance profile is
`tos.relay-absence.tosctl-rpc-snapshot.v1`; its released descriptor digest is
`sha256:f13a22b086f91309ac9ea9abad1d9dcf005e2d7a8818637cb7350734af8c2216`.
It is an owner-pinned RPC corroboration profile, not validator-authenticated
portable finality. Its generic proof wrapper and adapter payload are Core
Deterministic CBOR and are bounded to 128 KiB.

The Provider first produces an exact sponsorship-component tombstone with:

```text
tosctl agent account economic-payment-sponsorship-component-absence \
  --wallet <provider-wallet> \
  --stable-action-id sha256:<64-hex> \
  --agreement-payment-request-cbor /absolute/private/payment.cbor \
  --relay-execution-request-cbor /absolute/private/execution.cbor \
  --sponsorship-terminal-profile-cbor /absolute/private/sponsor-profile.cbor \
  --relay-finality-profile-cbor /absolute/private/relay-profile.cbor \
  --corroboration-snapshot /absolute/private/provider-manifest.json \
  --corroboration-snapshot-identity sha256:<64-hex> \
  --sponsorship-release-profile-digest sha256:<64-hex>
```

That command writes no chain transaction, but it atomically records the exact
sponsorship-only proof in local custody before stdout
(`chain_side_effect=false`, `custody_side_effect=true`). If the client relay
transaction later also becomes terminal-negative, the exact prior wrapper is
aggregated monotonically with:

```text
tosctl agent account economic-payment-sponsorship-dual-absence \
  <the exact flags above> \
  --existing-sponsorship-proof-bundle-cbor /absolute/private/prior-sponsor-proof.cbor
```

Dual aggregation requires byte-identical prior tombstone evidence, freshly
rechecks its conclusion, preserves every sponsorship reference, and adds only
the client-transaction absence set. It does not rewrite custody or the chain
(`custody_side_effect=false`). The relay journal records the predecessor proof
digest and the combined terminal object.

When sponsorship succeeded but the client transaction did not, produce only
the transaction component with the query-only command:

```text
tosctl agent account economic-payment-relay-transaction-component-absence \
  --agreement-payment-request-cbor /absolute/private/payment.cbor \
  --relay-execution-request-cbor /absolute/private/execution.cbor \
  --sponsorship-terminal-profile-cbor /absolute/private/sponsor-profile.cbor \
  --relay-finality-profile-cbor /absolute/private/relay-profile.cbor \
  --corroboration-snapshot /absolute/private/provider-manifest.json \
  --corroboration-snapshot-identity sha256:<64-hex> \
  --sponsorship-release-profile-digest sha256:<64-hex>
```

Independent requester verification uses the corresponding
`economic-payment-sponsorship-component-absence-proof-verify`,
`economic-payment-sponsorship-dual-absence-proof-verify`, or
`economic-payment-relay-transaction-component-absence-proof-verify` command
with the Provider wrapper and the requester-owned frozen snapshot. Only
`not_mature` and `temporarily_unavailable` produce exit-zero `state=unknown`;
malformed, substituted, downgraded, disagreeing, or conflicting proofs remain
hard errors. The query-only
`economic-payment-sponsorship-dual-absence-capability` command checks the exact
mode/profile/network/snapshot tuple directly. `sponsor_only` requires the
sponsorship component; `sponsor_and_relay` requires sponsorship, transaction,
and dual component support. None of these stock RPC commands makes an
`autonomous_decentralized` sponsorship tuple ready.

The existing `agent account economic-payment-resolve` command and its
`tosctl.agent-account.agreement-payment-finalized.v1` output remain the
ordinary-payment compatibility contract. They do not accept the sponsorship
CBOR/snapshot flags.

### `tosctl shield` -- Shielded pool client (experimental)

Private balances and transfers in the shielded pool, relayed over Tor through a
bonded relayer. Built with the `shielded` feature or installed as the
`tosctl-shielded` NixOS package. The manual is [doc/tosctl-shield.md](../doc/tosctl-shield.md).

```
shield init              Create an instance for one pinned pool from a mnemonic
shield sync              Replay the pool's history and import this instance's notes
shield balance           Show the balance; --notes lists every note
shield address           Issue a receiving descriptor
shield deposit           Deposit a denomination from a configured wallet (public)
shield withdraw          Withdraw a denomination to an ordinary address (public)
shield send              Send to a descriptor through a relayer over Tor
shield status            What the chain and the relayer say about relayed spends
shield audit-ceremony    Audit the proving material without a chain
```

For a Tor withdrawal, use `tosctl unshield --name NAME --amount AMOUNT --to ADDRESS --relayer PROFILE`
with the same proving options as `shield send`. The `tosctl shield withdraw`
entry point accepts the same arguments. The amount must be a pool denomination
and the address must be on workchain 0. The relayer funds the message and
receives a private fee note. The pool fee and
relayer fee are both paid from the input notes, in addition to the payout.
The payout address, amount and time are public. Use an updated relayer
provider that accepts withdrawal bodies. The existing relay network gates apply:
localnet is supported, public testnet requires explicit opt-in on both sides,
and mainnet is disabled. If submission is uncertain, use
`shield status` and verified sync to track the original request.

For an isolated local network, `--from WALLET` selects the existing direct
withdrawal path.

### `tosctl pool` -- Staking pool management

```
pool ls                  List configured pools
pool rm                  Remove a pool from config
pool import              Import an existing deployed pool
pool get                 Query on-chain pool data
pool nominator ...       Nominator pool: create, activate, deposit, withdraw
pool single ...          Single-nominator pool: create, activate, withdraw
```

### `tosctl vote` -- Validator governance

```
vote offer ls            List config change proposals
vote offer diff          Diff a proposal against current config
vote offer cast          Vote on proposals
vote complaint ls        List complaints
vote complaint cast      Vote on complaints
vote election ls         List election entries
vote election cast       Submit election entry
```

### `tosctl node` -- Live node control

Operate against running validator-engine instances via ADNL control protocol.

```
node status              Node sync and health status
node ping                Control server connectivity check
node probe               Deep probe of node state
node collator ...        Manage collator lists and lifecycle
node collator-config ... Set, refresh, show collation config
node collation-whitelist ...  Manage validator allowlist
node overlay ...         Add, list, remove custom overlays
```

### `tosctl account` -- Account inspection and interaction

```
account status           Account state and balance
account txs              Transaction history
account run-method       Run a get-method on a smart contract
account send-boc         Send a raw BOC message to the blockchain
account bookmark add|ls|rm  Manage address bookmarks
```

### `tosctl observe` -- Monitoring, alerts, and metrics

```
observe validators       Current validator set
observe efficiency       Validator efficiency stats
observe alert setup      Configure Telegram/webhook bot
observe alert enable|disable|ls|test  Manage alerts
observe metrics push|show  Prometheus metric export
```

### `tosctl admin` -- Expert operations

Dangerous or rarely-used workflows separated from the normal operator path.

```
admin hardfork create    Create a hardfork
admin block dump         Dump block data
admin block adjust       Block adjustments
```

### Additional existing commands

These commands ship today and remain stable:

```
tosctl key add|import|ls|rm   Vault key management
tosctl auth add|ls|rm|revoke  REST API user management
tosctl auth set ttl           Configure token TTL per role
tosctl deploy wallet          Deploy wallet contracts on-chain
tosctl deploy pool            Deploy single-nominator pool contracts
tosctl deploy contract        Deploy any smart contract from a BOC file
tosctl service                Start the daemon (elections, voting, REST API)
tosctl api health|elections|validators|task|stake-policy|login  Service API client
tosctl config-param <ID>      Get chain config parameter (legacy alias)
```

## Common Workflows

### Setting up a new validator

```bash
# Generate config and keys
tosctl config generate -o tosctl-config.json
export CONFIG_PATH=./tosctl-config.json
tosctl key add --name "node0-adnl-key" --extractable
tosctl key add --name "wallet0-key"

# Register node, wallet, and binding
tosctl config node add -n node0 -e 127.0.0.1:2004 \
  -p "kGViQgAAAAB..." -s "node0-adnl-key"
tosctl config wallet add -n wallet0 -s "wallet0-key" -v V3R2 -w -1
tosctl config chain-rpc set -u "http://127.0.0.1:2011/"
tosctl config bind add -n node0 -w wallet0

# Fund the wallet (external transfer), then deploy
tosctl deploy wallet --node wallet0 --all --verbose

# Set stake policy and enable elections
tosctl config elections stake-policy --minimum
tosctl config elections enable node0

# Start the daemon
tosctl service -c tosctl-config.json
```

### Deployment workchains

User-contract deployment defaults to basechain workchain `0`. The following
interfaces share that default:

| Interface | Workchain selection |
|---|---|
| `wallet create`, `wallet import`, mnemonic generate/import, test fixtures | `0` |
| `agent wallet create` | `0` |
| `agent account build-state`, `deploy`, `status` | Recorded generation workchain; `0` for a new generation |
| `agent task build-state`, ordinary-wallet `agent task create` | `0` |
| Agent Account-funded `agent task create` | The funding account's workchain; an explicit mismatch is refused |
| Service Actor and Capability Registry deploy/build-state | `0` |
| Dispute and Proof Attestation deploy | `0` |
| PredictionMarket | Explicit `workchain_id` in its definition; use `0` for user deployments |

An explicit `--workchain -1` remains supported. Existing addresses, signed
messages, stored wallet configurations and frozen compatibility vectors are
not migrated. Agent Account generations pin their workchain with the deployment ID, before
deployment, and reject conflicting explicit choices. Older profiles with a
deployment ID but neither an address nor a recorded workchain require an explicit
`--workchain` choice; their previous workchain cannot be inferred safely. A
persisted address also binds the workchain. Agent Account deployment messages
must stay in their source account's workchain. Prediction relays likewise bind the source account,
market and network workchain together; select `0` consistently for new ones.
The other user contracts do not require a masterchain deployment.

Validator-staking paths keep workchain `-1`: operator setup, `config wallet
add`, omitted-workchain legacy wallet configurations, the master wallet,
pools and Elector/config voting. When creating a validator wallet
through the generic `wallet create` or import/mnemonic commands, pass
`--workchain -1` explicitly. The operator setup guide's configuration-wallet
default remains unchanged.

### Deploying and funding a Service Actor

`tosctl agent service deploy --amount` defaults to **1.2 TOS**: the protocol's
1 TOS operating reserve plus a 0.2 TOS deployment fee margin. Lower funding is
refused before accessing the wallet. Storage rent can reduce the backing over
time; operators must keep their reserve and all outstanding customer liabilities
funded. Changing the compiled contract changes newly calculated addresses and
does not upgrade an existing deployment.

For `tosctl agent service send`, omit `--amount` to fund the operation from its
current protocol requirements:

| Operation | Default attached value | Value returned on success |
|---|---|---|
| `call` | Quoted price + storage fee + 0.2 TOS execution allowance | Unused execution funding returns to the caller |
| `claim-refund` | 0.2 TOS execution allowance | Exact price to `--destination`; unused execution funding separately to the caller |
| `sweep-expired-request` | 0.2 TOS execution allowance | Exact cleanup bounty and separate unused execution funding to the sweeper |
| `withdraw-revenue` | 0.2 TOS execution allowance | Exact `--withdraw-amount` and separate unused execution funding to the owner |
| Other lifecycle operations | 0.01 TOS | No change transfer |

Explicit `--amount` values for calls and payouts must cover the corresponding
minimum. The CLI derives the call's
price and storage fee from the quoted on-chain policy and checks additions for
overflow. The execution allowance funds the receiver's computation and outbound
messages; unused value is returned rather than counted as service revenue.

Once the wallet message is signed, and before it is broadcast, `send` prints
one line:

```text
Wallet message seqno=<n> valid_until=<unix> hash=sha256:<64 hex>
```

The fields are read back from the signed body:
- `seqno` is the wallet seqno the message consumes;
- `valid_until` is the time after which the wallet refuses the message, or
  `none` for a V1R3 wallet;
- `hash` is the external message's hash, the one the error messages name.

A program that must later decide whether the message can still execute, such
as a retry after an ambiguous outcome, reads this line instead of assuming the
wallet's message lifetime. The line is printed before the broadcast, and
standard output is line-buffered, so a run whose output lacks it broadcast
nothing. A declined confirmation returns before signing and prints no line.
The existing output lines are unchanged.

A refund protects other callers' remaining prices and locked storage fees, but
does not require the operator's 1 TOS reserve to stay funded. A service below that
reserve refuses new work and withdrawals until separately topped up. If rent has
also consumed customer backing, the refund remains live on a failed attempt;
its deadline still runs, and an unclaimed price becomes owner revenue after the
claim window expires. Payouts either deliver their full principal or roll back
the state and all outgoing messages; fees cannot silently reduce an entitlement.

See [Service Actor funding and settlement](../docs/service-actor-funding.md) for
the accounting rules, action-phase guarantees, and reproducible verification.

### Managing wallets

```bash
# Create and list
tosctl wallet create --name wallet0 --version V4R2
tosctl wallet ls

# Generate a recoverable TVM identity, then recover it into the vault.
# --mnemonic-file (like --private-key-file and the vault's --data-file) must be
# a regular file, not a symlink, owned by you with no group or other
# permissions (chmod 600); anything else is refused. --mnemonic-fd reads an
# inherited descriptor instead, and with neither the mnemonic is prompted for.
tosctl wallet mnemonic-generate --words 24 --version V4R2 --workchain 0 --subwallet-id 0
chmod 600 mnemonic.txt
tosctl wallet mnemonic-import --name wallet1 --mnemonic-file mnemonic.txt --version V4R2 --workchain 0 --subwallet-id 0

# Generate actual signed test identities instead of placeholder key material
tosctl wallet test-fixture --output tos-service-test-identities.json --version V4R2 \
  --unsafe-test-secrets

# Sign or verify exact protocol bytes (text, hex, and file inputs are exclusive)
tosctl wallet sign --name wallet0 --message-hex deadbeef
tosctl wallet verify --public-key <64-hex> --signature <128-hex> --message-hex deadbeef

# Send TOS
tosctl config wallet send --from wallet0 --to "-1:abc123..." --amount 10.0

# Send with bounce disabled (to undeployed address)
tosctl config wallet send --from wallet0 --to "EQDrjaLahLk..." --amount 5.0 --bounce false

# Check balance via chain RPC
tosctl config-param -c tosctl-config.json 34
```

### Deploying a single-nominator pool

```bash
# Add pool to config with the owner address
tosctl config pool add --name pool0 --owner "-1:owner_address"

# Bind pool to node
tosctl config bind add --node node0 --wallet wallet0 --pool pool0

# Deploy pool contract (sends TOS from the wallet)
tosctl deploy pool --node node0 --owner "-1:owner_address" --amount 1.5 --verbose

# Verify pool state
tosctl pool get
```

### Deploying an arbitrary smart contract

```bash
# Deploy a compiled contract BOC to the blockchain
tosctl deploy contract /tmp/my_contract.boc

# Deploy and wait for it to become active
tosctl deploy contract /tmp/my_contract.boc --wait --address "0:abc...def"

# Output as JSON
tosctl deploy contract /tmp/my_contract.boc -f json
```

### Running a get-method on a contract

```bash
# Call 'seqno' on the elector contract
tosctl account run-method --address "-1:333...333" seqno

# Call a method with stack arguments
tosctl account run-method --address "0:abc...def" get_pool_data '["num","0"]'

# Output as JSON
tosctl account run-method --address "-1:333...333" active_election_id -f json
```

### Sending a raw BOC message

```bash
# Send a pre-built BOC message to the blockchain
tosctl account send-boc /tmp/external_message.boc

# JSON output
tosctl account send-boc /tmp/message.boc -f json
```

### Signing a controller action without broadcasting it

`agent account task-send` signs and broadcasts in one call. Like upstream wallet
tooling, which saves a signed query to a file and sends it separately, the
Agent Account also supports the two-step form:

```bash
# Sign one task-send into the custody journal (status Signed); nothing is sent
tosctl agent account task-send-prepare -n my-agent --target <addr> --value 0.1 \
  --valid-until <unix-time> --action-id <64-hex> \
  [--signed-boc-out /absolute/owner-private/task-send-query.boc]

# Later: broadcast exactly the journaled bytes (Signed -> Broadcasting)
tosctl agent account task-send-broadcast -n my-agent --action-id <64-hex>
```

`task-send-prepare` applies every check of `task-send` (future `valid_until`
within the account's default task timeout, controller key, spending limits) and
reuses an already journaled BOC instead of signing twice. `task-send-broadcast`
never signs and deliberately does not re-check `valid_until`: it submits the
exact bytes already frozen in the journal, so the chain decides. This is how an
operator produces the contract's expiry refusal (exit code 1706) on purpose.

`--signed-boc-out` writes the same bytes to an owner-chosen file (absolute path
in an owner-private directory, mode 0600, never overwritten with different
bytes) for an external sender such as `tosctl account send-boc`. Because any
sender may then submit them, the record moves to `Broadcasting` before the file
is written: `task-send-resolve` binds the exact winner afterwards, and
`task-send-broadcast` can only resume those same bytes. Until `valid_until`
passes that file is a valid spend authorization: keep it under the same rules
as the custody journal.

A rejected or unknown broadcast outcome leaves the record `Broadcasting`; the
sequence stays reserved until finalized state resolves it. There is no absence
resolver for a plain task-send yet, so an expired message that the node refuses
at admission keeps blocking new primary actions on that wallet. Use a dedicated
wallet for expiry probes and keep that probe its last action.

### Monitoring node status

```bash
# Check service health
tosctl api health

# Get elections snapshot
tosctl api elections

# Get current validators
tosctl api validators

# Control elections participation
tosctl api elections --exclude node0
tosctl api elections --include node0

# Task control
tosctl api task elections restart
```

### Backup and restore

```bash
tosctl backup create
tosctl backup verify
tosctl backup restore
```

### Managing collators

```bash
# List, add, remove collators on a validator
tosctl node collator ls --node node0
tosctl node collator add --node node0
tosctl node collator rm --node node0

# Collation whitelist management
tosctl node collation-whitelist add --node node0
tosctl node collation-whitelist ls --node node0

# Collator config
tosctl node collator-config show --node node0
tosctl node collator-config set --node node0
```

### Stake policy management

```bash
# Default for all nodes: minimum stake
tosctl config elections stake-policy --minimum

# Fixed stake (1000 TOS)
tosctl config elections stake-policy --fixed 1000

# Split50 (half of available balance each round)
tosctl config elections stake-policy --split50

# Per-node override
tosctl config elections stake-policy --node node0 --fixed 500

# Remove per-node override (falls back to default)
tosctl config elections stake-policy --node node0 --reset

# Change policy on a running daemon (no restart needed)
tosctl api stake-policy --minimum
tosctl api stake-policy --node node0 --fixed 500000000000
```

## JSON-RPC Integration

`tosctl` connects to two separate interfaces on the validator-engine:

1. **ADNL control protocol** (e.g., `127.0.0.1:2004`) -- used for live node operations: key generation, validator registration, collator management, overlay configuration. This is the same protocol that `validator-engine-console` uses. Keys for this connection are stored in the vault and referenced by `client_key` in the node config.

2. **HTTP JSON-RPC** (e.g., `127.0.0.1:2011`) -- used for chain reads and transaction submission. This is the embedded JSON-RPC server enabled by starting validator-engine with `--json-rpc-address 127.0.0.1:2011`. It replaces the external `tos-http-api` service entirely.

The chain RPC URL is set once:

```bash
tosctl config chain-rpc set --url "http://127.0.0.1:2011/"
```

The JSON-RPC server currently supports 21 methods including `getMasterchainInfo`, `getAddressInformation`, `runGetMethod`, `sendBoc`, `getTransactions`, `lookupBlock`, `getBlockTransactions`, and others. It also exposes `GET /healthcheck` and `GET /readyz` for liveness and readiness probes.

Optional runtime flags on the validator-engine side:

| Flag | Purpose |
|------|---------|
| `--json-rpc-address` | Bind address for the JSON-RPC server (loopback only unless `--json-rpc-readonly`) |
| `--json-rpc-readonly` | Disable `sendBoc` and other write methods |
| `--json-rpc-without-wallet-index` | Serve JSON-RPC without the wallet index (validators); account-index methods answer -32601 |
| `--json-rpc-cors-origin` | Set allowed CORS origin |
| `--json-rpc-readyz-threshold` | Sync lag seconds before readyz fails |

The native JSON-RPC listener speaks plaintext HTTP. While write methods are
enabled, the engine refuses to start unless `--json-rpc-address` is a loopback
address (`127.0.0.1`, any `127.0.0.0/8` address, or `[::1]`). An API key does
not lift this restriction: on a plaintext connection anyone who can observe the
traffic can read the `X-API-Key` header and replay it.

To accept writes from other hosts, keep the listener on loopback and put an
authenticated TLS reverse proxy in front of it on the same host. The proxy
terminates TLS, authenticates the client itself (for example with client
certificates or its own credential check) and forwards to the loopback
listener. The node does not read `X-Forwarded-Proto` or any other header to
decide whether a request arrived encrypted. Only a read-only listener
(`--json-rpc-readonly`) may bind a non-loopback address.

## Alert System

`tosctl` supports operator alerts through Telegram bots and webhooks.

```bash
# Set up the alert bot (Telegram token and chat ID)
tosctl observe alert setup

# Enable/disable specific alerts
tosctl observe alert enable
tosctl observe alert disable

# List configured alerts
tosctl observe alert ls

# Send a test alert to verify configuration
tosctl observe alert test
```

Alerts cover validator efficiency drops, missed elections, node sync issues, and stake recovery events.

## REST API

When running in daemon mode (`tosctl service`), an HTTP REST API is exposed for monitoring and automation.

Default bind: `127.0.0.1:8080`. Binding a non-loopback address requires `http.auth` to be configured; the service refuses to start otherwise. Swagger UI available at `/swagger` when `enable_swagger` is true.

### Authentication

Authentication is **enabled by default** with an empty user list (all protected endpoints return 401 until a user is created).

```bash
# Create an operator user
tosctl auth add --username admin --role operator

# Login and export token
tosctl api login admin
export TOSCTL_API_TOKEN="<token>"

# All subsequent api commands use the token automatically
tosctl api elections
tosctl api validators
```

Roles:

- `operator` -- full access (elections control, task management, stake policy)
- `nominator` -- read-only access (elections snapshot, validators snapshot)

To disable auth entirely, remove the `http.auth` section from config.

**Security note:** tosctl serves plain HTTP. If the API is reachable outside your trusted network, terminate TLS at a reverse proxy.

## Architecture

The TOS operator stack is split between two directories:

```
~/tos         validator-engine, C++ node binaries, embedded JSON-RPC
~/tos/tosctl  operator tool (Rust), config, vault integration, automation
```

`validator-engine` owns:
- Block production and validation
- ADNL networking and control server
- Embedded JSON-RPC HTTP server for chain reads
- Liteserver protocol

`tosctl` owns:
- Operator configuration (`tosctl-config.json`)
- Key and secret management via SecretsVault (`secrets-vault` crate)
- Wallet and pool lifecycle
- Election automation and stake policy
- REST API for monitoring and remote control
- Alert and observability integrations

The control-client connects to validator-engine over **ADNL** (binary protocol, port 2004 by default). The chain-rpc-client connects over **HTTP** to the JSON-RPC server (port 2011 by default). These are independent connections -- the ADNL path is used for privileged node operations, while JSON-RPC handles chain state queries and transaction broadcast.

### Key crates

| Crate | Location | Purpose |
|-------|----------|---------|
| `tosctl` (nodectl) | `src/node-control/` | CLI, daemon, REST API, elections |
| `secrets-vault` | `src/secrets-vault/` | Key storage (file, HCP Vault) |
| `control-client` | `src/node-control/control-client/` | ADNL control protocol client |
| `chain-rpc-client` | `src/node-control/chain-rpc-client/` | JSON-RPC HTTP client |
| `contracts` | `src/node-control/contracts/` | Wallet and pool contract wrappers |
| `elections` | `src/node-control/elections/` | Election automation logic |

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `CONFIG_PATH` | Path to `tosctl-config.json` (avoids `-c` on every command) |
| `VAULT_URL` | SecretsVault connection URL |
| `RUST_LOG` | Override log level (`error`, `warn`, `info`, `debug`, `trace`) |
| `TOSCTL_API_TOKEN` | JWT token for `tosctl api` commands |

## Debugging

```bash
# Verbose logging for any command
RUST_LOG=debug tosctl service -c tosctl-config.json

# Check control server connectivity
tosctl node ping --node node0

# Verify chain RPC reachability
tosctl api health

# Inspect current config
tosctl config node ls --format json
tosctl config wallet ls --format json
tosctl config bind ls --format json
tosctl config elections show --format json
```

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
