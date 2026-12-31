# TOS Node Control Tool — Setup Guide

This guide provides step-by-step instructions for deploying and configuring **tosctl** — a utility for managing TOS validator nodes with automatic elections participation.

**Table of Contents**

- [Prerequisites](#prerequisites)
- [Step 1: Install tosctl](#step-1-install-tosctl)
- [Step 2: Configure SecretsVault](#step-2-configure-secretsvault)
- [Step 3: Create tosctl Configuration](#step-3-create-tosctl-configuration)
- [Step 4: Configure Chain RPC](#step-4-configure-chain-rpc)
- [Step 5: Create Secrets in Vault](#step-5-create-secrets-in-vault)
- [Step 6: Master Wallet](#step-6-master-wallet)
- [Step 7: Add Nodes](#step-7-add-nodes)
- [Step 8: Add Wallets](#step-8-add-wallets)
- [Step 9: Add Pools](#step-9-add-pools)
- [Step 10: Configure Control Server Client Keys](#step-10-configure-control-server-client-keys)
- [Step 11: Create Bindings](#step-11-create-bindings)
- [Step 12: Configure Logging](#step-12-configure-logging)
- [Step 13: Increase non-swap memory limits](#step-13-increase-non-swap-memory-limits)
- [Step 14: Run the Service](#step-14-run-the-service)
- [Step 15: Enable Elections](#step-15-enable-elections)
- [Step 16: Configure REST API Authentication](#step-16-configure-rest-api-authentication)
- [Security Recommendations](#security-recommendations)
- [Troubleshooting](#troubleshooting)

---

## Prerequisites

> **Note:** For an overview of the architecture and capabilities of tosctl, see [README.md](../README.md).

Before starting the deployment, ensure you have:

| Requirement | Description |
|-------------|-------------|
| **Docker** | Docker Engine installed |
| **TOS Node(s)** | Running TOS Rust validator nodes |

---

## Step 1: Install tosctl

tosctl is distributed as a Docker image. Pull the latest version:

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

To run any `tosctl` CLI command, use `docker run` with the image:

```bash
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$TOSCTL_HOME":/tosctl \
  -e VAULT_URL="$VAULT_URL" \
  -e CONFIG_PATH="/tosctl/config.json" \
  ghcr.io/gtosnetwork/tos-rust-node/tosctl:v0.1.1 \
  tosctl <command> [options]
```

For convenience, create a shell alias:

```bash
alias tosctl='docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$TOSCTL_HOME":/tosctl \
  -e VAULT_URL="$VAULT_URL" \
  -e CONFIG_PATH="/tosctl/config.json" \
  ghcr.io/gtosnetwork/tos-rust-node/tosctl:v0.1.1 \
  tosctl'
```

> **Note (file-based vault only):** keep the vault file in the mounted directory, otherwise it is lost when the container exits: `VAULT_URL="file:///tosctl/vault.json?master_key=$MASTER_KEY"`.

Now you can use `tosctl` as if it were installed locally:

```bash
tosctl --version
```

> **Note:** All examples in this guide assume the alias is set up. If you don't use the alias, prepend the full `docker run ...` command to each `tosctl` invocation.

---

## Step 2: Configure SecretsVault

tosctl stores private keys (validator wallet keys, ADNL client keys) in a secure storage — **SecretsVault**. SecretsVault abstracts the storage backend behind a unified API for key management, regardless of how secrets are stored physically.

Two backends are supported:

- **File-based** — secrets are stored in an encrypted JSON file on disk, protected by a master key.
- **HashiCorp Vault** — secrets are stored in HashiCorp Vault using the Transit secrets engine.

The backend is selected via the `VAULT_URL` environment variable. Choose one of the options below and set the variable before proceeding.

### 2.1 File-based backend

**URL format:**

```
file://<path-to-vault-file>?master_key=<hex-encoded-master-key>
```

Generate a random master key (32 bytes hex):

```bash
export MASTER_KEY=$(openssl rand -hex 32)
```

Set the `VAULT_URL` environment variable:

```bash
export VAULT_URL="file://vault.json?master_key=$MASTER_KEY"
```

A relative path is resolved against the current directory. That directory and
each directory above it must be owned by you (or root) and not group- or
other-writable; on systems whose umask is 002, a checkout or home subdirectory
is usually group-writable, so run `chmod go-w` on the directory tosctl names in
its error, or use `$TOSCTL_HOME`. With Docker, use
`file:///tosctl/vault.json?master_key=$MASTER_KEY` so the vault lives in the
mounted directory.

The vault file will be created automatically on first use. Keep the master key safe — without it the vault file cannot be decrypted.

### 2.2 HashiCorp Vault backend

For detailed instructions on setting up HashiCorp Cloud Platform (HCP) Vault Dedicated, see: **[HCP Vault Setup Guide](./hcp-vault-setup.md)**

Once Vault is set up, you should have the following environment variables:

```bash
export VAULT_ADDR="<your-public-cluster-URL>"
export VAULT_NAMESPACE="admin/tosctl"
export VAULT_TOKEN="<your-admin-token>"
```

Set the `VAULT_URL` environment variable:

```bash
export VAULT_URL="hashicorp://$VAULT_ADDR?api_key=$VAULT_TOKEN&namespace=$VAULT_NAMESPACE"
```

The address must use `https://`. `tosctl` and its service accept plain `http://` only for a server on the same machine (`localhost` or a loopback address) and refuse every other plain HTTP address, also on a private network and for the name of another container. Set up TLS on such a server before you upgrade `tosctl`.

If a command is interrupted while it stores a secret, what to do depends on the command:

- Commands that store a given key, such as `key import`: repeat the same command. It finishes the entry when the key is the same and never replaces a different one.
- Commands that make a new random secret each time, such as key and wallet creation, registry controller creation and adding a user with a password: a repeated command makes another secret and is refused under the same name. Remove the unfinished entry with the server's own tools and repeat the command, or use another name. The same applies when the service was interrupted while it created its token signing key (`auth.jwt-signing-key`): it does not start until that entry is removed.

See [Interrupted writes](../../secrets-vault/README.md#hashicorp-vault-backend-hashicorp) for the commands that remove an entry.

---

## Step 3: Create tosctl Configuration

Generate an empty default configuration file:

```bash
# Create a placeholder file first — Docker requires the host file to exist before the
# first `docker run`. Without it, Docker creates a directory named tosctl-config.json
# instead of a file bind-mount, and the config generate command will fail.
touch tosctl-config.json
tosctl config generate -o /tosctl/config.json
```

The `-o /tosctl/config.json` flag writes the config to the path mounted by the Docker alias. Without it, `tosctl config generate` would write to `tosctl-config.json` inside the ephemeral container and the file would be lost on exit.

> **Note:** All subsequent `tosctl config` commands accept `-c <path>` (or `--config <path>`) to specify the config file. Default is `tosctl-config.json`. You can also set the `CONFIG_PATH` environment variable.

---

## Step 4: Configure Chain RPC

tosctl needs access to the TOS blockchain to read on-chain data (elections, validator sets, account states). It connects through the JSON RPC server running on a TOS fullnode.

Set the RPC server URL:

```bash
tosctl config chain-rpc set -u "http://127.0.0.1:3301/"
```

With an optional API key:

```bash
tosctl config chain-rpc set -u "http://127.0.0.1:3301/" --api-key-prompt
```

> **Important**: Do not enable the RPC server on a validator node. Use a separate TOS fullnode as the RPC server.

Make sure the TOS node's `config.json` has the RPC server enabled:

```json
{
    "json_rpc_server": {
        "address": "127.0.0.1:3301"
    }
}
```

---

## Step 5: Create Secrets in Vault

Before configuring the master wallet, nodes, wallets, and pools, create all required cryptographic keys in the vault. These keys will be referenced by name in subsequent configuration steps.

Make sure the `VAULT_URL` environment variable is set (see [Step 2](#step-2-configure-secretsvault)).

```bash
# Create the master wallet key (configured in Step 6)
tosctl key add -n "master-wallet-secret"

# Create wallet keys (one per validator node you plan to add)
tosctl key add -n "wallet1-secret"
tosctl key add -n "wallet2-secret"
tosctl key add -n "wallet3-secret"

# Create the control client key (shared by all nodes)
# Must be --extractable because tosctl reads the private key for ADNL connections
tosctl key add -n "control-client-secret" -e
```

**Options:**

| Option | Description |
|--------|-------------|
| `-n, --name` | Secret name (will be referenced in config steps below) |
| `-a, --algorithm` | Key algorithm (default: `ed25519`) |
| `-e, --extractable` | Allow private key extraction (required for ADNL client keys) |

> **Note:** Wallet and master wallet keys should **not** be extractable. Only control client keys need the `-e` flag.

Import an existing private key instead of generating a new one:

```bash
tosctl key import -n "my-key" --private-key-file my-key.b64 -e
```

The key file must be a regular file you own with mode `0600`. `--private-key-fd 0` reads it from a pipe on standard input instead, and with neither option the command prompts without echo. The key is never passed as a command-line value; the former `-k`/`--private-key` option is refused.

List all secrets in the vault:

```bash
tosctl key ls
```

The output shows the name, algorithm, extractable flag, creation date, and **public key** for each secret.

---

## Step 6: Master Wallet

The **master wallet** is a central funding source that the service uses to:

- Automatically deploy validator wallets and nominator pools
- Periodically top up validator wallets when their balance drops below the threshold (5 TOS)

A generated configuration names no master wallet, and the service refuses to start without one. Configure it with the vault key created in [Step 5](#step-5-create-secrets-in-vault), naming the wallet version explicitly; there is no default version:

```bash
tosctl config master-wallet set \
  --secret-name "master-wallet-secret" \
  --version V4R2 \
  --subwallet-id 42 \
  --workchain 0
```

The secret name, version, subwallet ID and workchain together determine the wallet address. `--subwallet-id` defaults to `42` and `--workchain` to `0`; they are shown here so the address-defining choice is visible. An already configured master wallet is replaced only with `--force`. The command changes the configuration only: it creates no key and sends nothing.

Check the resulting master wallet before funding it:

```bash
tosctl config master-wallet info
```

This shows the wallet address, balance, state, and public key. Make sure the address is the one you intend to fund.

**Fund the master wallet address** with enough TOS to cover deployment costs and ongoing wallet top-ups. Each wallet/pool deployment costs ~1 TOS, and the service sends 10 TOS when topping up wallets.

> **Important:** Keep the master wallet balance above 10 TOS. The service will periodically check balances and send top-ups from the master wallet automatically, but it cannot fund itself.

---

## Step 7: Add Nodes

Add each TOS validator node to the configuration. For each node you need three things:

- **Control Server endpoint** — the IP address and port where the node's Control Server is listening (e.g. `192.168.1.10:3031`). You can find this in the node's `config.json` under `control_server.address`.
- **Control Server public key** — the server's public key in Base64 format. You can find it in the node's `config.json` under `control_server.server_key` (derive the public key from the private key, or use the key provided during node setup).
- **Client secret name** — the name of the vault secret for the ADNL client private key. This key was created in [Step 5](#step-5-create-secrets-in-vault). Use the same name you chose there (e.g. `control-client-secret`).

```bash
tosctl config node add \
    -n node1 \
    -e "192.168.1.10:3031" \
    -p "BK6eLCiiIvKKBH3qCZ7tX1in3UDdfYMBitmUKUbf36M=" \
    -s "control-client-secret"
```

**Options:**

| Option | Description |
|--------|-------------|
| `-n, --name` | Unique node name |
| `-e, --control-server-endpoint` | Control Server address (IP:PORT) |
| `-p, --control-server-pubkey` | Control Server public key (Base64) |
| `-s, --control-client-secret-name` | Vault secret name for ADNL client private key |

All nodes can share the same client key secret name (e.g. `control-client-secret`) — a single ADNL key can authenticate with multiple nodes.

Repeat for each node:

```bash
tosctl config node add -n node2 -e "192.168.1.11:3031" -p "<SERVER_PUBKEY_BASE64>" -s "control-client-secret"
tosctl config node add -n node3 -e "192.168.1.12:3031" -p "<SERVER_PUBKEY_BASE64>" -s "control-client-secret"
```

List configured nodes:

```bash
tosctl config node ls
```

---

## Step 8: Add Wallets

This is the validator-staking setup, so its configuration wallets stay in
workchain `-1`. Generic user wallets and user contracts default to `0`. If you
create or recover a validator wallet through the generic `wallet` commands,
pass `--workchain -1` explicitly.

Add a validator wallet for each node. Each wallet needs a unique name and a vault secret name for its private key. The key was created in [Step 5](#step-5-create-secrets-in-vault).

```bash
tosctl config wallet add -n wallet1 -s "wallet1-secret" -v V3R2
```

**Options:**

| Option | Description |
|--------|-------------|
| `-n, --name` | Unique wallet name |
| `-s, --secret-name` | Vault secret name for wallet private key |
| `-v, --version` | Wallet version, required: `V3R2` (bootstrap and operating keys only), `V4R2`, `V5R1` |
| `-w, --workchain` | Workchain ID (default: `-1`) |
| `-i, --subwallet-id` | Subwallet ID (default: `42`) |

Example for multiple nodes:

```bash
tosctl config wallet add -n wallet1 -s "wallet1-secret" -v V3R2
tosctl config wallet add -n wallet2 -s "wallet2-secret" -v V3R2
tosctl config wallet add -n wallet3 -s "wallet3-secret" -v V3R2
```

List configured wallets:

```bash
tosctl config wallet ls
```

---

## Step 9: Add Pools

Add a Single Nominator Pool for each validator:

```bash
tosctl config pool add -n pool1 -o "0:bd313e9e1114bbbe7af6f28ef59be0ff3f02ac795423f10397a70dc16396c4ea"
```

**Options:**

| Option | Description |
|--------|-------------|
| `-n, --name` | Unique pool name |
| `-o, --owner` | Owner address (nominator address) |
| `-a, --address` | Pool contract address (if already deployed) |

Example for multiple pools:

```bash
tosctl config pool add -n pool1 -o "0:<OWNER_ADDRESS_1>"
tosctl config pool add -n pool2 -o "0:<OWNER_ADDRESS_2>"
tosctl config pool add -n pool3 -o "0:<OWNER_ADDRESS_3>"
```

List configured pools:

```bash
tosctl config pool ls
```

---

## Step 10: Configure Control Server Client Keys

Now that the control client key is created, you need to register its public key on each TOS node. This allows tosctl to authenticate and send commands to the nodes.

### 10.1 Get the Client Public Key

Run the following command and find the row with your control client secret name (e.g. `control-client-secret`):

```bash
tosctl key ls
```

Copy the **Public Key** value (Base64-encoded).

### 10.2 Add Client Key to Node Config

In each TOS node's configuration file (`config.json`), add the client public key to the `clients` list inside the `control_server` section:

```json
{
  "control_server": {
    "address": "0.0.0.0:3031",
    "server_key": {
      "type_id": 1209251014,
      "pvt_key": "<SERVER_PRIVATE_KEY_BASE64>"
    },
    "clients": {
      "list": [
        {
          "type_id": 1209251014,
          "pub_key": "<CLIENT_PUBLIC_KEY_BASE64>"
        }
      ]
    }
  }
}
```

Replace `<CLIENT_PUBLIC_KEY_BASE64>` with the public key obtained from `tosctl key ls`.

If you use the same client secret for all nodes, the same public key goes into every node's config. `type_id` is always `1209251014` (Ed25519).

Restart each TOS node after modifying its `config.json`.

---

## Step 11: Create Bindings

Bindings connect a node to its wallet and (optionally) a pool. This tells the service which wallet and pool to use for elections on each node.

```bash
tosctl config bind add -n node1 -w wallet1 -p pool1
tosctl config bind add -n node2 -w wallet2 -p pool2
tosctl config bind add -n node3 -w wallet3 -p pool3
```

**Options:**

| Option | Description |
|--------|-------------|
| `-n, --node` | Node name (must exist in config) |
| `-w, --wallet` | Wallet name (must exist in config) |
| `-p, --pool` | Pool name (optional, must exist in config) |

List all bindings:

```bash
tosctl config bind ls
```

---

## Step 12: Configure Logging

Logging is configured directly in the config file under the `log` section:

```json
{
    "log": {
        "level": "INFO",
        "output": "all",
        "path": "/tosctl/logs/tosctl.log",
        "max_size_mb": 50,
        "max_files": 10,
        "rotation": "daily"
    }
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `level` | `INFO` | Log level: `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `output` | `console` | Where to write: `console`, `file`, or `all` (both) |
| `path` | — | Log file path (required if `output` is `file` or `all`). Its directory must exist; with Docker, use a path in the mounted `/tosctl` directory |
| `max_size_mb` | `50` | Max size of a single log file in MB before rotation |
| `max_files` | `10` | Number of rotated log files to keep |
| `rotation` | `daily` | Rotation schedule: `daily`, `hourly`, or `never` |

**Production example:**

```json
{
    "log": {
        "level": "INFO",
        "output": "all",
        "path": "/var/log/tosctl/service.log",
        "max_size_mb": 100,
        "max_files": 20,
        "rotation": "daily"
    }
}
```

---

## Step 13: Increase non-swap memory limits

### Configuring Locked Memory Limit

The crypto-vault application uses `mlock()` to prevent sensitive data from being swapped to disk. This requires sufficient locked memory limits.

#### Check Current Limit

```bash
ulimit -l
```

Output shows the limit in **kilobytes**. If the value is less than `1024` (1 MB), increase it as follows.

#### Update Limit to 4 GB

1. Open the limits configuration file:

```bash
sudo nano /etc/security/limits.conf
```

2. Add these lines at the end (replace `your_username` with your actual username):

```
your_username soft memlock 4194304
your_username hard memlock 4194304
```

> To apply for all users, use `*` instead of username.

3. Save and close the file.

4. Log out and log back in, then verify:

```bash
ulimit -l
```

Expected output: `4194304`

---

## Step 14: Run the Service

```bash
# Create the logs directory (the logger does not create it)
mkdir -p "$TOSCTL_HOME/logs"

docker run -d \
  --name tosctl --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  -v "$TOSCTL_HOME":/tosctl \
  -e VAULT_URL="$VAULT_URL" \
  -e CONFIG_PATH="/tosctl/config.json" \
  -e RUST_BACKTRACE=1 \
  ghcr.io/gtosnetwork/tos-rust-node/tosctl:v0.1.1 \
  tosctl service --config=/tosctl/config.json
```

With `"path": "/tosctl/logs/tosctl.log"` (Step 12), logs are written to
`$TOSCTL_HOME/logs` on the host.

> **Note (file-based vault only):** keep the vault in the mounted directory (`VAULT_URL="file:///tosctl/vault.json?master_key=$MASTER_KEY"`). A vault outside it is lost on every container restart, together with its wallet and ADNL keys.

### What the Service Does

Once started, the service:

1. **Hot-reloads configuration** — checks the config file every **10 seconds** and applies changes without restart. The service reuses its vault handle. Config-only changes such as `config elections disable` do not need a second vault connection. Commands that open an exclusive file vault require the service to release it first.

2. **Auto-deploys contracts** — automatically deploys validator wallets and nominator pools that are configured but not yet deployed on-chain. Deployment is funded from the master wallet.

3. **Auto-funds wallets** — periodically checks validator wallet balances and sends **10 TOS** from the master wallet when a wallet balance drops below **5 TOS**.

> **Important:** Keep the master wallet address funded. If its balance drops below 10 TOS, the service will not be able to top up validator wallets or deploy new contracts. Monitor it with `tosctl config master-wallet info`.

---

## Step 15: Enable Elections

By default, elections participation is **disabled** for all bindings. You must explicitly enable it.

### 15.1 Enable Elections

```bash
# Enable elections for specific bindings (by node name)
tosctl config elections enable node1 node2 node3
```

### 15.2 Disable Elections

```bash
tosctl config elections disable node1
```

### 15.3 View Election Status

```bash
tosctl config elections show
```

Use `--format json` for machine-readable output:

```bash
tosctl config elections show --format json
```

### 15.4 Binding Statuses

Each binding has a `status` field that the service manages automatically. The following statuses exist:

| Status | Description |
|--------|-------------|
| **`idle`** | Initial state or no outstanding duties or stake observed at the last successful check. |
| **`participating`** | Enabled and participating in an election or selected for the next set. |
| **`validating`** | The binding is in the current validator set, even if future elections are disabled. |
| **`draining`** | Pending duties or stake remain, or the service cannot confirm that they have cleared. |

**Status transitions** (managed automatically by the service):

```
idle -> participating    (enabled, Elector entry or next-set membership confirmed)
participating -> validating  (node enters the validator set)
validating -> draining       (current term ends with pending stake or duties)
draining -> idle             (no pending duties, frozen stake or Elector credit)
validating -> idle           (node leaves the validator set, no pending recovery)
```

The service updates binding statuses in the config file automatically. You can observe them via `tosctl config elections show` or by inspecting the config file directly.

For ML-DSA-44, ML-DSA-65 and ML-DSA-87, membership follows the staking
account (the pool when configured, otherwise the wallet). Rotating the consensus
key does not change this identity. Membership alone does not prove that the
node is online or signing.

**Leaving safely**

1. Run `tosctl config elections disable node1`. Keep the node and elections
   service running through the last scheduled term and all recoveries.
   Check the service journal from the time you saved the change. For a normal
   reload look for `config changed, reloading from` followed by
   `elections task restarted after stop` with no intervening `reload config error`.
   For a mixed edit, `applied election disables; remaining configuration pending reload`
   means only the stops were applied first. Confirm the elections task restart.
   Resolve any remaining reload error. Without a confirmed restart, treat a
   failed reload as potentially still bidding. Correct the file and restart
   the elections service before the next round. Older file-vault builds
   require a service restart after disabling.

   Between elections expect `no active elections` or `elections are finished`.
   Confirm the binding shows enabled **no** and check for vault or reload errors
   since restart. During an open round look for
   `node [node1] skip elections: excluded=true`. A saved
   disable does not prove that the running task has applied it or cancel
   an already submitted stake. A local attempt alone does not count as
   `participating` without Elector confirmation or next-set membership.
2. Check `tosctl config elections show`. This reads saved status, which can
   lag the chain. If an Elector read fails, the running service reports an
   otherwise idle binding as `draining` until a successful check. It preserves
   the last accepted chain snapshot. A stopped service or a failed config
   write can leave stale status on disk. A first recovery can leave another
   term frozen. The task sends recovery requests only during an open election.
   After unfreezing, `draining` can therefore last until the next open round.
   The log `send recover stake` records a request only. Check the receiving
   account's transaction history in the explorer for the successful incoming
   recovery from the Elector. Record its transaction hash, amount and term.
   Cross-check the credited balance with `tosctl config pool ls` or, for a
   direct binding, `tosctl config wallet ls`. A balance alone cannot identify
   a receipt. Repeat for every outstanding stake before stopping.
3. After all duties have ended, all recoveries have arrived and the binding
   is `idle`, stop the tosctl service if it holds an exclusive file vault.
   Keep validator control and chain RPC available. If other nodes share the
   service, coordinate the interruption and restart it promptly afterward.
4. Run `tosctl config bind rm --node node1` with wallet access, node control
   and chain RPC available. The command checks current and next membership,
   election participation, every frozen term and returned stake awaiting
   collection, including between elections. It requires a matching checkpoint
   within 60 seconds of local time. If verification fails, check clock and
   synchronization, then retry. It sends no transactions. A successful check
   cannot confirm delivery of a transfer still in flight.

### 15.5 Configure Stake Policy

```bash
# Minimum required stake
tosctl config elections stake-policy --minimum

# Fixed amount in TOS
tosctl config elections stake-policy --fixed 100

# Split available balance 50/50 (default)
tosctl config elections stake-policy --split50

# Override policy for a specific node
tosctl config elections stake-policy --fixed 50 -n node1

# Reset per-node override
tosctl config elections stake-policy --reset -n node1
```

---

## Step 16: Configure REST API Authentication

**Authentication is enabled by default.** A freshly generated config includes the `http.auth` section with an empty user list — all protected endpoints return `401` until at least one user is created. The `/health` endpoint remains accessible.

On first start the service automatically creates a JWT signing key in the vault (secret `auth.jwt-signing-key`).

**No service restart is required** to change authentication settings. The service hot-reloads the configuration, so creating the first user with `tosctl auth add` makes the API accessible immediately.

> For a detailed description of roles, token lifecycle, revocation, rate limiting, and monitoring, see the **[Security Guide](./tosctl-security.md)**.

### 16.1 Create Users

Use `tosctl auth add` to create users. The password is entered interactively.

```bash
# Create an operator user (full operational access)
tosctl auth add --username operator --role operator

# Create a nominator user (read-only access)
tosctl auth add --username viewer --role nominator
```

**Options:**

| Option | Description |
|--------|-------------|
| `--username` | Username (alphanumeric, `_`, `-`, max 64 chars) |
| `--role` | User role: `operator` or `nominator` |

Password hashes are stored in the vault (secret name: `auth.users.<username>`).

### 16.2 List Users

```bash
tosctl auth ls
```

### 16.3 Configure Token TTL

```bash
tosctl auth set ttl --operator 720h --nominator 24h
```

Values accept seconds (`3600`), or duration suffixes (`30s`, `60m`, `8h`).

### 16.4 Log In to the REST API

All `tosctl api` commands resolve the service URL in this order:

1. Explicit `--url` (`-u`) flag
2. `http.bind` value from `--config` (or `CONFIG_PATH`)

If neither is available, the command fails. When running on the same host as the service, the config file is usually present and the URL is resolved automatically. When connecting from a remote machine, pass `--url` explicitly:

```bash
# Local — URL from config
tosctl api login operator

# Remote — explicit URL
tosctl api login operator -u http://192.168.1.10:8080
```

> **Warning:** tosctl serves plain HTTP. If you connect from outside the host, terminate TLS at a reverse proxy or SSH tunnel — otherwise the password and JWT token travel in plain text.

The command prints the JWT token, its expiration, and the user role. Store the token for subsequent API calls:

```bash
export TOSCTL_API_TOKEN="<token from login>"
```

Once the token is exported, all `tosctl api` commands use it automatically:

```bash
tosctl api elections
tosctl api validators
tosctl api task elections restart
```

---

## Security Recommendations

### Network Security

1. **Always use TLS for external access** — tosctl serves plain HTTP. Passwords sent to `/auth/login` and JWT tokens in `Authorization` headers travel in plain text without TLS. Terminate TLS at a reverse proxy, load balancer, or use an SSH tunnel.

2. **Bind to localhost when external access is not needed**

   ```json
   "http": {
     "bind": "127.0.0.1:8080"
   }
   ```

3. **Use SSH tunneling for remote access** when TLS termination is not available

### Authentication Security

1. **Create strong passwords** — minimum 8 characters; use a password manager

2. **Use short token TTLs in production** — reduce the blast radius of a leaked token

3. **Revoke tokens immediately** when a user leaves or credentials are compromised (`tosctl auth revoke <username>`)

4. **See [Security Guide](./tosctl-security.md)** for full details on roles, rate limiting, and monitoring

### Key Security

1. **Use HashiCorp Vault for production** — provides audit logging, access control

2. **Non-extractable wallet keys** — store wallet keys as non-extractable to prevent export

3. **Separate access tokens** — use different Vault tokens for different services

### System Security

1. **Run as unprivileged user** — use a dedicated service user

2. **Restrict file permissions**

   ```bash
   chmod 600 /etc/tosctl/config.json
   ```

3. **Monitor logs** — set up log monitoring and alerts for suspicious activity

---

## Troubleshooting

### Debug Mode

Set log level to debug in your config file and restart service:

```json
{
  ...
  "log": {
    ...
    "level": "debug"
    ...
  }
  ...
}
```

Or override temporarily via environment variable:
```bash
RUST_LOG=debug tosctl service --config=tosctl-config.json
```

### Private configuration and credential input

Configuration saves use mode-0600 atomic replacement and reject symlinks and
hardlinks. Run as the owner of the configuration directory. Use a dedicated
mode-0700 directory for file vaults; the library refuses existing shared vault
directories instead of changing their permissions.

For chain-RPC API keys, use `--api-key-prompt` for hidden interactive input,
`--api-key-file` for an owner-private regular file, or `--api-key-fd` for a
protected descriptor/pipe. The literal `--api-key` / `-k` option is retired so
tokens do not appear in process arguments and shell history.
