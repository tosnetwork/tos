# Official TOS Docker image

1. [Dockerfile](#docker)
2. [Kubernetes deployment on-premises](#deploy-on-premises-with-metallb-load-balancer)
3. [Kubernetes deployment on AWS](#deploy-on-aws-cloud-amazon-web-services)
4. [Kubernetes deployment on GCP](#deploy-on-gcp-google-cloud-platform)
5. [Kubernetes deployment on AliCloud](#deploy-on-ali-cloud)
6. [Troubleshooting](#troubleshooting)
## Prerequisites

The TOS node, whether it is validator or fullnode, requires a public IP address.
If your server is within an internal network or kubernetes you have to make sure that the required ports are available from the outside.

Also pay attention to standard full-node hardware requirements for TOS fullnodes and validators. Pods and StatefulSets in this guide imply these requirements.

It is recommended to everyone to read Docker chapter first in order to get a better understanding about TOS Docker image and its parameters.

## Docker

### Installation
Release images are published under their release tag and referenced by digest.
Each run of the release image workflow publishes an `image-release` artifact
whose `image-release.json` records the image digest, the release tag, the
source commit and the run that built it, and the image's build provenance is
attested in the registry. Pull the digest from that record:
```
docker pull ghcr.io/tosnetwork/tos@sha256:<digest from image-release.json>
gh attestation verify oci://ghcr.io/tosnetwork/tos@sha256:<digest> --repo tosnetwork/tos
```
There is no `latest` tag: a deployment that follows a moving tag runs whatever
was pushed last, not the release it was reviewed against. In the commands below
`<IMAGE>` stands for `ghcr.io/tosnetwork/tos@sha256:<digest>`.

The Kubernetes manifests in this directory reference the image by digest too.
In the repository they carry an all-zero placeholder digest, which cannot be
pulled, until a release pins them: use the manifests from the release's
`image-release` artifact, or pin a checkout yourself with
`scripts/pin-image-digest.py --record image-release.json docker/tos-*.yaml`,
which also records the release tag, source commit and build run above the
image line.

### Configuration
TOS validator-engine supports number of command line parameters,
these parameters can be handed over to the container via environment variables.
Below is the list of supported arguments and their default values:

| Argument          | Description                                                                                                                                                                               | Mandatory? |                      Default value                      |
|:------------------|:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:----------:|:-------------------------------------------------------:|
| PUBLIC_IP         | This will be a public IP address of your TOS node. Normally it is the same IP address as your server's external IP. This also can be your proxy server or load balancer IP address.       |    yes     |                                                         |
| GLOBAL_CONFIG_URL | TOS global configuration file. Mainnet - https://tos.network/global-config.json, Testnet - https://tos.network/testnet-global.config.json                                                         |     no     | https://tos.network/global-config.json |
| SNAPSHOT_IMPORT   | Set to 1 to import a database snapshot into a new node. Import is off unless set; see [Database snapshots](#database-snapshots).                                                  |     no     |                                                         |
| DUMP_URL          | https:// URL of the snapshot archive (.tar.lz). Requires SNAPSHOT_IMPORT, DUMP_SHA256 and DUMP_ZEROSTATE_ROOT_HASH; the container refuses to start otherwise.                       |     no     |                                                         |
| DUMP_SHA256       | SHA-256 of the snapshot archive. It is the only thing that authenticates the archive, and only if you obtained it independently of the snapshot download. A checksum downloaded from the same place as the archive does not authenticate it. |     no     |                                                         |
| DUMP_ZEROSTATE_ROOT_HASH | `validator.zero_state.root_hash` of the network the snapshot belongs to; must match the node's global config. This is a consistency check, not authentication of either value. |     no     |                                                         |
| SNAPSHOT_STAGING_DIR | Directory, outside the database directory, where the archive is downloaded and unpacked before it is moved into place.                                                         |     no     |             /var/tos-work/snapshot-staging              |
| VALIDATOR_PORT    | UDP port that must be available from the outside. Used for communication with other nodes.                                                                                                |     no     |                          30001                          |
| CONSOLE_PORT      | This TCP port is used to access validator's console. Not necessarily to be opened for external access.                                                                                    |     no     |                          30002                          |
| LITE_PORT         | Lite-server's TCP port. Used by lite-client.                                                                                                                                              |     no     |                          30003                          |
| LITESERVER        | Any non-empty value starts a lite-server; leave it unset for none. Refused together with the validator role.                                                                              |     no     |                         unset                           |
| VALIDATOR_ID      | Validator role: the staking account's 256-bit id (the wallet or pool that sends the stake), 64 hex digits or `-1:<64 hex digits>`. Requires PQ_CONSENSUS_KEY_FILE. See [Run a validator](#run-a-validator).                    |     no     |                                                         |
| PQ_CONSENSUS_KEY_FILE | Validator role: absolute path, inside the container, of the mounted 32-byte consensus seed. Requires VALIDATOR_ID.                                                                   |     no     |                                                         |
| STATE_TTL         | Node's state will be gc'd after this time (in seconds).                                                                                                                                   |     no     |                          86400                          |
| ARCHIVE_TTL       | Node's archived blocks will be deleted after this time (in seconds).                                                                                                                      |     no     |                          86400                          |
| THREADS           | Number of threads used by validator-engine.                                                                                                                                               |     no     |                            8                            |
| VERBOSITY         | Verbosity level.                                                                                                                                                                          |     no     |                            3                            |
| CUSTOM_ARG        | validator-engine might have some undocumented arguments. This is reserved for the test purposes.<br/>For example you can pass **--logname /var/tos-work/log** in order to have log files. |     no     |                                                         |

### Run the node - the quick way
The below command runs docker container with a TOS node, that will start synchronization process.

Notice **--network host** option, means that the Docker container will use the network namespace of the host machine.
In this case there is no need to map ports between the host and the container. The container will use the same IP address and ports as the host.
This approach simplifies networking configuration for the container, and usually is used on the dedicated server with assigned public IP.

Keep in mind that this option can also introduce security concerns because the container has access to the host's network interfaces directly, which might not be desirable in a multi-tenant environment.

Check your firewall configuration and make sure that at least the UDP port VALIDATOR_PORT (default 30001) is publicly available.
Find out your PUBLIC_IP:
```
curl -4 ifconfig.me
```
and replace it in the command below:
```
docker run -d --name tos-node -v /data/db:/var/tos-work/db \
-e "PUBLIC_IP=<PUBLIC_IP>" \
-e "LITESERVER=true" \
--network host \
-it <IMAGE>
```
If you don't need Lite-server, then remove -e "LITESERVER=true".

### Run the node - isolated way
In production environments it is recommended to use **Port mapping** feature of Docker's default bridge network.
When you use port mapping, Docker allocates a specific port on the host to forward traffic to a port inside the container.
This is ideal for running multiple containers with isolated networks on the same host.
```
docker run -d --name tos-node -v /data/db:/var/tos-work/db \
-e "PUBLIC_IP=<PUBLIC_IP>" \
-e "VALIDATOR_PORT=443" \
-e "CONSOLE_PORT=88" \
-e "LITE_PORT=443" \
-e "LITESERVER=true" \
-p 443:443/udp \
-p 88:88/tcp \
-p 443:443/tcp \
-it <IMAGE>
```
Adjust ports per your need.
Check your firewall configuration and make sure that customized ports (443/udp, 88/tcp and 443/tcp in this example) are publicly available.

### Run a validator
The image runs a full node unless the validator role is requested. The role
needs two things the image cannot provide: the staking account the
validator is registered as (the wallet or pool that sends its stake), and
its post-quantum consensus key.

Generate the key once, on the validator host, with the `tos-pq-consensus-key`
tool shipped in the image and in the release archives. It refuses to
overwrite a key and prints the key id and public key, never the seed. Run it
as the user the node container runs as (root, unless you start the container
with `-u`), because the node only loads a key owned by its own user:
```
install -d -m 700 /data/keys
docker run --rm -v /data/keys:/keys --entrypoint tos-pq-consensus-key \
  <IMAGE> generate /keys/pq-consensus.seed
```
Mount the key read-only and name it together with the staking account id:
```
docker run -d --name tos-validator -v /data/db:/var/tos-work/db \
-v /data/keys/pq-consensus.seed:/var/tos-work/keys/pq-consensus.seed:ro \
-e "PUBLIC_IP=<PUBLIC_IP>" \
-e "VALIDATOR_ID=<64 hex digits of the staking account id>" \
-e "PQ_CONSENSUS_KEY_FILE=/var/tos-work/keys/pq-consensus.seed" \
-p 30001:30001/udp \
-it <IMAGE>
```
On every start the entrypoint checks the key with the rules the node applies
when it loads it, and stops with exit status 4 before anything else happens if
one fails:
- the path is absolute and not a symbolic link;
- it is a regular file of exactly 32 bytes;
- it is owned by the user the node runs as;
- it has no group or other permission bits (`chmod 600`);
- its directory is not group- or world-writable.

On the first start it then records the binding as
`extraconfig.pq_consensus {validator_id, consensus_key_file}` in
`/var/tos-work/db/config.json` with `tos-pq-consensus-key bind-node`, the same
command an operator uses outside the container. It holds the node's
configuration lock while it edits, writes through the node's own configuration
schema, refuses content that schema would drop or an interrupted node write
(`config.json.tmp`), and flushes the file to disk. The binding is never
rewritten from the environment afterwards: if `config.json` already names
another validator or key file, the container refuses to start; changing the
identity a node signs for is a deliberate
`tos-pq-consensus-key bind-node --replace` by the operator, with the node
stopped. Only the binding goes through `bind-node`: on a first start the
entrypoint still adds the console control entry (and, on a lite server, the
lite server entry) to `config.json` itself, before the binding is written.

A validator serves no public queries. The role is refused together with
`LITESERVER`, with lite servers already configured in `config.json` (a node
that ran as a lite server cannot be turned into a validator by setting the
variables), and with any `--json-rpc-address` in `CUSTOM_ARG` that is not a
literal loopback address (`127.x.y.z:port` or `[::1]:port`; host names are
refused because the node resolves them). Once `config.json` binds a
validator, the same rules apply on every start even if the variables are
removed. When `config.json` is missing, the `config.json.tmp` the node would
recover in its place is checked instead. Keep the console port (CONSOLE_PORT)
unpublished; wallets and explorers use separate RPC nodes.

For every role, `CUSTOM_ARG` may not move the database or its configuration:
`-D`/`--db` and `-c`/`--local-config` are refused, because the entrypoint
checks the configuration in `/var/tos-work/db`. `CUSTOM_ARG` is read the way
the node reads its command line, with the node's own option table: an option
that takes a value takes the next word even when it starts with `-`
(`--logname -v --db /x` sets the database), short options may be bundled
(`-dD/x` sets it; `-vD` is verbosity "D"), and nothing after `--` is an
option. An unknown option, a value given to a flag, or a missing value is
refused, as the node would refuse it. `STATE_TTL`, `ARCHIVE_TTL`, `THREADS`,
`VERBOSITY` and the port settings must be decimal numbers.

Back the seed up offline and encrypted, never on the host.

### Database snapshots
A new non-validating full node can start from a database snapshot instead of synchronizing from
scratch. The snapshot replaces chain state the node would otherwise check for
itself, so the container imports one only when the operator asks for it and
names its content.

**This is the weakest of the three snapshot lanes** described in
[node-data sync](../doc/node-data-sync.md#lanes). The archive is authenticated
only by the `DUMP_SHA256` digest you configure: there is no publisher key, no
signed manifest, no check of the engine build, cell-storage mode or fork policy,
and no native reopen of the imported database before the node starts. The
project's snapshot publisher (`tosctl node dump`) does not produce these
archives, and its signed catalog cannot be imported here. On an operator host,
start a new node from that catalog with `tosctl node sync bootstrap`, which keeps
the full signed-manifest verification; use this importer only for an archive
produced elsewhere whose digest you hold independently. The container asks for
the import with:

```
-e "SNAPSHOT_IMPORT=1" \
-e "DUMP_URL=https://<snapshot host>/<archive>.tar.lz" \
-e "DUMP_SHA256=<SHA-256 of the archive>" \
-e "DUMP_ZEROSTATE_ROOT_HASH=<validator.zero_state.root_hash of the network>" \
-v /data/snapshot-staging:/var/tos-work/snapshot-staging \
```

**This importer is not a validator recovery path.** It refuses a requested
validator role (`VALIDATOR_ID` or `PQ_CONSENSUS_KEY_FILE`), any existing
`extraconfig.pq_consensus` binding (including scheduled keys), or nonempty
`validators` registrations. Removing the binding and adding it back after
import is not a safe workaround: the donor's chain state cannot recover the
target's own votes or destroyed-session records. Refusal does not depend on
key expiry or snapshot age. The startup catch-up threshold is not a signing
safety fence.

For an existing validator, use the [same-node restore procedure](../doc/node-data-sync.md#restore-and-recover)
with its original, intact signing state. If that state is lost, keep the old
signer stopped and retire its affected signing identity before provisioning a
fresh one for a later validator set. Never restore an old vote-journal backup
or copy a donor's `consensus/` or `catchains/` directory. There is no automatic
cross-host exclusion: a key must have exactly one signing process, and an old
host must be stopped and prevented from restarting before a replacement is
enabled. A database lock only excludes another process using that database.

`DUMP_SHA256` is the trust anchor. It authenticates the archive only if you
obtained it independently of the snapshot download, for example from a
release announcement you verified, rather than from the server, page or
mirror that serves the archive. HTTPS only proves which server answered, and a
checksum served next to the archive proves nothing more.

`DUMP_ZEROSTATE_ROOT_HASH` must equal the zero state in the node's global
config. That is a consistency check between two of your own settings: it stops
a digest meant for one network from being used on a node configured for
another. It does not authenticate the global config; the node trusts that
config as configured.

**Prerequisite: the import must be the database's only writer.** Stop the
validator and any other importer before the import, and make sure no other
container mounts the database volume read-write until it ends; in Kubernetes,
run one replica per volume. The script checks the database again immediately
before installing, which detects a write that happened while the archive was
staged and refuses. That check does not make the installation atomic against
a writer that is still running, and nothing recovers an installation
interrupted by a crash: start again from a new database.

The import script (`docker/import-snapshot.sh`) then:

- refuses to start when `DUMP_URL` is set without `SNAPSHOT_IMPORT=1`, or when
  the digest or the network binding is missing or does not match;
- holds the node's configuration lock (`config.json.lock`, the record lock
  `validator-engine` holds while it runs and `bind-node` holds while it edits)
  from before it reads the database until it exits, and refuses if another
  process holds it. A node started during the import refuses to start. The
  lock catches a node that was not stopped; it does not replace stopping it.
  The lock file is created if missing and left in place. It also refuses if
  any RocksDB `LOCK` file under the database is held (RocksDB takes the same
  kind of lock on every database it opens). `flock` is a different lock that
  the node neither takes nor sees; holding the files with it excludes nothing.
  After taking the lock the script checks in `/proc` that it holds it; this
  needs Linux 4.1 or newer and a readable `/proc`, else the import is refused.
  In the container the import runs before the entrypoint initializes or starts
  the node, once, so the lock is a second line of defence there;
- imports only into a new database: before downloading, and again immediately
  before installing, the database directory may hold nothing but the node's
  `config.json`, `keyring/` and `tos-global.config`, the empty
  configuration lock `config.json.lock`, the empty error log
  `validator-engine` creates when it initializes a database (`error/` holding
  only an empty `files/` and an empty `log.txt`), and an empty `lost+found`.
  Any other content, even with names the snapshot does not use, is refused.
  `init.sh` runs the import before `validator-engine` initializes the
  database, so on a first start the database holds only the global config;
- checks that neither the environment nor the target configuration enables
  signing, both before download and immediately before installation; malformed
  configuration is refused, not treated as a full node;
- downloads into `SNAPSHOT_STAGING_DIR`, which must be outside the database
  directory (mount it on the same filesystem as the database so the final step
  is a rename), and checks the SHA-256 before anything is unpacked;
- accepts only regular files and directories with relative names, never `..`,
  and never a top-level name the database already reserves (`config.json`,
  `config.json.lock`, `keyring`, `tos-global.config`, `error`, `lost+found`,
  `config.json.tmp`, `consensus`, `catchains`,
  the import markers), however
  the name is spelled (`././keyring`, `.//keyring` and `keyring/` are all
  `keyring`);
- checks the unpacked tree itself again before installing it: its real
  top-level names, and nothing but regular, singly linked files and
  directories anywhere in it;
- moves the verified entries into place, and only then writes the
  `.snapshot-imported` marker.

Any refusal or failure stops the container before the node starts. A refusal
during validation, which covers everything up to and including the final
check of the database immediately before installation, leaves the database as
it was. A failure during installation itself (moving the checked entries into
place) can leave it partially installed and without the `.snapshot-imported`
marker; the next start then refuses it as not new. For a non-validating full
node only, delete the database
directory's contents except `config.json`, `config.json.lock`, `keyring/` and
`tos-global.config`,
or start from a new database, before trying again. A database imported by an
earlier image without verification (it carries a `dump_downloaded` marker) is
refused; start from an empty database.

### Verify if TOS node is operating correctly
After executing above command check the log files:

```docker logs tos-node```

This is totally fine if in the log output for some time (up to 15 minutes) you see messages like:

```log
failed to download proof link: [Error : 651 : no nodes]
```

After some time you should be able to see multiple messages similar to these below:
```log
failed to download key blocks: [Error : 652 : adnl query timeout]
last key block is [ w=-1 s=9223372036854775808 seq=34879845 rcEsfLF3E80PqQPWesW+rlOY2EpXd5UDrW32SzRWgus= C1Hs+q2Vew+WxbGL6PU1P6R2iYUJVJs4032CTS/DQzI= ]
getnextkey: [Error : 651 : not inited]
downloading state (-1,8000000000000000,38585739):9E86E166AE7E24BAA22762766381440C625F47E2B11D72967BB58CE8C90F7EBA:5BFFF759380097DF178325A7151E9C0571C4E452A621441A03A0CECAED970F57: total=1442840576 (71MB/s)downloading state (-1,8000000000000000,38585739):9E86E166AE7E24BAA22762766381440C625F47E2B11D72967BB58CE8C90F7EBA:5BFFF759380097DF178325A7151E9C0571C4E452A621441A03A0CECAED970F57: total=1442840576 (71MB/s)
finished downloading state (-1,8000000000000000,38585739):9E86E166AE7E24BAA22762766381440C625F47E2B11D72967BB58CE8C90F7EBA:5BFFF759380097DF178325A7151E9C0571C4E452A621441A03A0CECAED970F57: total=4520747390
getnextkey: [Error : 651 : not inited]
getnextkey: [Error : 651 : not inited]
```
As you noticed we have mounted docker volume to a local folder **/data/db**.
Go inside this folder on your server and check if its size is growing (```sudo du -h .*```)

Now connect to the running container:
```
docker exec -ti tos-node /bin/bash
```
and try to connect and execute **getconfig** command via validator-engine-console:
```
validator-engine-console -k client -p server.pub -a localhost:$(jq .control[].port <<< cat /var/tos-work/db/config.json) -c getconfig
```
if you see a json output that means that validator-engine is up, now execute **last** command with a lite-client:
```
lite-client -a localhost:$(jq .liteservers[].port <<< cat /var/tos-work/db/config.json) -p liteserver.pub -c last
```
if you see the following output:
```
conn ready
failed query: [Error : 652 : adnl query timeout]
cannot get server version and time (server too old?)
server version is too old (at least 1.1 with capabilities 1 required), some queries are unavailable
fatal error executing command-line queries, skipping the rest
```
it means that the lite-server is up, but the node is not synchronized yet.
Once the node is synchronized, the output of **last** command will be similar to this one:

```
conn ready
server version is 1.1, capabilities 7
server time is 1719306580 (delta 0)
last masterchain block is (-1,8000000000000000,20435927):47A517265B25CE4F2C8B3058D46343C070A4B31C5C37745390CE916C7D1CE1C5:279F9AA88C8146257E6C9B537905238C26E37DC2E627F2B6F1D558CB29A6EC82
server time is 1719306580 (delta 0)
zerostate id set to -1:823F81F306FF02694F935CF5021548E3CE2B86B529812AF6A12148879E95A128:67E20AC184B9E039A62667ACC3F9C00F90F359A76738233379EFA47604980CE8
```
If you can't make it working, refer to the [Troubleshooting](#troubleshooting) section below.
### Use validator-engine-console
```docker exec -ti tos-node /bin/bash```

```validator-engine-console -k client -p server.pub -a 127.0.0.1:$(jq .control[].port <<< cat /var/tos-work/db/config.json)```

### Use lite-client
```docker exec -ti tos-node /bin/bash```

```lite-client -p liteserver.pub -a 127.0.0.1:$(jq .liteservers[].port <<< cat /var/tos-work/db/config.json)```

If you use lite-client outside the Docker container, copy the **liteserver.pub** from the container:

```docker cp tos-node:/var/tos-work/db/liteserver.pub /your/path```

```lite-client -p /your/path/liteserver.pub -a <PUBLIC_IP>:<LITE_PORT>```

### Stop TOS docker container
```
docker stop tos-node
```

### Database lock
The node holds `/var/tos-work/db/config.json.lock` while it runs. A second
container started on the same database volume exits with status 2 and names
the lock. Stop the running container before starting a replacement, and before
running any tool that edits `config.json`.

### Validator operations
The full procedure for a post-quantum validator (staking account, elections,
configuration votes) is in
[doc/validator-operator-guide.md](../doc/validator-operator-guide.md). Points
specific to the image:

- Retired validator consensus databases under `/var/tos-work/db/consensus/`
  are deleted by default. To keep them, add
  `--disable-validator-consensus-cleanup` to `CUSTOM_ARG`; the database then
  grows without bound.
- The key tools (`tos-pq-consensus-key`, `tos-pq-vote`) run in a one-off
  container with the same volumes and user as the node, for example
  `docker run --rm -v /data/keys:/var/tos-work/keys --entrypoint tos-pq-vote <IMAGE> ...`.
- To rotate the consensus key, stop the container, mount the new key file,
  and run
  `tos-pq-consensus-key bind-node --replace /var/tos-work/db <new key path> <VALIDATOR_ID>`
  in a one-off container with the database volume. Then start the node with
  `PQ_CONSENSUS_KEY_FILE` naming the new key: the entrypoint refuses a
  variable that differs from the binding in `config.json`. Rotation is safe
  only in the interval the guide describes.
- `GLOBAL_CONFIG_URL` must serve a global config whose `validator.init_block`
  is a recent key block; a stale one leaves a new node unable to prove its way
  to the current chain.

## Kubernetes
### Deploy in a quick way (without load balancer)
If the nodes within your kubernetes cluster have external IPs,
make sure that the PUBLIC_IP used for validator-engine matches the node's external IP.
If all Kubernetes nodes are inside DMZ - skip this section.

#### Prepare
If you are using **flannel** network driver you can find node's IP this way:
```yaml
kubectl get nodes
kubectl describe node <NODE_NAME> | grep public-ip
```
for **calico** driver use:
```yaml
kubectl describe node <NODE_NAME> | grep IPv4Address
```
Double check if your Kubernetes node's external IP coincides with the host's IP address:
```
kubectl run --image=ghcr.io/tosnetwork/tos@sha256:<digest> validator-engine-pod --env="HOST_IP=1.1.1.1" --env="PUBLIC_IP=1.1.1.1"
kubectl exec -it validator-engine-pod -- curl -4 ifconfig.me
kubectl delete pod validator-engine-pod
```
If IPs do not match, refer to the sections where load balancers are used.

Now do the following:
* Add a label to this particular node.
* By this label our pod will know where to be deployed and what storage to use:
```
kubectl label nodes <NODE_NAME> node_type=tos-validator
```
* Replace **<PUBLIC_IP>** (and ports if needed) in file [tos-node-port.yaml](tos-node-port.yaml).
* Replace **<LOCAL_STORAGE_PATH>** with a real path on host for Persistent Volume.
* If you change the ports, make sure you specify appropriate env vars in Pod section.
* If you want to use dynamic storage provisioning via volumeClaimTemplates, feel free to create own StorageClass.

#### Install
```yaml
kubectl apply -f tos-node-port.yaml
```

this deployment uses host's network stack (**hostNetwork: true**) option and service of **NodePort** type.
Actually you can also use service of type **LoadBalancer**.
This way the service will get public IP assigned to the endpoints.

#### Verify installation
See if service endpoints were correctly created:

```yaml
kubectl get endpoints

NAME                   ENDPOINTS
validator-engine-srv   <PUBLIC_IP>:30002,<PUBLIC_IP>:30001,<PUBLIC_IP>:30003
```
Check the logs for the deployment status:
```yaml
kubectl logs validator-engine-pod
```
or go inside the pod and check if blockchain size is growing:
```yaml
kubectl exec --stdin --tty validator-engine-pod -- /bin/bash
du -h .
```
### Deploy on-premises with metalLB load balancer

Often Kubernetes cluster is located in DMZ, is behind corporate firewall and access is controlled via proxy configuration.
In this case we can't use  host's network stack (**hostNetwork: true**) within a Pod and must manually proxy the access to the pod.

A **LoadBalancer** service type automatically provisions an external load balancer (such as those provided by cloud providers like AWS, GCP, Azure) and assigns a public IP address to your service. In a non-cloud environment or in a DMZ setup, you need to manually configure the load balancer.

If you are running your Kubernetes cluster on-premises or in an environment where an external load balancer is not automatically provided, you can use a load balancer implementation like MetalLB.

#### Prepare
Select the node where persistent storage will be located for TOS validator.
* Add a label to this particular node. By this label our pod will know where to be deployed:
```
kubectl label nodes <NODE_NAME> node_type=tos-validator
```
* Replace **<PUBLIC_IP>** (and ports if needed) in file [tos-metal-lb.yaml](tos-metal-lb.yaml).
* Replace **<LOCAL_STORAGE_PATH>** with a real path on host for Persistent Volume.
* If you change the ports, make sure you specify appropriate env vars in Pod section.
* If you want to use dynamic storage provisioning via volumeClaimTemplates, feel free to create own StorageClass.

* Install MetalLB
```yaml
kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.14.5/config/manifests/metallb-native.yaml
```

* Configure MetalLB
Create a configuration map to define the IP address range that MetalLB can use for external load balancer services.
```yaml
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: first-pool
  namespace: metallb-system
spec:
  addresses:
    - 10.244.1.0/24 <-- your CIDR address
```
apply configuration
```yaml
kubectl apply -f metallb-config.yaml
```
#### Install

```yaml
kubectl apply -f tos-metal-lb.yaml
```
We do not use Pod Node Affinity here, since the Pod will remember the host with local storage it was bound to.

#### Verify installation
Assume your network CIDR (**--pod-network-cidr**) within cluster is 10.244.1.0/24, then you can compare the output with the one below:
```yaml
kubectl get service

NAME                   TYPE           CLUSTER-IP       EXTERNAL-IP   PORT(S)                                           AGE
kubernetes             ClusterIP      <NOT_IMPORTANT>  <none>        443/TCP                                           28h
validator-engine-srv   LoadBalancer   <NOT_IMPORTANT>  10.244.1.1    30001:30001/UDP,30002:30002/TCP,30003:30003/TCP   60m
```
you can see that endpoints are pointing to metal-LB subnet:
```
kubectl get endpoints

NAME                   ENDPOINTS
kubernetes             <IP>:6443
validator-engine-srv   10.244.1.10:30002,10.244.1.10:30001,10.244.1.10:30003
```
and metal-LB itself operates with the right endpoint:
```
kubectl describe service metallb-webhook-service -n metallb-system

Name:              metallb-webhook-service
Namespace:         metallb-system
Selector:          component=controller
Type:              ClusterIP
IP:                <NOT_IMPORTANT_IP>
IPs:               <NOT_IMPORTANT_IP>
Port:              <unset>  443/TCP
TargetPort:        9443/TCP
Endpoints:         10.244.2.3:9443  <-- CIDR
```

Use the commands from the previous chapter to see if node operates properly.

### Deploy on AWS cloud (Amazon Web Services)

#### Prepare
* AWS EKS is configured with worker nodes with selected add-ons:
  * CoreDNS - Enable service discovery within your cluster.
  * kube-proxy - Enable service networking within your cluster.
  * Amazon VPC CNI - Enable pod networking within your cluster.
* Allocate Elastic IP.
* Replace **<PUBLIC_IP>** with the newly created Elastic IP in [tos-aws.yaml](tos-aws.yaml)
* Replace **<ELASTIC_IP_ID>** with Elastic IP allocation ID (see in AWS console).
* Adjust StorageClass name. Make sure you are providing fast storage.

#### Install

```kubectl apply -f tos-aws.yaml```

#### Verify installation
Use instructions from the previous sections.

### Deploy on GCP (Google Cloud Platform)

#### Prepare
* Kubernetes cluster of type Standard (not Autopilot).
* Premium static IP address.
* Adjust firewall rules and security groups to allow ports 30001/udp, 30002/tcp and 30003/tcp (default ones).
* Replace **<PUBLIC_IP>** (and ports if needed) in file [tos-gcp.yaml](tos-gcp.yaml).
* Adjust StorageClass name. Make sure you are providing fast storage.

* Load Balancer will be created automatically according to Kubernetes service in yaml file.

#### Install
```kubectl apply -f tos-gcp.yaml```

#### Verify installation
Use instructions from the previous sections.

### Deploy on Ali Cloud

#### Prepare
* AliCloud kubernetes cluster.
* Elastic IP.
* Replace **<ELASTIC_IP_ID>** with Elastic IP allocation ID (see in AliCloud console).
* Replace **<PUBLIC_IP>** (and ports if needed) in file [tos-ali.yaml](tos-ali.yaml) with the elastic IP attached to your CLB.
* Adjust StorageClass name. Make sure you are providing fast storage.

#### Install
```kubectl apply -f tos-ali.yaml```

As a result CLB (classic internal Load Balancer) will be created automatically with assigned external IP.

#### Verify installation
Use instructions from the previous sections.

## Troubleshooting
## Docker
### TOS node cannot synchronize, constantly see messages [Error : 651 : no nodes] in the log

Start the new container without starting validator-engine:

```
docker run -it -v /data/db:/var/tos-work/db \
-e "HOST_IP=<PUBLIC_IP>" \
-e "PUBLIC_IP=<PUBLIC_IP>" \
-e "LITESERVER=true" \
-p 30001:30001/udp \
-p 30002:30002/tcp \
-p 30003:30003/tcp \
--entrypoint /bin/bash \
<IMAGE>
```
identify your PUBLIC_IP:
```
curl -4 ifconfig.me
```
compare if resulted IP coincides with your <PUBLIC_IP>.
If it doesn't, exit container and launch it with the correct public IP.
Then open UDP port (inside the container) you plan to allocate for TOS node using netcat utility:
```
nc -ul 30001
```
and from any **other** linux machine check if you can reach this UDP port by sending a test message to that port:
```
echo "test" | nc -u <PUBLIC_IP> 30001
```
as a result inside the container you have to receive the "test" message.

If you don't get the message inside the docker container, that means that either your firewall, LoadBalancer, NAT or proxy is blocking it.
Ask your system administrator for assistance.

In the same way you can check if TCP port is available:

Execute inside the container ```nc -l 30003``` and test connection from another server
```nc -vz <PUBLIC_IP> 30003```

### Can't connect to lite-server
* check if lite-server was enabled on start by passing **"LITESERVER=true"** argument;
* check if TCP port (LITE_PORT) is available from the outside. From any other linux machine execute:
 ```
nc -vz <PUBLIC_IP> <LITE_PORT>
```
### How to see what traffic is generated inside the TOS docker container?
There is available a traffic monitoring utility inside the container, just execute:
```
iptraf-ng
```
Other tools like **tcpdump**, **nc**, **wget**, **curl**, **ifconfig**, **pv**, **plzip**, **jq** and **netstat** are also available.

### How to build TOS docker image from sources?
```
git clone --recursive https://github.com/tosnetwork/tos.git
cd tos
docker build .
```

## Kubernetes
### AWS
#### After installing AWS LB, load balancer is still not available (pending):
```
kubectl get deployment -n kube-system aws-load-balancer-controller
```
Solution:

Try to install AWS LoadBalancer using ```Helm``` way.

---

#### After installing AWS LB and running tos node, service shows error:

```k describe service validator-engine-srv```

```log
Failed build model due to unable to resolve at least one subnet (0 match VPC and tags: [kubernetes.io/role/elb])
```
Solution:

You haven't labeled the AWS subnets with the correct resource tags.

* Public Subnets should be resource tagged with: kubernetes.io/role/elb: 1
* Private Subnets should be tagged with: kubernetes.io/role/internal-elb: 1
* Both private and public subnets should be tagged with: kubernetes.io/cluster/${your-cluster-name}: owned
* or if the subnets are also used by non-EKS resources kubernetes.io/cluster/${your-cluster-name}: shared

So create tags for at least one subnet:
```
kubernetes.io/role/elb: 1
kubernetes.io/cluster/<YOUR_CLUSTER_NAME>: owner
```
---
#### AWS Load Balancer works, but I still see ```[no nodes]``` in validator's log
It is required to add the security group for the EC2 instances to the load balancer along with the default security group.
It's a misleading that the default security group has "everything open."

Add security group (default name is usually something like 'launch-wizard-1').
And make sure you allow the ports you specified or default ports 30001/udp, 30002/tcp and 30003/tcp.

You can also set inbound and outbound rules of new security group to allow ALL ports and for ALL protocols and for source CIDR 0.0.0.0/0 for testing purposes.

---

#### Pending PersistentVolumeClaim ```Waiting for a volume to be created either by the external provisioner 'ebs.csi.aws.com' or manually by the system administrator.```

Solution:

Configure Amazon EBS CSI driver for working PersistentVolumes in EKS.

1. Enable IAM OIDC provider
```
eksctl utils associate-iam-oidc-provider --region=us-west-2 --cluster=k8s-my --approve
```

2. Create Amazon EBS CSI driver IAM role
```
eksctl create iamserviceaccount \
--region us-west-2 \
--name ebs-csi-controller-sa \
--namespace kube-system \
--cluster k8s-my \
--attach-policy-arn arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy \
--approve \
--role-only \
--role-name AmazonEKS_EBS_CSI_DriverRole
```

3. Add the Amazon EBS CSI add-on
```yaml
eksctl create addon --name aws-ebs-csi-driver --cluster k8s-my --service-account-role-arn arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/AmazonEKS_EBS_CSI_DriverRole --force
```
### Google Cloud
#### Load Balancer cannot obtain external IP (pending)

```
kubectl describe service validator-engine-srv

Events:
Type     Reason                                 Age                  From                Message
  ----     ------                                 ----                 ----                -------
Warning  LoadBalancerMixedProtocolNotSupported  7m8s                 g-cloudprovider     LoadBalancers with multiple protocols are not supported.
Normal   EnsuringLoadBalancer                   113s (x7 over 7m8s)  service-controller  Ensuring load balancer
Warning  SyncLoadBalancerFailed                 113s (x7 over 7m8s)  service-controller  Error syncing load balancer: failed to ensure load balancer: mixed protocol is not supported for LoadBalancer
```
Solution:

Create static IP address of type Premium in GCP console and use it as a value for field ```loadBalancerIP``` in Kubernetes service.

### Ali Cloud

#### Validator logs always show
```
Client got error [PosixError : Connection reset by peer : 104 : Error on [fd:45]]
[!NetworkManager][&ADNL_WARNING]  [networkmanager]: received too small proxy packet of size 21
```
Solution:

The node is sychnronizing, but very slow though.
Try to use Network Load Balancer (NLB) instead of default CLB.

