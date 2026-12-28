// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The three commands against the real wallet and pool code on the real
//! executor. Only the proof verifier and the RPC endpoint are stand-ins.
#![allow(clippy::await_holding_lock, reason = "the guard keeps forks apart from file locks")]

use super::super::{utils::test_vault::process_test_guard, wallet_self_pay_cmd::enroll_fixture};
use super::*;
use chain_block::{
    Account, BuilderData, ConfigParamEnum, CurrencyCollection, HashUpdate, IBitstring, OutAction,
    OutActions, Serializable, Transaction,
};
use contracts::{
    nominator::NominatorWrapperImpl,
    owner_orders::{PoolRecord, WALLET_SEND_MODE},
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    os::unix::fs::PermissionsExt,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicI64, Ordering},
    },
};
use tos_sandbox::{Blockchain, MessageBuilder};

const TOS: u64 = 1_000_000_000;
const GLOBAL_ID: i32 = 42;
const NAMESPACE: [u8; 32] = [0x42; 32];
const START: u32 = 1_800_000_000;
const OPERATOR: [u8; 32] = [0x0a; 32];
const NEW_OPERATOR: [u8; 32] = [0x0b; 32];

fn account(workchain: i32, id: [u8; 32]) -> MsgAddressInt {
    MsgAddressInt::with_params(workchain, id).unwrap()
}

struct Stored {
    lt: u64,
    hash: [u8; 32],
    cell: Cell,
}

/// The chain behind the stand-ins: real executions, with the links between transactions
/// that a block producer adds.
struct World {
    chain: Blockchain,
    history: BTreeMap<String, Vec<Stored>>,
    seqno: u32,
    /// An active account that accepts payments.
    friend: MsgAddressInt,
    home: PathBuf,
    clock: Arc<AtomicI64>,
    /// Drop what the endpoint receives.
    lose_broadcasts: bool,
    broadcasts: Vec<Vec<u8>>,
    /// Accounts whose transactions the endpoint does not serve.
    hidden: HashSet<String>,
    /// How much older the wallet's shard block is than the masterchain block.
    shard_age: u32,
    zerostate: ([u8; 32], [u8; 32]),
}

fn config_cell(chain: &Blockchain, index: u32) -> Cell {
    let key = SliceData::load_builder(index.write_to_new_cell().unwrap()).unwrap();
    let slot = chain.config_params().config_params.get(key).unwrap().unwrap();
    slot.reference(0).unwrap()
}

fn policy(namespace: [u8; 32]) -> Cell {
    let mut policy = BuilderData::new();
    policy.append_u8(0xa1).unwrap();
    policy.append_raw(&namespace, 256).unwrap();
    policy.append_u64(0).unwrap();
    policy.append_u16(0).unwrap();
    policy.append_bit_zero().unwrap();
    let spec =
        hex::decode("5e4380aedc95f8cb72de55f7506de0269b47c03ad1d1ed0e5184c332544262c0").unwrap();
    policy.append_raw(&spec, 256).unwrap();
    policy.into_cell().unwrap()
}

impl World {
    fn new(home: &Path) -> Self {
        let mut chain = Blockchain::with_global_version_and_base_workchain(17).unwrap();
        chain.set_now(START);
        let mut config = chain.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParamAny(48, policy(NAMESPACE))).unwrap();
        config.set_config(ConfigParamEnum::ConfigParam19(GLOBAL_ID as u32)).unwrap();
        let mut prices = config.gas_prices(false).unwrap();
        prices.gas_credit = 32_000;
        config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
        config
            .set_config(ConfigParamEnum::ConfigParam31(chain_block::ConfigParam31::default()))
            .unwrap();
        chain.set_config(config).unwrap();
        let friend = chain.treasury("friend", 0).unwrap().address().clone();
        Self {
            chain,
            history: BTreeMap::new(),
            seqno: 100,
            friend,
            home: home.to_owned(),
            clock: Arc::new(AtomicI64::new(i64::from(START))),
            lose_broadcasts: false,
            broadcasts: Vec::new(),
            hidden: HashSet::new(),
            zerostate: ([0x11; 32], [0x22; 32]),
            shard_age: 0,
        }
    }

    fn balance(&self, address: &MsgAddressInt) -> u128 {
        self.chain.get_account(address).map_or(0, |a| a.balance().unwrap().coins.as_u128())
    }

    /// Run a message and everything it causes. An external message that the wallet does
    /// not accept leaves no trace, as on the chain.
    fn deliver(&mut self, message: Message) -> bool {
        let mut queue = VecDeque::from([message]);
        let mut accepted = false;
        while let Some(message) = queue.pop_front() {
            let address = message.dst().unwrap();
            let before = self.chain.get_account(&address).cloned().unwrap_or_default();
            let Ok((_, mut transaction, out)) = self.chain.execute_one(message) else { continue };
            accepted = true;
            let after = self.chain.get_account(&address).unwrap();
            transaction
                .write_state_update(&HashUpdate::with_hashes(
                    before.serialize().unwrap().repr_hash(),
                    after.serialize().unwrap().repr_hash(),
                ))
                .unwrap();
            let past = self.history.entry(address.to_string()).or_default();
            if let Some(last) = past.last() {
                transaction.set_prev_trans_hash(last.hash.into());
                transaction.set_prev_trans_lt(last.lt);
            }
            let cell = transaction.serialize().unwrap();
            let hash = *cell.repr_hash().as_array();
            past.push(Stored { lt: transaction.logical_time(), hash, cell });
            queue.extend(out.into_iter().filter(|message| message.is_internal()));
        }
        accepted
    }

    fn fund(&mut self, to: &MsgAddressInt, value: u64) {
        let funder = self.friend.clone();
        assert!(self.deliver(MessageBuilder::internal(&funder, to, value).bounce(false).build()));
    }

    /// A later block, with the machines' clocks moving along.
    fn advance(&mut self, seconds: u32) {
        self.chain.set_now(self.chain.now() + seconds);
        self.clock.fetch_add(i64::from(seconds), Ordering::SeqCst);
        self.publish();
    }

    /// Make the present state the newest proven block.
    fn publish(&mut self) {
        self.seqno += 1;
        let mut accounts = serde_json::Map::new();
        for (address, past) in &self.history {
            let last = past.last().unwrap();
            let state = self.chain.get_account(&address.parse().unwrap()).unwrap();
            if !matches!(
                state.status(),
                AccountStatus::AccStateActive | AccountStatus::AccStateUninit
            ) {
                continue;
            }
            let root = state.serialize().unwrap();
            let hash = |cell: Option<Cell>| {
                cell.map_or(String::new(), |cell| hex::encode(cell.repr_hash().as_array()))
            };
            accounts.insert(
                address.clone(),
                serde_json::json!({
                    "active": state.status() == AccountStatus::AccStateActive,
                    "state_hash": hash(Some(root.clone())),
                    "state_boc": STANDARD.encode(write_boc(&root).unwrap()),
                    "balance": state.balance().unwrap().coins.as_u128().to_string(),
                    "code_hash": hash(state.get_code()),
                    "data_hash": hash(state.get_data()),
                    "last_trans_lt": last.lt,
                    "last_trans_hash": hex::encode(last.hash),
                }),
            );
        }
        let config: serde_json::Map<_, _> = CONFIG_PARAMS_WITH_POLICY
            .iter()
            .filter(|index| self.chain.config_params().config_present(**index).unwrap())
            .map(|index| {
                let cell = config_cell(&self.chain, *index);
                let value = serde_json::json!({
                    "index": index,
                    "cell_hash": hash_text(&cell),
                    "boc": STANDARD.encode(write_boc(&cell).unwrap()),
                });
                (index.to_string(), value)
            })
            .collect();
        let world = serde_json::json!({
            "now": self.clock.load(Ordering::SeqCst),
            "target": {
                "workchain": -1, "shard": "8000000000000000", "seqno": self.seqno,
                "root_hash": format!("{:064x}", self.seqno), "file_hash": "77".repeat(32),
                "gen_utime": self.chain.now(),
            },
            "accounts": accounts,
            "shard_age": self.shard_age,
            "config": config,
        });
        let text = serde_json::to_vec(&world).unwrap();
        std::fs::write(self.home.join(format!("world-{}.json", self.seqno)), &text).unwrap();
        std::fs::write(self.home.join("world.json"), text).unwrap();
    }

    fn answer(&mut self, method: &str, params: &serde_json::Value) -> serde_json::Value {
        let block = |seqno: u32| {
            serde_json::json!({
                "@type": "tos.blockIdExt", "workchain": -1, "shard": "-9223372036854775808",
                "seqno": seqno, "root_hash": STANDARD.encode(self.zerostate.0),
                "file_hash": STANDARD.encode(self.zerostate.1),
            })
        };
        match method {
            "getConfigParam" => {
                assert_eq!(params["config_id"], 19);
                let cell = config_cell(&self.chain, 19);
                serde_json::json!({
                    "config": {"bytes": STANDARD.encode(write_boc(&cell).unwrap())}
                })
            }
            "getMasterchainInfo" => {
                serde_json::json!({"last": block(self.seqno), "init": block(0)})
            }
            "sendBocReturnHash" => {
                let bytes = STANDARD.decode(params["boc"].as_str().unwrap()).unwrap();
                let root = read_single_root_boc(&bytes).unwrap();
                self.broadcasts.push(bytes);
                if !self.lose_broadcasts {
                    self.deliver(Message::construct_from_cell(root.clone()).unwrap());
                    self.publish();
                }
                serde_json::json!({
                    "status": 1, "hash": STANDARD.encode(root.repr_hash().as_array())
                })
            }
            "getTransactions" => {
                let address = params["address"].as_str().unwrap();
                let hash = STANDARD.decode(params["hash"].as_str().unwrap()).unwrap();
                let found = self
                    .history
                    .get(address)
                    .filter(|_| !self.hidden.contains(address))
                    .and_then(|past| past.iter().find(|stored| stored.hash[..] == hash[..]));
                let list: Vec<_> = found
                    .map(|stored| {
                        serde_json::json!({
                            "lt": stored.lt.to_string(), "hash": "unused",
                            "data": STANDARD.encode(write_boc(&stored.cell).unwrap())
                        })
                    })
                    .into_iter()
                    .collect();
                serde_json::json!({"transactions": list})
            }
            other => panic!("unexpected RPC method {other}"),
        }
    }
}

/// Serve the world over loopback HTTP, one request per connection.
async fn serve(world: Arc<Mutex<World>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut bytes = Vec::new();
            let request = loop {
                let mut chunk = [0; 4096];
                let count = socket.read(&mut chunk).await.unwrap_or(0);
                if count == 0 {
                    break None;
                }
                bytes.extend_from_slice(&chunk[..count]);
                let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let headers = String::from_utf8_lossy(&bytes[..at]).to_lowercase();
                let length: usize = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .map_or(0, |value| value.trim().parse().unwrap());
                if bytes.len() >= at + 4 + length {
                    break serde_json::from_slice::<serde_json::Value>(&bytes[at + 4..]).ok();
                }
            };
            let Some(request) = request else { continue };
            let result = world
                .lock()
                .unwrap()
                .answer(request["method"].as_str().unwrap(), &request["params"]);
            let body = serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                .to_string();
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(format!("{head}{body}").as_bytes()).await;
        }
    });
    url
}

/// One owner with an online and an offline machine, and the chain.
struct Setup {
    world: Arc<Mutex<World>>,
    rpc: ClientJsonRpc,
    vault_url: String,
    wallet: MsgAddressInt,
    pool: MsgAddressInt,
    dir: tempfile::TempDir,
    _guard: MutexGuard<'static, ()>,
}

impl Setup {
    async fn new(profile: Profile) -> Self {
        let guard = process_test_guard();
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = |name: &str| dir.path().join(name);
        let vault_url =
            format!("file://{}?master_key={}", path("vault.json").display(), "ab".repeat(32));
        let pools = vec![PoolRecord {
            name: "main".to_owned(),
            initial_operator: account(-1, OPERATOR).to_string(),
        }];
        enroll_fixture(&vault_url, &path("identity.json"), profile, (GLOBAL_ID, NAMESPACE), pools)
            .await
            .unwrap();
        let mut world = World::new(dir.path());
        std::fs::write(
            path("anchor.json"),
            serde_json::to_vec(&serde_json::json!({
                "kind": "zerostate", "workchain": -1, "shard": "8000000000000000", "seqno": 0,
                "root_hash": hex::encode(world.zerostate.0),
                "file_hash": hex::encode(world.zerostate.1),
            }))
            .unwrap(),
        )
        .unwrap();
        for (name, online) in [("online", true), ("offline", false)] {
            let config = OwnerConfig {
                schema: CONFIG_SCHEMA.to_owned(),
                global_id: GLOBAL_ID,
                namespace: hex::encode(NAMESPACE),
                ledger: path(&format!("{name}-ledger.json")),
                proof: ProofSection {
                    executable: Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("tests/fixtures/owner-orders/fake_verifier.py"),
                    anchor_file: path("anchor.json"),
                    timeout_seconds: 60,
                },
                online: online.then(|| OnlineSection {
                    liteserver_config: path("liteserver.json"),
                    live_state_file: path("live.json"),
                    live_max_age_seconds: 600,
                }),
            };
            std::fs::write(path(&format!("{name}.json")), serde_json::to_vec(&config).unwrap())
                .unwrap();
        }
        let files = TrustedFiles {
            quantum_identity: path("identity.json"),
            owner_config: path("offline.json"),
        };
        let trusted = Trusted::load(&files, system_clock()).unwrap();
        let wallet = trusted.wallet.address().clone();
        let deposit = OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: 1 };
        let pool = trusted.wallet.build("address", &deposit).unwrap().destination;
        world.fund(&wallet, 1_000 * TOS);
        let friend = world.friend.clone();
        world.fund(&friend, TOS);
        world.publish();
        let world = Arc::new(Mutex::new(world));
        let url = serve(world.clone()).await;
        let rpc = ClientJsonRpc::connect(url, None).unwrap();
        for name in ["online", "offline"] {
            let files = TrustedFiles {
                quantum_identity: path("identity.json"),
                owner_config: path(&format!("{name}.json")),
            };
            drop(Trusted::load(&files, system_clock()).unwrap().ledger(true).unwrap());
        }
        Self { world, rpc, vault_url, wallet, pool, dir, _guard: guard }
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    fn friend(&self) -> MsgAddressInt {
        self.world().friend.clone()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn files(&self, machine: &str) -> TrustedFiles {
        TrustedFiles {
            quantum_identity: self.path("identity.json"),
            owner_config: self.path(&format!("{machine}.json")),
        }
    }

    fn clock(&self) -> LocalClock {
        let clock = self.world().clock.clone();
        Arc::new(move || clock.load(Ordering::SeqCst))
    }

    fn prepare_cmd(&self, operation: &str, output: &str, order: OrderArgs) -> PrepareCmd {
        PrepareCmd {
            files: self.files("online"),
            operation: operation.to_owned(),
            output: self.path(output),
            valid_for: DEFAULT_VALIDITY_SECONDS,
            rescue: false,
            new_ledger: false,
            order,
        }
    }

    fn sign_cmd(&self, request: &str, output: &str) -> SignCmd {
        SignCmd {
            files: self.files("offline"),
            request: self.path(request),
            output: self.path(output),
            new_ledger: false,
        }
    }

    async fn prepare(&self, operation: &str, order: OrderArgs) -> anyhow::Result<()> {
        prepare(&self.prepare_cmd(operation, operation, order), self.clock()).await
    }

    async fn sign(&self, operation: &str) -> anyhow::Result<()> {
        let output = format!("{operation}.signed");
        sign(&self.sign_cmd(operation, &output), self.clock(), &self.vault_url, |_| Ok(())).await
    }

    /// Sign and expect a refusal: no signed file, and nothing new in the ledger.
    async fn refused(&self, operation: &str) -> String {
        let before = self.records("offline");
        let error = format!("{:#}", self.sign(operation).await.expect_err("it was signed"));
        assert!(!self.path(&format!("{operation}.signed")).exists());
        assert_eq!(self.records("offline"), before);
        error
    }

    fn records(&self, machine: &str) -> usize {
        let text = std::fs::read(self.path(&format!("{machine}-ledger.json"))).unwrap();
        let ledger: serde_json::Value = serde_json::from_slice(&text).unwrap();
        ledger["records"].as_array().unwrap().len()
    }

    async fn submit_for(&self, operation: &str, wait_seconds: u64) -> anyhow::Result<Outcome> {
        let cmd = SubmitCmd {
            files: self.files("online"),
            signed: self.path(&format!("{operation}.signed")),
            wait_seconds,
        };
        submit(&cmd, self.clock(), &self.rpc, Duration::from_millis(100)).await
    }

    async fn submit(&self, operation: &str) -> Outcome {
        self.submit_for(operation, 60).await.unwrap()
    }

    /// The whole way of one order.
    async fn run(&self, operation: &str, order: OrderArgs) -> Outcome {
        self.world().advance(60);
        self.prepare(operation, order).await.unwrap();
        self.sign(operation).await.unwrap();
        self.submit(operation).await
    }

    async fn deploy(&self) -> Outcome {
        self.run("deploy-1", deploy(100)).await
    }

    fn edit_request(&self, operation: &str, change: impl FnOnce(&mut serde_json::Value)) {
        let path = self.path(operation).join(REQUEST_FILE);
        let mut request: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        change(&mut request);
        std::fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
    }
}

fn deploy(tos: u64) -> OrderArgs {
    OrderArgs::DeployPool { pool: "main".to_owned(), amount_nanotos: tos * TOS }
}

fn deposit(tos: u64) -> OrderArgs {
    OrderArgs::Deposit { pool: "main".to_owned(), amount_nanotos: tos * TOS }
}

fn withdraw(tos: u64) -> OrderArgs {
    OrderArgs::Withdraw {
        pool: "main".to_owned(),
        amount_nanotos: tos * TOS,
        attach_nanotos: DEFAULT_WITHDRAW_ATTACH,
    }
}

fn change_operator(id: [u8; 32]) -> OrderArgs {
    OrderArgs::ChangeOperator {
        pool: "main".to_owned(),
        new_operator: account(-1, id).to_string(),
        attach_nanotos: DEFAULT_CHANGE_ATTACH,
    }
}

fn transfer(to: &MsgAddressInt, tos: u64) -> OrderArgs {
    OrderArgs::Transfer { to: to.to_string(), amount_nanotos: tos * TOS }
}

#[track_caller]
fn assert_result(outcome: &Outcome, result: OrderResult, detail: &str) {
    assert_eq!(outcome.result, result, "{outcome:?}");
    assert!(outcome.detail.contains(detail), "{outcome:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_deploys_deposits_withdraws_and_changes_the_operator() {
    let setup = Setup::new(Profile::MlDsa87).await;
    assert_result(&setup.deploy().await, OrderResult::Confirmed, "received 100.000000000 TOS");
    let init =
        NominatorWrapperImpl::build_state_init(&setup.wallet, &account(-1, OPERATOR)).unwrap();
    {
        let world = setup.world();
        let pool = world.chain.get_account(&setup.pool).unwrap();
        assert_eq!(pool.get_code(), init.code);
        assert_eq!(pool.get_data(), init.data);
        // The pool pays the gas of receiving from the deposit.
        let balance = world.balance(&setup.pool);
        assert!(balance > u128::from(99 * TOS) && balance <= u128::from(100 * TOS), "{balance}");
    }

    let outcome = setup.run("deposit-1", deposit(50)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 50.000000000 TOS");
    let pool = setup.world().balance(&setup.pool);
    assert!(pool > u128::from(149 * TOS) && pool <= u128::from(150 * TOS), "{pool}");

    let before = setup.world().balance(&setup.wallet);
    let outcome = setup.run("withdraw-1", withdraw(30)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    let gained = setup.world().balance(&setup.wallet) - before;
    assert!(gained > u128::from(29 * TOS + 800_000_000) && gained < u128::from(30 * TOS));

    // More than the pool has: it pays all but its reserve, and the report says so.
    let outcome = setup.run("withdraw-2", withdraw(500)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool had no more above its reserve");
    let left = setup.world().balance(&setup.pool);
    assert!((u128::from(TOS / 2)..=u128::from(TOS)).contains(&left), "{left}");

    let outcome = setup.run("operator-1", change_operator(NEW_OPERATOR)).await;
    assert_result(&outcome, OrderResult::Confirmed, &account(-1, NEW_OPERATOR).to_string());
    let world = setup.world();
    let state = world.chain.get_account(&setup.pool).unwrap();
    let pool = pool_state(state, &setup.pool, &setup.wallet).unwrap();
    assert_eq!(pool.operator, account(-1, NEW_OPERATOR));
    assert_eq!(world.broadcasts.len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_other_wallet_versions_pay_and_deploy() {
    for profile in [Profile::MlDsa44, Profile::MlDsa65] {
        let setup = Setup::new(profile).await;
        assert_result(&setup.deploy().await, OrderResult::Confirmed, "received");
        let recipient = setup.friend();
        let outcome = setup.run("pay-1", transfer(&recipient, 3)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 3.000000000 TOS");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn success_is_judged_at_the_target_and_not_at_the_wallet() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;

    // The wallet spends its money between the signature and the broadcast. Its own
    // transaction succeeds, the transfer is skipped.
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(800)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    {
        let mut world = setup.world();
        let mut poor = world.chain.get_account(&setup.wallet).unwrap().clone();
        poor.set_balance(CurrencyCollection::with_coins(5 * TOS));
        world.chain.set_account(setup.wallet.clone(), poor);
    }
    let outcome = setup.submit("deposit-1").await;
    assert_result(&outcome, OrderResult::Failed, "skipped the transfer");
    setup.world().fund(&setup.wallet, 1_000 * TOS);

    // The pool was emptied after the proof was read: the withdrawal is refused and the
    // attached value comes back.
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(10)).await.unwrap();
    setup.sign("withdraw-1").await.unwrap();
    {
        let mut world = setup.world();
        let mut empty = world.chain.get_account(&setup.pool).unwrap().clone();
        empty.set_balance(CurrencyCollection::with_coins(TOS / 2));
        world.chain.set_account(setup.pool.clone(), empty);
    }
    let outcome = setup.submit("withdraw-1").await;
    assert_result(&outcome, OrderResult::Failed, "exit code 8196; the value was returned");

    // A recipient whose code refuses the payment.
    setup.world().advance(60);
    let friend = setup.friend();
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    {
        let mut world = setup.world();
        let old = world.chain.get_account(&friend).unwrap().clone();
        let mut init = old.state_init().unwrap().clone();
        let refuse = BuilderData::with_raw(vec![0xf2, 0x23], 16).unwrap(); // THROW 35
        init.set_code(refuse.into_cell().unwrap());
        let now = world.chain.now();
        let value = CurrencyCollection::with_coins(10 * TOS);
        let account = Account::active(friend.clone(), value, 0, now, init, 0).unwrap();
        world.chain.set_account(friend.clone(), account);
    }
    let outcome = setup.submit("pay-1").await;
    assert_result(&outcome, OrderResult::Failed, "exit code 35; the value was returned");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_read_stays_unknown() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    setup.world().hidden.insert(setup.pool.to_string());
    let outcome = setup.submit_for("deposit-1", 2).await.unwrap();
    assert_result(&outcome, OrderResult::Unknown, "the target account is not found");
    // Later the history is there. The same file is read again, not sent again.
    setup.world().hidden.clear();
    let sent = setup.world().broadcasts.len();
    assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
    assert_eq!(setup.world().broadcasts.len(), sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_result_allows_the_same_bytes_only_until_proven_expiry() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.world().lose_broadcasts = true;
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    let outcome = setup.submit_for("deposit-1", 1).await.unwrap();
    assert_result(&outcome, OrderResult::Unknown, "has not used the request yet");

    // The same request gives the same signature, although signing is randomized.
    let cmd = setup.sign_cmd("deposit-1", "again.signed");
    let never = |_: &str| -> anyhow::Result<()> { panic!("asked to sign a second time") };
    sign(&cmd, setup.clock(), &setup.vault_url, never).await.unwrap();
    assert_eq!(
        std::fs::read(setup.path("again.signed")).unwrap(),
        std::fs::read(setup.path("deposit-1.signed")).unwrap()
    );
    let outcome = setup.submit_for("deposit-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown);
    {
        let world = setup.world();
        let [.., first, second] = world.broadcasts.as_slice() else { panic!("not sent twice") };
        assert_eq!(first, second);
    }

    // Signed once more without the ledger, the request has another signature. That file is
    // not sent while the first one may still execute.
    let ledger = setup.path("offline-ledger.json");
    std::fs::rename(&ledger, setup.path("kept.json")).unwrap();
    let cmd = SignCmd { new_ledger: true, ..setup.sign_cmd("deposit-1", "resigned.signed") };
    sign(&cmd, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap();
    std::fs::rename(setup.path("kept.json"), &ledger).unwrap();
    let error = setup.submit_for("resigned", 1).await.unwrap_err().to_string();
    assert!(error.contains("another signature"), "{error}");
    assert_eq!(setup.world().broadcasts.len(), 3);

    // Neither a new request for the operation, nor another order in the same slot, nor
    // the same order under another name through the other key.
    setup.world().advance(60);
    let retry = |operation: &str, output: &str, rescue: bool, order: OrderArgs| PrepareCmd {
        rescue,
        ..setup.prepare_cmd(operation, output, order)
    };
    for (cmd, reason) in [
        (retry("deposit-1", "r1", false, deposit(5)), "its result is not known"),
        (retry("deposit-1", "r2", true, deposit(5)), "its result is not known"),
        (retry("other", "r3", false, withdraw(1)), "next nonce is signed"),
        (retry("other", "r4", true, deposit(5)), "the same order is signed"),
    ] {
        let error = prepare(&cmd, setup.clock()).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }

    // One second before the deadline nothing changes; at the deadline the contract refuses
    // the message, and the operation may be prepared again.
    setup.world().advance(DEFAULT_VALIDITY_SECONDS - 60 - 1);
    let error = prepare(&retry("deposit-1", "r5", false, deposit(5)), setup.clock()).await;
    assert!(error.unwrap_err().to_string().contains("its result is not known"));
    setup.world().advance(1);
    {
        let mut world = setup.world();
        let late = world.broadcasts.last().unwrap().clone();
        let late = Message::construct_from_cell(read_single_root_boc(late).unwrap()).unwrap();
        assert!(!world.deliver(late), "the wallet accepted a message at its deadline");
        world.lose_broadcasts = false;
    }
    assert_result(&setup.submit("deposit-1").await, OrderResult::Expired, "never used");
    // The proof of the expiry is on disk when `submit` reports it, not only after `prepare`.
    let ledger: serde_json::Value =
        serde_json::from_slice(&std::fs::read(setup.path("online-ledger.json")).unwrap()).unwrap();
    let records = ledger["records"].as_array().unwrap().iter();
    let kept: Vec<_> = records.filter(|record| record["operation"] == "deposit-1").collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["proven_expired"], true, "{kept:?}");
    let mut again = retry("deposit-1", "r6", false, deposit(5));
    again.output = setup.path("second");
    prepare(&again, setup.clock()).await.unwrap();
    setup.sign("second").await.unwrap();
    assert_result(&setup.submit("second").await, OrderResult::Confirmed, "received 5.0");
    // The first file is still known to have expired, although its nonce is used now.
    assert_eq!(setup.submit("deposit-1").await.result, OrderResult::Expired);
    // And the operation is done.
    let error = prepare(&retry("deposit-1", "r7", false, deposit(5)), setup.clock()).await;
    assert!(error.unwrap_err().to_string().contains("already executed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_after_the_deadline() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    setup.sign("deploy-1").await.unwrap();
    // The chain is 30 s before the deadline, this machine's clock is at it.
    setup.world().advance(DEFAULT_VALIDITY_SECONDS - 30);
    setup.world().clock.fetch_add(30, Ordering::SeqCst);
    let outcome = setup.submit_for("deploy-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
    assert!(setup.world().broadcasts.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rescue_payment_leaves_an_open_daily_request_valid() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.world().lose_broadcasts = true;
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    setup.submit_for("deposit-1", 1).await.unwrap();

    setup.world().lose_broadcasts = false;
    let recipient = setup.friend();
    let rescue =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-1", "pay-1", transfer(&recipient, 7)) };
    prepare(&rescue, setup.clock()).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 7.0");

    let pool = setup.world().balance(&setup.pool);
    assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
    assert!(setup.world().balance(&setup.pool) > pool + u128::from(4 * TOS));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rescue_key_does_not_need_the_auth_policy() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    let order = |id: &str, rescue: bool| PrepareCmd {
        rescue,
        ..setup.prepare_cmd(id, id, transfer(&friend, 7))
    };
    for (id, installed, note) in [
        ("other-tag", Some(policy([0x43; 32])), format!("AUTH tag is {}", "43".repeat(32))),
        ("no-policy", None, "AUTH policy is not proven".to_owned()),
    ] {
        {
            let mut world = setup.world();
            let mut config = world.chain.config_params().clone();
            match installed {
                Some(cell) => config.set_config(ConfigParamEnum::ConfigParamAny(48, cell)).unwrap(),
                None => {
                    let key = 48u32.write_to_new_cell().unwrap();
                    config.config_params.remove(SliceData::load_builder(key).unwrap()).unwrap();
                }
            }
            world.chain.set_config(config).unwrap();
            world.advance(60);
        }
        let daily = format!("{id}-daily");
        assert!(prepare(&order(&daily, false), setup.clock()).await.is_err(), "{id}");
        prepare(&order(id, true), setup.clock()).await.unwrap();
        // The signing machine applies the same rule to a daily request.
        let path = setup.path(id).join(REQUEST_FILE);
        let original = std::fs::read(&path).unwrap();
        setup.edit_request(id, |request| request["terms"]["rescue"] = false.into());
        setup.refused(id).await;
        std::fs::write(&path, original).unwrap();

        let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
        let request: RequestFile = read_json(&path).unwrap();
        let at = ReadPolicy::Historical((&request.checkpoint).into());
        let read = async |params: &[u32]| {
            let provider = trusted.offline(setup.path(id).join(WALLET_PROOF)).unwrap();
            provider.read_funded_account_with_config(&setup.wallet, params, &at).await
        };
        let state = match read(&CONFIG_PARAMS_WITH_POLICY).await {
            Ok(state) => state,
            Err(_) => read(&CONFIG_PARAMS).await.unwrap(),
        };
        let shown = policy_note(&state, &NAMESPACE).unwrap();
        assert!(shown.contains(&note), "{shown}");

        setup.sign(id).await.unwrap();
        assert_result(&setup.submit(id).await, OrderResult::Confirmed, "received 7.0");
    }
}

/// Every way to write another request into the file, each signed by nobody.
fn altered_requests(
    trusted: &Trusted,
    operation: &str,
    order: &OwnerOrder,
    terms: &RequestTerms,
) -> Vec<(&'static str, Cell)> {
    let wallet = &trusted.wallet;
    let payment = wallet.build(operation, order).unwrap().payment;
    let send = |mode: u8, message: Message| OutAction::new_send(mode, message);
    let mut altered: Vec<(&'static str, Vec<OutAction>)> = Vec::new();
    let mut change = |name, edit: &dyn Fn(&mut Message)| {
        let mut message = payment.clone();
        edit(&mut message);
        altered.push((name, vec![send(WALLET_SEND_MODE, message)]));
    };
    change("bounce flag", &|m| {
        let chain_block::CommonMsgInfo::IntMsgInfo(header) = m.header_mut() else { panic!() };
        header.bounce = !header.bounce;
    });
    change("destination", &|m| {
        let chain_block::CommonMsgInfo::IntMsgInfo(header) = m.header_mut() else { panic!() };
        header.set_dst(account(-1, [0x99; 32]));
    });
    change("value", &|m| m.set_value(CurrencyCollection::with_coins(77)));
    change("extra currency", &|m| {
        let mut value = m.get_value().unwrap().clone();
        value.set_other(7, 1).unwrap();
        m.set_value(value);
    });
    change("StateInit", &|m| {
        m.set_state_init(wallet.init().clone());
    });
    change("body", &|m| {
        let mut body = BuilderData::new();
        body.append_u32(0x9903).unwrap();
        m.set_body(SliceData::load_builder(body).unwrap());
    });
    change("trailing body data", &|m| {
        let mut body = m.body().map_or_else(BuilderData::new, |b| b.as_builder().unwrap());
        body.append_u8(0).unwrap();
        m.set_body(SliceData::load_builder(body).unwrap());
    });
    altered.push(("carry-all mode", vec![send(128 + 3, payment.clone())]));
    altered.push(("destroy mode", vec![send(3 + 32, payment.clone())]));
    altered.push(("second action", vec![send(3, payment.clone()), send(3, payment.clone())]));
    altered.push((
        "code change",
        vec![send(3, payment), OutAction::new_set(wallet.init().code().unwrap().clone())],
    ));
    altered
        .into_iter()
        .map(|(name, list)| {
            let mut actions = OutActions::new();
            actions.extend(list);
            let actions = actions.write_to_new_cell().unwrap().into_cell().unwrap();
            let request = wallet_self_pay::execute(
                wallet.birth(),
                terms.role,
                wallet.address(),
                &terms.authority_hash,
                terms.epoch,
                terms.nonce,
                terms.deadline,
                actions,
            )
            .unwrap();
            (name, request)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signer_refuses_every_request_it_did_not_rebuild() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    for (operation, args) in [
        ("deposit-1", deposit(5)),
        ("withdraw-1", withdraw(5)),
        ("operator-1", change_operator(NEW_OPERATOR)),
        ("pay-1", transfer(&setup.friend(), 5)),
    ] {
        setup.prepare(operation, args).await.unwrap();
        let path = setup.path(operation).join(REQUEST_FILE);
        let original = std::fs::read(&path).unwrap();
        let request: RequestFile = read_json(&path).unwrap();
        let terms = request.terms.parse().unwrap();
        let variants = altered_requests(&trusted, operation, &request.order, &terms);
        for (name, cell) in variants {
            setup.edit_request(operation, |request| {
                request["request_boc"] = STANDARD.encode(write_boc(&cell).unwrap()).into();
            });
            let error = setup.refused(operation).await;
            assert!(error.contains("not the one this order produces"), "{name}: {error}");
        }
        // The right cell with one byte behind it.
        let mut bytes = STANDARD.decode(&request.request_boc).unwrap();
        bytes.push(0);
        setup.edit_request(operation, |request| {
            request["request_boc"] = STANDARD.encode(&bytes).into();
        });
        assert!(setup.refused(operation).await.contains("not the one this order produces"));
        std::fs::write(&path, original).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_field_is_shown_or_refused() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(5)).await.unwrap();
    let path = setup.path("withdraw-1").join(REQUEST_FILE);
    let original = std::fs::read(&path).unwrap();
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit, &str); 15] = [
        ("schema", |r| r["schema"] = "x".into(), "unsupported request format"),
        ("operation", |r| r["operation"] = "other".into(), "not the one this order produces"),
        ("operation text", |r| r["operation"] = "a\u{1b}[2J".into(), "the operation id"),
        ("amount", |r| r["order"]["withdraw"]["amount_nanotos"] = 6.into(), "not the one"),
        ("attached", |r| r["order"]["withdraw"]["attach_nanotos"] = TOS.into(), "not the one"),
        (
            "huge attached",
            |r| r["order"]["withdraw"]["attach_nanotos"] = (99 * TOS).into(),
            "attached value",
        ),
        ("pool", |r| r["order"]["withdraw"]["pool"] = "other".into(), "no pool named"),
        (
            "order kind",
            |r| r["order"] = serde_json::json!({"deposit": {"pool": "main", "amount_nanotos": 5}}),
            "not the one",
        ),
        ("extra field", |r| r["order"]["withdraw"]["memo"] = "hello".into(), "cannot read"),
        ("unknown field", |r| r["note"] = "hello".into(), "cannot read"),
        ("role", |r| r["terms"]["rescue"] = true.into(), "not for the wallet state"),
        (
            "role with its own nonce",
            |r| {
                r["terms"]["rescue"] = true.into();
                r["terms"]["nonce"] = 0.into();
            },
            "not the one",
        ),
        ("nonce", |r| r["terms"]["nonce"] = 9.into(), "not for the wallet state"),
        ("deadline", |r| r["terms"]["deadline"] = (START + 1_000).into(), "not the one"),
        (
            "checkpoint",
            |r| r["checkpoint"]["file_hash"] = "88".repeat(32).into(),
            "the proof of the wallet does not hold",
        ),
    ];
    for (name, edit, reason) in cases {
        setup.edit_request("withdraw-1", edit);
        let error = setup.refused("withdraw-1").await;
        assert!(error.contains(reason), "{name}: {error}");
        std::fs::write(&path, &original).unwrap();
    }
    // What is shown is the rebuilt order and the proven state.
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    let request: RequestFile = read_json(&path).unwrap();
    let at = ReadPolicy::Historical((&request.checkpoint).into());
    let read = async |name: &str, address: &MsgAddressInt, params: &[u32]| {
        let provider = trusted.offline(setup.path("withdraw-1").join(name)).unwrap();
        provider.read_funded_account_with_config(address, params, &at).await.unwrap()
    };
    let wallet = read(WALLET_PROOF, &setup.wallet, &CONFIG_PARAMS_WITH_POLICY).await;
    let pool = read(POOL_PROOF, &setup.pool, &[]).await;
    let evaluated = trusted
        .evaluate("withdraw-1", &request.order, false, request.terms.deadline, &wallet, Some(&pool))
        .unwrap();
    let now = seconds(&setup.clock()).unwrap();
    let text = screen(&trusted, "withdraw-1", &evaluated, &wallet, "hash", now + 10);
    for shown in [
        "withdraw from the pool",
        &setup.pool.to_string(),
        "5.000000000 TOS (5000000000 nanotos)",
        "mode 3, bounceable",
        "(in 1790 s)",
        "10 s ago",
        "pool operator then",
        "daily",
    ] {
        assert!(text.contains(shown), "{shown} is missing in {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proofs_must_be_for_this_wallet_and_this_pool() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    // The online machine leaves the pool's proof out, or puts another one there.
    let proof = setup.path("deposit-1").join(POOL_PROOF);
    std::fs::rename(&proof, setup.path("moved")).unwrap();
    assert!(setup.refused("deposit-1").await.contains("the proof of the pool does not hold"));
    std::os::unix::fs::symlink(setup.path("deposit-1").join(WALLET_PROOF), &proof).unwrap();
    assert!(setup.refused("deposit-1").await.contains("the proof of the pool does not hold"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pool_of_somebody_else_is_refused() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let other = account(0, [0x66; 32]);
    let operator = account(-1, OPERATOR);
    for (init, reason) in [
        (NominatorWrapperImpl::build_state_init(&other, &operator).unwrap(), "another owner"),
        (
            {
                let mut init =
                    NominatorWrapperImpl::build_state_init(&setup.wallet, &operator).unwrap();
                init.code = Some(BuilderData::with_raw(vec![1], 8).unwrap().into_cell().unwrap());
                init
            },
            "fixed pool code",
        ),
    ] {
        {
            let mut world = setup.world();
            let now = world.chain.now();
            let state = Account::active(
                setup.pool.clone(),
                CurrencyCollection::with_coins(100 * TOS),
                0,
                now,
                init,
                0,
            )
            .unwrap();
            world.chain.set_account(setup.pool.clone(), state);
            world.advance(1);
        }
        let error = setup.prepare("deposit-1", deposit(5)).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert!(!setup.path("deposit-1").exists());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signer_needs_a_true_clock_and_enough_time() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    let now = setup.world().clock.load(Ordering::SeqCst);
    let at = |offset: i64| -> LocalClock { Arc::new(move || now + offset) };
    let validity = i64::from(DEFAULT_VALIDITY_SECONDS);
    for (offset, reason) in [
        (-61, "future of the local clock"),
        (validity - 299, "less than 300 s are left"),
        (validity + 10_000, "less than 300 s are left"),
    ] {
        let cmd = setup.sign_cmd("deploy-1", "late.signed");
        // Nobody is asked to approve a request that is refused anyway.
        let asked = |_: &str| -> anyhow::Result<()> { bail!("the owner was asked") };
        let error =
            sign(&cmd, at(offset), &setup.vault_url, asked).await.expect_err("it was signed");
        assert!(format!("{error:#}").contains(reason), "{offset}: {error:#}");
    }
    // The person takes too long at the confirmation.
    let clock = setup.world().clock.clone();
    let cmd = setup.sign_cmd("deploy-1", "late.signed");
    let slow = |_: &str| {
        clock.fetch_add(validity - 200, Ordering::SeqCst);
        Ok(())
    };
    let error = sign(&cmd, setup.clock(), &setup.vault_url, slow).await.unwrap_err();
    assert!(error.to_string().contains("less than 300 s are left"));
    setup.world().clock.store(now, Ordering::SeqCst);
    // A refused confirmation signs nothing.
    let no = |_: &str| -> anyhow::Result<()> { bail!("not confirmed") };
    let cmd = setup.sign_cmd("deploy-1", "late.signed");
    assert!(sign(&cmd, setup.clock(), &setup.vault_url, no).await.is_err());
    assert!(!setup.path("late.signed").exists());
    assert_eq!(setup.records("offline"), 0);
    // Exactly 300 s left is enough.
    let cmd = setup.sign_cmd("deploy-1", "late.signed");
    sign(&cmd, at(validity - 300), &setup.vault_url, |_| Ok(())).await.unwrap();

    for valid_for in [0, 599, 3_601, u32::MAX] {
        let cmd = PrepareCmd { valid_for, ..setup.prepare_cmd("other", "other", deploy(100)) };
        let error = prepare(&cmd, setup.clock()).await.unwrap_err().to_string();
        assert!(error.contains("the validity must be"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_state_is_not_signed_for() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    // The older request stays unsigned while a newer one is signed.
    setup.prepare("old", deposit(5)).await.unwrap();
    setup.world().advance(60);
    let rescue = PrepareCmd {
        rescue: true,
        ..setup.prepare_cmd("new", "new", transfer(&setup.friend(), 1))
    };
    prepare(&rescue, setup.clock()).await.unwrap();
    setup.sign("new").await.unwrap();
    assert!(setup.refused("old").await.contains("older than one this ledger has seen"));
}

#[tokio::test(flavor = "multi_thread")]
async fn money_network_and_wallet_state_are_checked_before_signing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    let error = setup.prepare("deposit-1", deposit(900)).await.unwrap_err().to_string();
    assert!(error.contains("for payment and fees"), "{error}");
    let error = setup.prepare("deploy-2", deploy(10)).await.unwrap_err().to_string();
    assert!(error.contains("already deployed"), "{error}");
    let error = setup.prepare("pay", transfer(&account(0, [0x31; 32]), 1)).await.unwrap_err();
    assert!(error.to_string().contains("would come back"), "{error}");
    let error = setup.prepare("same", change_operator(OPERATOR)).await.unwrap_err().to_string();
    assert!(error.contains("already has this operator"), "{error}");

    // Another network tag.
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    {
        let mut world = setup.world();
        let mut config = world.chain.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParamAny(48, policy([0x43; 32]))).unwrap();
        world.chain.set_config(config).unwrap();
        world.publish();
    }
    let error = setup.prepare("deposit-2", deposit(5)).await.unwrap_err().to_string();
    assert!(error.contains("namespace"), "{error}");

    // A wallet that was active and is not initialized any more.
    let wallet = setup.wallet.clone();
    {
        let mut world = setup.world();
        let mut config = world.chain.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParamAny(48, policy(NAMESPACE))).unwrap();
        world.chain.set_config(config).unwrap();
        world.chain.set_account(wallet.clone(), Account::default());
        world.fund(&wallet, 100 * TOS);
        world.advance(60);
    }
    let error = setup.prepare("deposit-3", deposit(5)).await.unwrap_err().to_string();
    assert!(error.contains("was active and is not initialized now"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_network_or_replaced_keys_are_refused() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let set_global_id = |id: i32| {
        let mut world = setup.world();
        let mut config = world.chain.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParam19(id as u32)).unwrap();
        world.chain.set_config(config).unwrap();
        world.advance(60);
    };
    set_global_id(GLOBAL_ID + 1);
    for rescue in [false, true] {
        let cmd = PrepareCmd { rescue, ..setup.prepare_cmd("other", "other", deposit(5)) };
        let error = prepare(&cmd, setup.clock()).await.unwrap_err().to_string();
        assert!(error.contains("another network"), "{error}");
    }
    set_global_id(GLOBAL_ID);

    // The wallet's keys were replaced; this identity file still has the first ones.
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    let birth = trusted.wallet.birth();
    let replaced = wallet_self_pay::Birth {
        profile: birth.profile,
        global_id: birth.global_id,
        namespace: birth.namespace,
        wallet_id: birth.wallet_id,
        primary_key: vec![7; birth.primary_key.len()],
        rescue_key: [7; 32],
    };
    let authority = replaced.build().unwrap().data().unwrap().reference(0).unwrap();
    {
        let mut world = setup.world();
        let old = world.chain.get_account(&setup.wallet).unwrap().clone();
        let stored = WalletState::read(old.get_data().unwrap()).unwrap();
        let mut data = BuilderData::new();
        data.append_u8(stored.version).unwrap();
        data.append_u32(9).unwrap();
        data.append_u32(stored.wallet_id).unwrap();
        data.append_u16(stored.retired).unwrap();
        data.append_u64(stored.epoch + 1).unwrap();
        data.append_u64(0).unwrap();
        data.append_u64(0).unwrap();
        data.checked_append_reference(authority).unwrap();
        let mut init = old.state_init().unwrap().clone();
        init.set_data(data.into_cell().unwrap());
        let now = world.chain.now();
        let address = setup.wallet.clone();
        let value = CurrencyCollection::with_coins(500 * TOS);
        let account = Account::active(address.clone(), value, 0, now, init, 0).unwrap();
        world.chain.set_account(address, account);
        world.advance(60);
    }
    for rescue in [false, true] {
        let cmd = PrepareCmd { rescue, ..setup.prepare_cmd("new", "new", deposit(5)) };
        let error = prepare(&cmd, setup.clock()).await.unwrap_err().to_string();
        assert!(error.contains("enrolled"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_offline_machine_has_no_way_to_the_network() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    std::fs::write(setup.path("verifier.log"), b"").unwrap();
    // A networked vault, and a configuration that names a lite server.
    let cmd = setup.sign_cmd("deploy-1", "x.signed");
    for (url, reason) in [
        ("hashicorp://127.0.0.1:1?api_token=secret", "a vault in a local file"),
        ("file:///v.json?secret", "not a valid vault address"),
        ("secret", "not a valid vault address"),
    ] {
        let error = sign(&cmd, setup.clock(), url, |_| Ok(())).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains(reason) && !error.contains("secret"), "{error}");
    }
    // A wrong master key, and a secret file named by mistake.
    let wrong = format!("file://{}?master_key=secret", setup.path("vault.json").display());
    let error = sign(&cmd, setup.clock(), &wrong, |_| Ok(())).await.unwrap_err();
    assert!(!format!("{error:#}").contains("secret"), "{error:#}");
    std::fs::write(setup.path("words"), b"{\"schema\": [\"secret\"], \"secret\": 1}").unwrap();
    for files in [
        TrustedFiles { quantum_identity: setup.path("words"), ..setup.files("offline") },
        TrustedFiles { owner_config: setup.path("words"), ..setup.files("offline") },
    ] {
        let mistaken = SignCmd { files, ..cmd.clone() };
        let error = sign(&mistaken, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("line 1") && !error.contains("secret"), "{error}");
    }
    std::fs::write(setup.path("verifier.log"), b"").unwrap();
    let online = SignCmd { files: setup.files("online"), ..cmd };
    let error = sign(&online, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
    assert!(error.to_string().contains("'online' section"), "{error}");
    assert_eq!(std::fs::read(setup.path("verifier.log")).unwrap(), b"");

    setup.sign("deploy-1").await.unwrap();
    let log = std::fs::read_to_string(setup.path("verifier.log")).unwrap();
    assert!(!log.is_empty());
    for line in log.lines() {
        assert!(line.contains("--material") && !line.contains("--liteserver"), "{line}");
    }

    // Nothing written on the way holds the seed or the vault's master key.
    let mut files = vec![setup.path("deploy-1.signed"), setup.path("offline-ledger.json")];
    files.push(setup.path("deploy-1").join(REQUEST_FILE));
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for secret in ["5a".repeat(32), "ab".repeat(32), "master_key".to_owned()] {
            assert!(!text.contains(&secret), "{}", file.display());
        }
    }
    for file in ["deploy-1.signed", "offline-ledger.json"] {
        let mode = setup.path(file).metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
    // An existing output is never replaced.
    let error = setup.sign("deploy-1").await.unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_record_is_stored_before_the_signature_leaves() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    // The output directory disappears during the confirmation, so the signature cannot be
    // written. The ledger has it, and the next run hands out the same bytes.
    let holder = setup.path("holder");
    std::fs::create_dir(&holder).unwrap();
    let mut cmd = setup.sign_cmd("deploy-1", "unused");
    cmd.output = holder.join("deploy.signed");
    let block = |_: &str| {
        std::fs::remove_dir(&holder)?;
        std::fs::write(&holder, b"in the way")?;
        Ok(())
    };
    assert!(sign(&cmd, setup.clock(), &setup.vault_url, block).await.is_err());
    assert_eq!(setup.records("offline"), 1);
    setup.sign("deploy-1").await.unwrap();
    let signed: SignedFile = read_json(&setup.path("deploy-1.signed")).unwrap();
    let ledger = std::fs::read_to_string(setup.path("offline-ledger.json")).unwrap();
    assert!(ledger.contains(&signed.message_boc));
    assert_eq!(setup.records("offline"), 1);

    // And when the record cannot be stored, no signature leaves.
    setup.submit("deploy-1").await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    let ledger = setup.path("offline-ledger.json");
    let block = |_: &str| {
        std::fs::rename(&ledger, setup.path("kept.json"))?;
        std::fs::create_dir(&ledger)?;
        Ok(())
    };
    let cmd = setup.sign_cmd("deposit-1", "deposit-1.signed");
    let error = sign(&cmd, setup.clock(), &setup.vault_url, block).await.unwrap_err();
    assert!(format!("{error:#}").contains("cannot store the signing ledger"), "{error:#}");
    assert!(!setup.path("deposit-1.signed").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_sends_only_the_signed_order_to_the_pinned_network() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    setup.sign("deploy-1").await.unwrap();
    let path = setup.path("deploy-1.signed");
    let original = std::fs::read(&path).unwrap();
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit); 4] = [
        ("amount", |s| s["order"]["deploy_pool"]["amount_nanotos"] = (50 * TOS).into()),
        ("nonce", |s| s["terms"]["nonce"] = 1.into()),
        ("deadline", |s| s["terms"]["deadline"] = START.into()),
        ("operation", |s| {
            // The deployment has no body, so its id is not in the message.
            let boc = STANDARD.decode(s["message_boc"].as_str().unwrap()).unwrap();
            s["message_boc"] = STANDARD.encode([boc, vec![0]].concat()).into();
        }),
    ];
    for (name, edit) in cases {
        let mut signed: serde_json::Value = serde_json::from_slice(&original).unwrap();
        edit(&mut signed);
        std::fs::write(&path, serde_json::to_vec(&signed).unwrap()).unwrap();
        assert!(setup.submit_for("deploy-1", 1).await.is_err(), "{name}");
    }
    std::fs::write(&path, &original).unwrap();
    // The endpoint is on another network.
    setup.world().zerostate.0 = [0x12; 32];
    let error = setup.submit_for("deploy-1", 1).await.unwrap_err().to_string();
    assert!(error.contains("does not match the owner pin"), "{error}");
    assert!(setup.world().broadcasts.is_empty());
    setup.world().zerostate.0 = [0x11; 32];
    assert_result(&setup.submit("deploy-1").await, OrderResult::Confirmed, "received");
}

#[test]
fn dates_are_civil_dates() {
    assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
    assert_eq!(utc(951_782_399), "2000-02-28 23:59:59 UTC");
    assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
    assert_eq!(utc(1_798_761_600), "2027-01-01 00:00:00 UTC");
}

#[test]
fn the_commands_parse_as_documented() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        owner: OwnerCmd,
    }
    let zero = format!("-1:{}", "0b".repeat(32));
    let head = "owner prepare --quantum-identity i --owner-config c --operation o --output d";
    let parse = |tail: &str| {
        Cli::try_parse_from(format!("{head} {tail}").split_whitespace()).map(|cli| cli.owner)
    };
    for tail in [
        "deploy-pool --pool main --amount-nanotos 5".to_owned(),
        "deposit --pool main --amount-nanotos 5".to_owned(),
        "withdraw --pool main --amount-nanotos 5 --attach-nanotos 6".to_owned(),
        format!("change-operator --pool main --new-operator {zero}"),
        "transfer --to 0:aa --amount-nanotos 5".to_owned(),
    ] {
        assert!(parse(&tail).is_ok(), "{tail}");
    }
    for tail in
        ["deposit --pool main --amount-nanotos 0".to_owned(), "upgrade --pool main".to_owned()]
    {
        assert!(parse(&tail).is_err(), "{tail}");
    }
}

#[test]
fn a_transaction_with_a_foreign_message_is_not_this_order() {
    let mut transaction = Transaction::with_address_and_status(
        account(0, [1; 32]).address().clone(),
        AccountStatus::AccStateActive,
    );
    transaction
        .write_description(&chain_block::TransactionDescr::Ordinary(Default::default()))
        .unwrap();
    let message = |to: [u8; 32]| {
        MessageBuilder::internal(&account(0, [1; 32]), &account(-1, to), TOS).build()
    };
    let built = |payment: Message| BuiltOrder {
        order: OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: TOS },
        payment,
        destination: account(-1, [2; 32]),
        value: TOS,
        pool: None,
    };
    assert!(matches!(
        wallet_step(&built(message([2; 32])), &transaction).unwrap(),
        WalletStep::NotSent(_)
    ));
    transaction.add_out_message(&message([2; 32])).unwrap();
    // The value is compared with the approved one, not taken from the chain.
    let other_value = BuiltOrder { value: TOS + 1, ..built(message([2; 32])) };
    assert!(wallet_step(&other_value, &transaction).is_err());
    assert!(matches!(
        wallet_step(&built(message([2; 32])), &transaction).unwrap(),
        WalletStep::Sent(_)
    ));
    assert!(wallet_step(&built(message([3; 32])), &transaction).is_err());
    transaction.add_out_message(&message([2; 32])).unwrap();
    assert!(wallet_step(&built(message([2; 32])), &transaction).is_err());
}

/// The same place as a path that starts at the current directory.
fn relative(path: &Path) -> PathBuf {
    let here = std::env::current_dir().unwrap().canonicalize().unwrap();
    let up: PathBuf = here.components().skip(1).map(|_| "..").collect();
    up.join(path.canonicalize().unwrap().strip_prefix("/").unwrap())
}

fn signed_message(setup: &Setup, name: &str) -> Message {
    let signed: SignedFile = read_json(&setup.path(name)).unwrap();
    let bytes = STANDARD.decode(&signed.message_boc).unwrap();
    Message::construct_from_cell(read_single_root_boc(bytes).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_ledger_is_asked_for_and_survives_a_refused_first_order() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    let ledger = setup.path("offline-ledger.json");
    std::fs::rename(&ledger, setup.path("kept.json")).unwrap();
    let cmd = SignCmd {
        new_ledger: true,
        request: relative(&setup.path("deploy-1")),
        ..setup.sign_cmd("deploy-1", "deploy-1.signed")
    };
    assert!(cmd.request.is_relative());
    let answers = |given: &'static [&'static str]| {
        let mut left = given.iter();
        move |expected: &str| -> anyhow::Result<()> {
            ensure!(left.next() == Some(&expected), "not confirmed");
            Ok(())
        }
    };
    // Without its own confirmation no ledger is started.
    let error = sign(&cmd, setup.clock(), &setup.vault_url, answers(&["deploy-1"])).await;
    assert!(error.unwrap_err().to_string().contains("not confirmed"));
    assert!(!ledger.exists());

    // Refused before a signature: by the proof, and by the person.
    let proof = setup.path("deploy-1").join(WALLET_PROOF);
    std::fs::rename(&proof, setup.path("moved")).unwrap();
    let error = sign(&cmd, setup.clock(), &setup.vault_url, answers(&["new ledger"])).await;
    assert!(error.unwrap_err().to_string().contains("the proof of the wallet does not hold"));
    std::fs::rename(setup.path("moved"), &proof).unwrap();
    let error = sign(&cmd, setup.clock(), &setup.vault_url, answers(&["new ledger"])).await;
    assert!(error.unwrap_err().to_string().contains("not confirmed"));

    // The very same command works afterwards.
    let both = answers(&["new ledger", "deploy-1"]);
    sign(&cmd, setup.clock(), &setup.vault_url, both).await.unwrap();
    assert_eq!(setup.records("offline"), 1);
    // A ledger with a signature in it is not started again.
    let again = SignCmd { output: setup.path("again.signed"), ..cmd };
    let error = sign(&again, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
    assert!(error.to_string().contains("already has signed orders"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn names_from_the_request_directory_cannot_control_the_terminal() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    let name = "\u{1b}[2J\u{7}\n\u{202e}\u{2066}\u{200b}x";
    let entry = setup.path("deploy-1").join(WALLET_PROOF).join(name);
    std::fs::write(&entry, b"").unwrap();
    let error = setup.refused("deploy-1").await;
    let shown = r"unexpected entry \u{1b}[2J\u{7}\n\u{202e}\u{2066}\u{200b}x";
    assert!(error.contains(shown), "{error:?}");
    std::fs::rename(&entry, setup.path("moved")).unwrap();

    // The directory itself, and texts inside the request.
    let hidden = setup.path(name);
    std::fs::create_dir(&hidden).unwrap();
    let mut messages = Vec::new();
    let missing = SignCmd { request: hidden, ..setup.sign_cmd("deploy-1", "x.signed") };
    let error = sign(&missing, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
    messages.push(format!("{error:#}"));
    let inside = missing.request.join(REQUEST_FILE);
    std::fs::create_dir(&inside).unwrap();
    for (content, reason) in [
        (None, "is not a regular file"),
        (Some(b"{".to_vec()), "cannot read"),
        (Some(vec![b' '; MAX_JSON_BYTES as usize + 1]), "is too large"),
    ] {
        if let Some(content) = content {
            let _ = std::fs::remove_dir(&inside);
            std::fs::write(&inside, content).unwrap();
        }
        let error = sign(&missing, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
        assert!(error.to_string().contains(reason), "{error:?}");
        messages.push(format!("{error:#}"));
    }
    let original = std::fs::read(setup.path("deploy-1").join(REQUEST_FILE)).unwrap();
    for pointer in [
        "/schema",
        "/operation",
        "/order/deploy_pool/pool",
        "/terms/authority_hash",
        "/checkpoint/root_hash",
        "/checkpoint/file_hash",
        "/request_boc",
    ] {
        setup.edit_request("deploy-1", |request| {
            *request.pointer_mut(pointer).unwrap() = name.into();
        });
        messages.push(setup.refused("deploy-1").await);
        std::fs::write(setup.path("deploy-1").join(REQUEST_FILE), &original).unwrap();
    }
    setup.edit_request("deploy-1", |request| request[name] = 1.into());
    messages.push(setup.refused("deploy-1").await);
    for message in messages {
        let visible = |c: char| !c.is_control() && !"\u{202e}\u{2066}\u{200b}".contains(c);
        assert!(message.chars().all(visible), "{message:?}");
    }
}

#[test]
fn only_a_regular_file_is_read() {
    let _guard = process_test_guard();
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join(REQUEST_FILE);
    let status = std::process::Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(status.success());
    let (send, receive) = std::sync::mpsc::channel();
    for path in [pipe, dir.path().to_owned(), PathBuf::from("/dev/zero")] {
        let send = send.clone();
        std::thread::spawn(move || send.send(read_json::<serde_json::Value>(&path)));
        let answer = receive.recv_timeout(Duration::from_secs(20)).expect("the read is blocked");
        let error = answer.unwrap_err().to_string();
        assert!(error.contains("is not a regular file"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_arrived_in_another_envelope_is_found() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    // Somebody who saw the message sends its body again under another message hash.
    let mut copy = signed_message(&setup, "deposit-1.signed");
    let original = copy.serialize().unwrap().repr_hash();
    let chain_block::CommonMsgInfo::ExtInMsgInfo(header) = copy.header_mut() else { panic!() };
    header.import_fee = 1u64.into();
    assert_ne!(copy.serialize().unwrap().repr_hash(), original);
    let body = copy.body().unwrap().clone();
    let sent = setup.world().broadcasts.len();
    assert!(setup.world().deliver(copy));
    // A later internal message with the same body did not use the request.
    let mut internal = MessageBuilder::internal(&setup.friend(), &setup.wallet, TOS).build();
    internal.set_body(body);
    assert!(setup.world().deliver(internal));
    setup.world().publish();
    assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
    assert_eq!(setup.world().broadcasts.len(), sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_that_was_changed_again_is_not_confirmed() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("operator-1", change_operator(NEW_OPERATOR)).await.unwrap();
    setup.sign("operator-1").await.unwrap();
    let message = signed_message(&setup, "operator-1.signed");
    assert!(setup.world().deliver(message));
    let outcome = setup.run("operator-2", change_operator([0x0c; 32])).await;
    assert_result(&outcome, OrderResult::Confirmed, &account(-1, [0x0c; 32]).to_string());
    let outcome = setup.submit_for("operator-1", 2).await.unwrap();
    assert_result(&outcome, OrderResult::Unknown, "it was changed again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_clock_sends_nothing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    setup.sign("deploy-1").await.unwrap();
    setup.world().clock.fetch_sub(61, Ordering::SeqCst);
    let error = setup.submit_for("deploy-1", 1).await.unwrap_err();
    assert!(format!("{error:#}").contains("future of the local clock"), "{error:#}");
    assert!(setup.world().broadcasts.is_empty());
    setup.world().clock.fetch_add(61, Ordering::SeqCst);
    assert_result(&setup.submit("deploy-1").await, OrderResult::Confirmed, "received");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_command_refuses_a_remote_vault_first() {
    let nowhere = PathBuf::from("/nonexistent");
    let files = TrustedFiles { quantum_identity: nowhere.clone(), owner_config: nowhere.clone() };
    let actions = [
        OwnerAction::Prepare(PrepareCmd {
            files: files.clone(),
            operation: "deposit-1".to_owned(),
            output: nowhere.clone(),
            valid_for: DEFAULT_VALIDITY_SECONDS,
            rescue: false,
            new_ledger: false,
            order: deposit(5),
        }),
        OwnerAction::Sign(SignCmd {
            files: files.clone(),
            request: nowhere.clone(),
            output: nowhere.clone(),
            new_ledger: false,
        }),
        OwnerAction::Submit(SubmitCmd { files, signed: nowhere, wait_seconds: 1 }),
    ];
    for action in actions {
        let url = Zeroizing::new("hashicorp://127.0.0.1:1?api_token=secret".to_owned());
        let result = OwnerCmd { action }.run_with("/nonexistent", Some(url)).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("a vault in a local file") && !error.contains("secret"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_above_the_pools_balance_is_announced() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    for (operation, amount, less) in [("withdraw-1", 90, false), ("withdraw-2", 500, true)] {
        setup.prepare(operation, withdraw(amount)).await.unwrap();
        let path = setup.path(operation);
        let request: RequestFile = read_json(&path.join(REQUEST_FILE)).unwrap();
        let at = ReadPolicy::Historical((&request.checkpoint).into());
        let read = async |name: &str, address: &MsgAddressInt, params: &[u32]| {
            let provider = trusted.offline(path.join(name)).unwrap();
            provider.read_funded_account_with_config(address, params, &at).await.unwrap()
        };
        let wallet = read(WALLET_PROOF, &setup.wallet, &CONFIG_PARAMS_WITH_POLICY).await;
        let pool = read(POOL_PROOF, &setup.pool, &[]).await;
        let deadline = request.terms.deadline;
        let evaluated = trusted
            .evaluate(operation, &request.order, false, deadline, &wallet, Some(&pool))
            .unwrap();
        let now = seconds(&setup.clock()).unwrap();
        let text = screen(&trusted, operation, &evaluated, &wallet, "hash", now);
        assert_eq!(text.contains("the pool will pay less than requested"), less, "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_validity_starts_at_the_older_block_of_the_proof() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().shard_age = 40;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    let request: RequestFile = read_json(&setup.path("deploy-1").join(REQUEST_FILE)).unwrap();
    let block = setup.world().chain.now();
    assert_eq!(request.terms.deadline, block - 40 + DEFAULT_VALIDITY_SECONDS);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_with_other_code_is_refused() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    {
        let mut world = setup.world();
        let old = world.chain.get_account(&setup.wallet).unwrap().clone();
        let mut init = old.state_init().unwrap().clone();
        init.set_code(BuilderData::with_raw(vec![1], 8).unwrap().into_cell().unwrap());
        let now = world.chain.now();
        let value = CurrencyCollection::with_coins(500 * TOS);
        let other = Account::active(setup.wallet.clone(), value, 0, now, init, 0).unwrap();
        world.chain.set_account(setup.wallet.clone(), other);
        world.advance(60);
    }
    for rescue in [false, true] {
        let cmd = PrepareCmd { rescue, ..setup.prepare_cmd("other", "other", deposit(5)) };
        let error = prepare(&cmd, setup.clock()).await.unwrap_err().to_string();
        assert!(error.contains("unexpected deployed Quantum wallet code"), "{error}");
    }
}

/// A copy of a signed file under another operation id.
fn rename_signed(setup: &Setup, from: &str, to: &str) {
    let mut signed: SignedFile = read_json(&setup.path(&format!("{from}.signed"))).unwrap();
    signed.operation = to.to_owned();
    let text = serde_json::to_vec(&signed).unwrap();
    std::fs::write(setup.path(&format!("{to}.signed")), text).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_payment_has_one_operation_id() {
    let setup = Setup::new(Profile::MlDsa87).await;
    let friend = setup.friend();
    // The signatures of these three orders do not contain the operation id.
    for (operation, order) in
        [("deploy-1", deploy(100)), ("deposit-1", deposit(5)), ("pay-1", transfer(&friend, 5))]
    {
        setup.world().advance(60);
        setup.prepare(operation, order).await.unwrap();
        setup.sign(operation).await.unwrap();
        let named = format!("already signed as the operation {operation};");
        setup.edit_request(operation, |request| request["operation"] = "other".into());
        let cmd = setup.sign_cmd(operation, "other.signed");
        let records = setup.records("offline");
        let error = sign(&cmd, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap_err();
        assert!(error.to_string().contains(&named), "{error}");
        assert!(!cmd.output.exists());
        assert_eq!(setup.records("offline"), records);

        assert_eq!(setup.submit(operation).await.result, OrderResult::Confirmed);
        let renamed = format!("other-{operation}");
        rename_signed(&setup, operation, &renamed);
        let error = setup.submit_for(&renamed, 1).await.unwrap_err().to_string();
        assert!(error.contains(&named), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_name_submitted_for_a_payment_binds() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    for (operation, expected) in [
        ("used", OrderResult::Confirmed),
        ("open", OrderResult::Unknown),
        ("expired", OrderResult::Expired),
    ] {
        setup.world().advance(DEFAULT_VALIDITY_SECONDS);
        setup.world().lose_broadcasts = expected != OrderResult::Confirmed;
        setup.prepare(operation, transfer(&friend, 5)).await.unwrap();
        setup.sign(operation).await.unwrap();
        match expected {
            // Somebody else sent it, so this machine's ledger does not know the request.
            OrderResult::Confirmed => {
                let message = signed_message(&setup, &format!("{operation}.signed"));
                let mut world = setup.world();
                assert!(world.deliver(message));
                world.publish();
            }
            OrderResult::Expired => setup.world().advance(DEFAULT_VALIDITY_SECONDS),
            OrderResult::Unknown | OrderResult::Failed => {}
        }
        let first = format!("first-{operation}");
        rename_signed(&setup, operation, &first);
        let outcome = setup.submit_for(&first, 1).await.unwrap();
        assert_eq!(outcome.result, expected, "{outcome:?}");
        let error = setup.submit_for(operation, 1).await.unwrap_err().to_string();
        assert!(error.contains(&format!("signed as the operation {first};")), "{error}");
        assert_eq!(setup.submit_for(&first, 1).await.unwrap().result, expected);
    }
    // The name of the executed payment is used up; the one of the expired payment is free.
    let error = setup.prepare("first-used", transfer(&friend, 6)).await.unwrap_err().to_string();
    assert!(error.contains("already executed"), "{error}");
    setup.prepare("first-expired", transfer(&friend, 5)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_payment_sent_elsewhere_is_not_taken_under_the_name_of_another() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    assert_eq!(setup.run("pay-1", transfer(&friend, 5)).await.result, OrderResult::Confirmed);
    // A second payment is signed, and somebody else sends it.
    setup.world().advance(60);
    setup.prepare("pay-2", transfer(&friend, 7)).await.unwrap();
    setup.sign("pay-2").await.unwrap();
    {
        let message = signed_message(&setup, "pay-2.signed");
        let mut world = setup.world();
        assert!(world.deliver(message));
        world.publish();
    }
    let (records, sent) = (setup.records("online"), setup.world().broadcasts.len());
    let unchanged = || {
        assert_eq!(setup.records("online"), records);
        assert_eq!(setup.world().broadcasts.len(), sent);
    };

    // Its signed file under the name of the first payment: two payments, one name.
    rename_signed(&setup, "pay-2", "pay-1");
    let error = format!("{:#}", setup.submit_for("pay-1", 1).await.unwrap_err());
    assert!(error.contains("the operation pay-1 already names another request"), "{error}");
    unchanged();

    // One hash has one spelling: another one would not be compared with the proven state.
    let mut signed: SignedFile = read_json(&setup.path("pay-2.signed")).unwrap();
    let lowercase = signed.terms.authority_hash.clone();
    signed.terms.authority_hash = lowercase.to_uppercase();
    assert_ne!(signed.terms.authority_hash, lowercase);
    std::fs::write(setup.path("shouted.signed"), serde_json::to_vec(&signed).unwrap()).unwrap();
    for name in ["pay-1", "pay-2"] {
        signed.operation = name.to_owned();
        std::fs::write(setup.path("shouted.signed"), serde_json::to_vec(&signed).unwrap()).unwrap();
        let error = format!("{:#}", setup.submit_for("shouted", 1).await.unwrap_err());
        assert!(error.contains("authority hash must be in lowercase hex"), "{error}");
        unchanged();
    }

    // Under its own name it is taken in as history, and its result is read.
    assert_eq!(setup.submit_for("pay-2", 1).await.unwrap().result, OrderResult::Confirmed);
    assert_eq!(setup.records("online"), records + 1);
    assert_eq!(setup.world().broadcasts.len(), sent);
    // Its name is used up on this machine as well.
    std::fs::remove_dir_all(setup.path("pay-2")).unwrap();
    let error = setup.prepare("pay-2", transfer(&friend, 7)).await.unwrap_err().to_string();
    assert!(error.contains("already executed"), "{error}");
}
