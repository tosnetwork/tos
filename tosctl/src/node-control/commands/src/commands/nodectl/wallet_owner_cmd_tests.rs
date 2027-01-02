// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The three commands against the real wallet and pool code on the real
//! executor. Only the proof verifier and the RPC endpoint are stand-ins.
#![allow(clippy::await_holding_lock, reason = "the guard keeps forks apart from file locks")]

use super::super::{
    utils::test_vault::process_test_guard,
    wallet_self_pay_cmd::{
        CreateOptions, OnlyKey, RestoreCmd, Restored, RestoredAs, check_network, enroll_fixture,
        enroll_master_fixture, role_id, send_config_params, successor_fixture,
    },
};
use super::*;
use chain_block::{
    Account, BuilderData, ConfigParamEnum, CurrencyCollection, HashUpdate, IBitstring, OutAction,
    OutActions, Serializable, Transaction,
};
use contracts::{
    nominator::NominatorWrapperImpl,
    owner_orders::{PoolRecord, WALLET_SEND_MODE},
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    path::Component,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicI64, Ordering},
    },
};
use tos_sandbox::{Blockchain, MessageBuilder};

const TOS: u64 = 1_000_000_000;

fn private_directory() -> tempfile::TempDir {
    #[cfg(unix)]
    return tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    #[cfg(not(unix))]
    tempfile::tempdir().unwrap()
}

/// The stand-in for the proof verifier, as a program that can be started.
fn fake_verifier(directory: &Path) -> PathBuf {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/owner-orders/fake_verifier.py");
    #[cfg(unix)]
    let _ = directory;
    // A script is no program on Windows; a command file beside the other files starts it.
    #[cfg(windows)]
    let script = {
        let python = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|entry| entry.join("python.exe"))
            .find(|python| python.is_file())
            .expect("these tests need python.exe on PATH");
        let start = directory.join("fake-verifier.cmd");
        let line = format!("@\"{}\" \"{}\" %*\r\n", python.display(), script.display());
        std::fs::write(&start, line).unwrap();
        start
    };
    script
}

/// Nobody but the owner has any access to `file`. Windows has no such mode.
fn assert_private(file: &Path) {
    #[cfg(unix)]
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600, "{}", file.display());
    #[cfg(not(unix))]
    assert!(file.is_file(), "{}", file.display());
}

const GLOBAL_ID: i32 = 42;
const NAMESPACE: [u8; 32] = [0x42; 32];
const START: u32 = 1_800_000_000;
const OPERATOR: [u8; 32] = [0x0a; 32];
const NEW_OPERATOR: [u8; 32] = [0x0b; 32];

/// The attribute of every asynchronous test in this file: a runtime with a fixed number of
/// worker threads. The default is one worker per core, and a runtime starts its workers before
/// the test waits for `process_test_guard`, so on a host with many cores the waiting tests
/// together run the process out of memory mappings and it aborts at a thread start.
const TEST_RUNTIME: &str = r#"#[tokio::test(flavor = "multi_thread", worker_threads = 2)]"#;

/// `source` as the check below reads it: without comments and whitespace, with character
/// literals dropped and every string literal emptied except the name of the runtime flavor.
/// One space stays where it keeps two names apart. With each remaining byte comes the line
/// it stood on.
fn bare_code(source: &str) -> (String, Vec<usize>) {
    let chars: Vec<char> = source.chars().collect();
    let is = |at: usize, c: char| chars.get(at) == Some(&c);
    let named = |at: usize| chars.get(at).is_some_and(|c| c.is_alphanumeric() || *c == '_');
    let mut line = 1;
    let line_at: Vec<usize> = chars
        .iter()
        .map(|c| {
            let here = line;
            line += usize::from(*c == '\n');
            here
        })
        .collect();
    let (mut code, mut lines) = (String::new(), Vec::new());
    // `apart`: something was left out since the last kept character.
    let mut keep = |text: &str, from: usize, apart: bool| {
        let line = line_at.get(from).copied().unwrap_or_default();
        let name = |c: char| c.is_alphanumeric() || c == '_';
        if apart && code.ends_with(name) && text.starts_with(name) {
            code.push(' ');
            lines.push(line);
        }
        for c in text.chars() {
            code.push(if c.is_ascii() { c } else { '?' });
            lines.push(line);
        }
    };
    let (mut at, mut apart) = (0, false);
    while let Some(&c) = chars.get(at) {
        // A raw string starts with `r`, or `br`, then any number of `#`, then the quote.
        let hashes = chars.iter().skip(at + 1).take_while(|c| **c == '#').count();
        let prefix = at == 0 || !named(at - 1) || (is(at - 1, 'b') && (at == 1 || !named(at - 2)));
        let mut kept = false;
        if c == '/' && is(at + 1, '/') {
            while chars.get(at).is_some_and(|c| *c != '\n') {
                at += 1;
            }
        } else if c == '/' && is(at + 1, '*') {
            // Block comments nest.
            let mut depth = 0_usize;
            loop {
                if is(at, '/') && is(at + 1, '*') {
                    depth += 1;
                    at += 2;
                } else if is(at, '*') && is(at + 1, '/') {
                    depth -= 1;
                    at += 2;
                } else {
                    at += 1;
                }
                if depth == 0 || at >= chars.len() {
                    break;
                }
            }
        } else if c == '"' {
            let start = at;
            at += 1;
            while chars.get(at).is_some_and(|c| *c != '"') {
                at += if is(at, '\\') { 2 } else { 1 };
            }
            let text: String = chars.iter().take(at).skip(start + 1).collect();
            at += 1;
            keep(if text == "multi_thread" { "\"multi_thread\"" } else { "\"\"" }, start, apart);
            kept = true;
        } else if c == 'r' && prefix && is(at + 1 + hashes, '"') {
            let start = at;
            at += hashes + 2;
            while at < chars.len() && !(is(at, '"') && (1..=hashes).all(|n| is(at + n, '#'))) {
                at += 1;
            }
            at += hashes + 1;
            keep("\"\"", start, apart);
            kept = true;
        } else if c == '\'' && is(at + 1, '\\') {
            // An escaped character literal: the escaped character itself may be a quote.
            at += 3;
            while chars.get(at).is_some_and(|c| *c != '\'') {
                at += 1;
            }
            at += 1;
        } else if c == '\'' && is(at + 2, '\'') {
            at += 3;
        } else {
            if !c.is_whitespace() {
                keep(c.encode_utf8(&mut [0; 4]), at, apart);
                kept = true;
            }
            at += 1;
        }
        apart = !kept;
    }
    (code, lines)
}

/// What may follow the name `tokio` in this file: the test attribute in its one form, and the
/// parts of the library that the tests use. None of them starts a runtime.
const TOKIO_USES: [&str; 5] = [
    "tokio::test(flavor=\"multi_thread\",worker_threads=2)]",
    "tokio::io::",
    "tokio::net::",
    "tokio::spawn(",
    "tokio::time::",
];

/// The attributes that an asynchronous function may carry besides the test attribute.
const OTHER_ATTRIBUTES: [&str; 4] = ["#[allow(", "#[expect(", "#[cfg(", "#[ignore"];

/// What in `source` could start a runtime in another way than `TEST_RUNTIME`, with its line.
/// The name `tokio` may only begin one of `TOKIO_USES`, so the library cannot be imported
/// whole, renamed, or reached for its other test and runtime forms; the names of the runtime
/// types may not occur; and an asynchronous function may carry no attribute that could be
/// another test macro. Still passing: a runtime started by a helper or a macro defined in
/// another file, the library re-exported under another crate name, and a macro written in
/// this file that takes the listed attribute and generates another one or assembles a path
/// from fragments. The check reads this file only, and it is made against a slip, not
/// against code written to pass it.
fn other_runtimes(source: &str) -> Vec<String> {
    let (code, lines) = bare_code(source);
    let line = |at: usize| lines.get(at).copied().unwrap_or_default();
    let name = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    let mut tests = 0_usize;
    for (at, _) in code.match_indices("tokio") {
        let (before, rest) = code.split_at(at);
        if before.ends_with(name) || rest.strip_prefix("tokio").is_some_and(|c| c.starts_with(name))
        {
            continue;
        }
        match TOKIO_USES.iter().position(|allowed| rest.starts_with(allowed)) {
            Some(0) => tests += 1,
            Some(_) => {}
            None => found.push(format!("line {}: a use of tokio that is not listed", line(at))),
        }
    }
    if tests == 0 {
        found.push("no asynchronous test is left to check".to_owned());
    }
    for banned in ["Runtime", "new_multi_thread", "new_current_thread"] {
        for (at, _) in code.match_indices(banned) {
            found.push(format!("line {}: {banned}", line(at)));
        }
    }
    let test = format!("#[{}", TOKIO_USES[0]);
    for (at, _) in code.match_indices("async fn ") {
        // Every attribute of the function, from the nearest one outwards, behind its
        // visibility.
        let mut before = code.get(..at).unwrap_or_default().trim_end();
        if let Some(open) = before.rfind("pub(").filter(|_| before.ends_with(')')) {
            let scope = before.get(open + 4..before.len() - 1).unwrap_or_default();
            before =
                if scope.contains(')') { before } else { before.get(..open).unwrap_or(before) };
        }
        before = before.strip_suffix("pub").unwrap_or(before).trim_end();
        while before.ends_with(']') {
            let Some(open) = before.rfind("#[") else { break };
            let attribute = before.get(open..).unwrap_or_default();
            if attribute != test
                && !OTHER_ATTRIBUTES.iter().any(|other| attribute.starts_with(other))
            {
                found.push(format!("line {}: an attribute that is not listed", line(open)));
            }
            before = before.get(..open).unwrap_or_default().trim_end();
        }
    }
    found
}

#[test]
fn every_test_runtime_has_a_fixed_number_of_workers() {
    // The check tells the forms apart. Layout, comments and text in strings do not matter.
    let spread = "#[ tokio::test(\n    flavor = \"multi_thread\", // a comment\n    \
                  worker_threads = 2\n)]\npub(super) async fn spread() {}";
    let text = "/* #[tokio::test] */ let note = \"#[tokio::test] Runtime\"; let quote = '\"';";
    let uses = "use tokio::io::AsyncReadExt;\n#[allow(dead_code)]\nasync fn serve() {\n    \
                tokio::spawn(async {});\n    tokio_util::sync::CancellationToken::new();\n}";
    for accepted in [TEST_RUNTIME.to_owned(), format!("{text}\n{spread}\n{uses}\n{text}")] {
        assert_eq!(other_runtimes(&accepted), Vec::<String>::new(), "{accepted}");
    }
    for (refused, line) in [
        ("\n#[tokio::test(flavor = \"multi_thread\")]", "line 2: a use of tokio"),
        ("#[\n    tokio::test(flavor = \"multi_thread\")\n]", "line 2: a use of tokio"),
        ("#[tokio::test]", "line 1: a use of tokio"),
        ("#[tokio::main]", "line 1: a use of tokio"),
        ("use tokio::test as check;", "line 1: a use of tokio"),
        ("use tokio::{test as check};", "line 1: a use of tokio"),
        ("use tokio as t;", "line 1: a use of tokio"),
        ("use tokio::*;", "line 1: a use of tokio"),
        ("use tokio;", "line 1: a use of tokio"),
        ("use tokio::runtime as rt;", "line 1: a use of tokio"),
        ("use other::Runtime as Rt;", "line 1: Runtime"),
        ("\n\nrt::Builder::new_multi_thread()", "line 3: new_multi_thread"),
        ("#[check(flavor = \"multi_thread\")]\nasync fn a() {}", "line 1: an attribute"),
        ("#[t::test]\n#[allow(unused)]\npub(crate) async fn a() {}", "line 1: an attribute"),
    ] {
        let found = other_runtimes(&format!("{refused}\n{TEST_RUNTIME}"));
        assert!(found.iter().any(|fault| fault.starts_with(line)), "{refused}: {found:?}");
    }
    // A file without any test would pass every other rule.
    assert_eq!(other_runtimes("fn nothing() {}").len(), 1);

    let found = other_runtimes(include_str!("wallet_owner_cmd_tests.rs"));
    assert!(found.is_empty(), "use {TEST_RUNTIME} for these tests:\n{}", found.join("\n"));
}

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
    /// Accounts that no internal message reaches: what is sent to them is lost.
    unreachable: HashSet<String>,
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
            unreachable: HashSet::new(),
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
            let (_, mut transaction, out) = match self.chain.execute_one(message) {
                Ok(executed) => executed,
                Err(error) => {
                    eprintln!("not accepted: {error:?}");
                    continue;
                }
            };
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
            let lost = &self.unreachable;
            queue.extend(out.into_iter().filter(|message| {
                message.is_internal()
                    && !message.dst().is_some_and(|to| lost.contains(&to.to_string()))
            }));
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
            // A frozen account is proven like any other; one that does not exist is left
            // out, and the verifier answers that it does not exist.
            match state.status() {
                AccountStatus::AccStateActive
                | AccountStatus::AccStateUninit
                | AccountStatus::AccStateFrozen => {}
                AccountStatus::AccStateNonexist => continue,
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
        Self::with_master(profile, [0x5a; 32]).await
    }

    /// The wallet whose first keys `master` derives.
    async fn with_master(profile: Profile, master: [u8; 32]) -> Self {
        let guard = process_test_guard();
        crash::reset();
        let dir = private_directory();
        let path = |name: &str| dir.path().join(name);
        let vault_url =
            format!("file://{}?master_key={}", path("vault.json").display(), "ab".repeat(32));
        let pools = vec![PoolRecord {
            name: "main".to_owned(),
            initial_operator: account(-1, OPERATOR).to_string(),
        }];
        let (identity, network) = (path("identity.json"), (GLOBAL_ID, NAMESPACE));
        enroll_master_fixture(&vault_url, &identity, profile, network, pools, master)
            .await
            .unwrap();
        // Each machine has its own copy of the identity file, and changes only that one.
        for machine in ["online", "offline"] {
            std::fs::copy(path("identity.json"), path(&format!("{machine}-identity.json")))
                .unwrap();
        }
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
                    executable: fake_verifier(dir.path()),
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
            quantum_identity: self.path(&format!("{machine}-identity.json")),
            owner_config: self.path(&format!("{machine}.json")),
        }
    }

    fn identity(&self, machine: &str) -> serde_json::Value {
        let text = std::fs::read(self.path(&format!("{machine}-identity.json"))).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    /// New keys in the vault of the signing machine, and the public file that names them.
    async fn new_keys(&self, name: &str, seed: u8) -> PathBuf {
        let output = self.path(name);
        let identity = self.path("offline-identity.json");
        successor_fixture(&self.vault_url, &identity, &output, [seed; 32]).await.unwrap();
        output
    }

    /// Another signing machine: its own configuration, ledger, empty vault, and a copy of
    /// the identity file of `from`.
    fn machine(&self, name: &str, from: &str) -> (TrustedFiles, String) {
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.path("offline.json")).unwrap()).unwrap();
        config["ledger"] = self.path(&format!("{name}-ledger.json")).to_str().unwrap().into();
        std::fs::write(self.path(&format!("{name}.json")), serde_json::to_vec(&config).unwrap())
            .unwrap();
        let identity = self.path(&format!("{name}-identity.json"));
        std::fs::copy(self.path(&format!("{from}-identity.json")), &identity).unwrap();
        let vault = self.path(&format!("{name}-vault.json"));
        let url = format!("file://{}?master_key={}", vault.display(), "cd".repeat(32));
        (self.files(name), url)
    }

    /// Sign on a machine made by `machine`. Its first signature starts its ledger.
    async fn sign_on(
        &self,
        (files, vault): &(TrustedFiles, String),
        operation: &str,
    ) -> anyhow::Result<()> {
        let config: OwnerConfig = read_json(&files.owner_config).unwrap();
        let cmd = SignCmd {
            files: files.clone(),
            request: self.path(operation),
            output: self.path(&format!("{operation}.signed")),
            new_ledger: !config.ledger.exists(),
            recipient_identity: None,
            adopt_chain_state: false,
        };
        sign(&cmd, self.clock(), vault, |_| Ok(())).await
    }

    /// The real `new-keys` command on the signing machine: the words and the public file.
    async fn make_keys(&self, name: &str) -> (PathBuf, PathBuf) {
        let cmd = NewKeysCmd {
            quantum_identity: self.path("offline-identity.json"),
            mnemonic_backup_file: self.path(&format!("{name}.words")),
            output: self.path(name),
        };
        new_keys(&cmd, &self.vault_url).await.unwrap();
        (cmd.mnemonic_backup_file, cmd.output)
    }

    /// Make the online ledger forget what it prepared, as on a machine that only submits
    /// what another one prepared.
    fn forget_prepared(&self) {
        let path = self.path("online-ledger.json");
        let mut ledger: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        ledger.as_object_mut().unwrap().remove("prepared");
        std::fs::write(&path, serde_json::to_vec(&ledger).unwrap()).unwrap();
    }

    fn prepared(&self) -> Vec<(String, String)> {
        let text = std::fs::read(self.path("online-ledger.json")).unwrap();
        let ledger: serde_json::Value = serde_json::from_slice(&text).unwrap();
        let entries = ledger.get("prepared").and_then(|list| list.as_array()).cloned();
        entries
            .unwrap_or_default()
            .iter()
            .map(|entry| {
                let text = |field: &str| entry[field].as_str().unwrap().to_owned();
                (text("operation"), text("request_hash"))
            })
            .collect()
    }

    /// The wallet's stored fields, straight from the chain.
    fn stored(&self) -> WalletState {
        let world = self.world();
        let data = world.chain.get_account(&self.wallet).unwrap().get_data().unwrap();
        WalletState::read(data).unwrap()
    }

    /// The whole way of one order that the rescue key signs.
    async fn run_rescue(&self, operation: &str, order: OrderArgs) -> Outcome {
        self.world().advance(60);
        let cmd = PrepareCmd { rescue: true, ..self.prepare_cmd(operation, operation, order) };
        prepare(&cmd, self.clock()).await.unwrap();
        self.sign(operation).await.unwrap();
        self.submit(operation).await
    }

    /// What `prepare` answers to an order it does not take.
    async fn not_prepared(&self, operation: &str, order: OrderArgs, rescue: bool) -> String {
        self.world().advance(60);
        let cmd = PrepareCmd { rescue, ..self.prepare_cmd(operation, operation, order) };
        format!("{:#}", prepare(&cmd, self.clock()).await.expect_err("it was prepared"))
    }

    /// A control request for the wallet as it is, signed with the key of `role` although
    /// `prepare` and `sign` would refuse it: what the wallet itself does with it is the
    /// question. With the rescue role the signed file is written as `sign` writes it.
    async fn forced(&self, operation: &str, order: &OwnerOrder, role: PaymentRole) -> Message {
        let trusted = Trusted::load(&self.files("online"), self.clock()).unwrap();
        let stored = self.stored();
        let rescue = role == PaymentRole::Rescue;
        let terms = Terms {
            rescue,
            authority_hash: hex::encode(stored.authority.repr_hash().as_array()),
            epoch: stored.epoch,
            nonce: if rescue { stored.rescue_nonce } else { stored.primary_nonce },
            deadline: self.world().chain.now() + 600,
        };
        let rescue_terms = Terms { rescue: true, ..terms.clone() };
        let (built, _) = trusted
            .wallet
            .control_request(operation, order, &rescue_terms.parse().unwrap())
            .unwrap();
        let birth = trusted.wallet.birth();
        let request = wallet_self_pay::control(
            birth,
            role,
            &self.wallet,
            &stored.authority.repr_hash().as_array().to_owned(),
            terms.epoch,
            terms.nonce,
            terms.deadline,
            &built.control,
        )
        .unwrap();
        let store = SecretVaultBuilder::from_url(&self.vault_url).await.unwrap();
        let (signer_role, purpose, key, initial) = trusted.signing_key(role).unwrap();
        let id = key_id(&self.wallet.to_string(), signer_role, key, initial);
        let mut signer = vault::load_bound(&store, &id, signer_role, key).await.unwrap();
        let signature =
            signer.sign_bound(signer_role, key, purpose, request.repr_hash().as_array()).unwrap();
        let message = wallet_self_pay::external(
            birth.profile,
            role,
            self.wallet.clone(),
            request,
            &signature,
            None,
        )
        .unwrap();
        if rescue {
            let signed = SignedFile {
                schema: SIGNED_SCHEMA.to_owned(),
                operation: operation.to_owned(),
                order: order.clone(),
                terms,
                message_boc: STANDARD.encode(write_boc(&message).unwrap()),
            };
            let text = serde_json::to_vec(&signed).unwrap();
            std::fs::write(self.path(&format!("{operation}.signed")), text).unwrap();
        }
        Message::construct_from_cell(message).unwrap()
    }

    /// Remove the network's AUTH policy, or put it back.
    fn set_auth_policy(&self, installed: bool) {
        let mut world = self.world();
        let mut config = world.chain.config_params().clone();
        if installed {
            config.set_config(ConfigParamEnum::ConfigParamAny(48, policy(NAMESPACE))).unwrap();
        } else {
            let key = 48u32.write_to_new_cell().unwrap();
            config.config_params.remove(SliceData::load_builder(key).unwrap()).unwrap();
        }
        world.chain.set_config(config).unwrap();
        world.advance(60);
    }

    /// Change the wallet's stored fields behind its back, as no transaction of it could.
    fn overwrite(&self, change: impl FnOnce(&mut WalletState)) {
        let mut world = self.world();
        let old = world.chain.get_account(&self.wallet).unwrap().clone();
        let mut stored = WalletState::read(old.get_data().unwrap()).unwrap();
        change(&mut stored);
        let mut data = BuilderData::new();
        data.append_u8(stored.version).unwrap();
        data.append_u32(stored.seqno).unwrap();
        data.append_u32(stored.wallet_id).unwrap();
        data.append_u16(stored.retired).unwrap();
        data.append_u64(stored.epoch).unwrap();
        data.append_u64(stored.primary_nonce).unwrap();
        data.append_u64(stored.rescue_nonce).unwrap();
        data.checked_append_reference(stored.authority).unwrap();
        let mut init = old.state_init().unwrap().clone();
        init.set_data(data.into_cell().unwrap());
        let now = world.chain.now();
        let address = self.wallet.clone();
        let value = CurrencyCollection::with_coins(500 * TOS);
        let account = Account::active(address.clone(), value, 0, now, init, 0).unwrap();
        world.chain.set_account(address, account);
        world.advance(60);
    }

    /// Freeze the wallet's account as the storage phase does when the fees it owes exceed
    /// what it holds: the chain keeps only the hash of its state, which is returned.
    fn freeze_wallet(&self) -> String {
        let mut world = self.world();
        let mut account = world.chain.get_account(&self.wallet).unwrap().clone();
        account.try_freeze_for_transaction().unwrap();
        let hash = hex::encode(account.frozen_hash().unwrap().as_array());
        world.chain.set_account(self.wallet.clone(), account);
        world.advance(60);
        hash
    }

    /// Delete the wallet's account, as the storage phase does to a frozen account that
    /// owes too much.
    fn delete(&self) {
        let mut world = self.world();
        world.chain.set_account(self.wallet.clone(), Account::default());
        world.advance(60);
    }

    fn wallet_status(&self) -> AccountStatus {
        self.world().chain.get_account(&self.wallet).unwrap().status()
    }

    fn ledger_json(&self, machine: &str) -> serde_json::Value {
        let text = std::fs::read(self.path(&format!("{machine}-ledger.json"))).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    fn edit_ledger(&self, machine: &str, change: impl FnOnce(&mut serde_json::Value)) {
        let mut ledger = self.ledger_json(machine);
        change(&mut ledger);
        let path = self.path(&format!("{machine}-ledger.json"));
        std::fs::write(path, serde_json::to_vec(&ledger).unwrap()).unwrap();
    }

    /// The real `restore-state` command, with the kept file or from the online ledger.
    async fn restore_state(&self, kept: Option<&str>, output: &str) -> anyhow::Result<()> {
        let cmd = RestoreStateCmd {
            files: self.files("online"),
            wallet_state: kept.map(|name| self.path(name)),
            output: self.path(output),
        };
        restore_state(&cmd, self.clock()).await
    }

    /// Send funds to the wallet from another account, with the state that `restore-state`
    /// wrote. Whether the chain executed the message is returned.
    fn send_state(&self, file: &str) -> bool {
        let text = std::fs::read_to_string(self.path(file)).unwrap();
        let root = read_single_root_boc(STANDARD.decode(text).unwrap()).unwrap();
        let init = chain_block::StateInit::construct_from_cell(root).unwrap();
        let mut world = self.world();
        let (friend, wallet) = (world.friend.clone(), self.wallet.clone());
        let message =
            MessageBuilder::internal(&friend, &wallet, TOS).bounce(false).state_init(init);
        let executed = world.deliver(message.build());
        world.advance(60);
        executed
    }

    async fn keep_state(&self, name: &str) -> anyhow::Result<()> {
        let cmd = KeepStateCmd { files: self.files("online"), output: self.path(name) };
        keep_state(&cmd, self.clock()).await
    }

    /// A machine "shared": the online machine's configuration and identity file with the
    /// signing machine's ledger, for the commands that prepare and submit.
    fn share_the_signing_ledger(&self) {
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.path("online.json")).unwrap()).unwrap();
        config["ledger"] = self.path("offline-ledger.json").to_str().unwrap().into();
        std::fs::write(self.path("shared.json"), serde_json::to_vec(&config).unwrap()).unwrap();
        std::fs::copy(self.path("online-identity.json"), self.path("shared-identity.json"))
            .unwrap();
    }

    /// Sign after the owner has decided to go on from the state the chain shows.
    async fn sign_adopting(&self, operation: &str) -> anyhow::Result<()> {
        let output = format!("{operation}.signed");
        let cmd = SignCmd { adopt_chain_state: true, ..self.sign_cmd(operation, &output) };
        sign(&cmd, self.clock(), &self.vault_url, |_| Ok(())).await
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
            recipient_identity: None,
            adopt_chain_state: false,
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
            signed: Some(self.path(&format!("{operation}.signed"))),
            wait_seconds,
            expect_request: None,
            no_broadcast: false,
            request: None,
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

    /// The whole way of one order after a request that was signed past this machine's
    /// ledger: the signer stops, and goes on when the owner has decided.
    async fn run_after_a_request_made_elsewhere(
        &self,
        operation: &str,
        order: OrderArgs,
    ) -> Outcome {
        self.world().advance(60);
        self.prepare(operation, order).await.unwrap();
        let error = self.refused(operation).await;
        assert!(error.contains("were not signed with this ledger"), "{error}");
        assert!(error.contains("--adopt-chain-state"), "{error}");
        self.sign_adopting(operation).await.unwrap();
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

fn migrate(successor: &Path, policy: u8) -> OrderArgs {
    OrderArgs::Migrate { successor: successor.to_owned(), policy }
}

/// The migration order that the public file of new keys names.
fn migration(successor: &Path, policy: u8) -> OwnerOrder {
    let keys: Successor = read_json(successor).unwrap();
    OwnerOrder::Migrate { primary_key: keys.primary_key, rescue_key: keys.rescue_key, policy }
}

fn transfer(to: &MsgAddressInt, tos: u64) -> OrderArgs {
    OrderArgs::Transfer { to: Some(to.to_string()), to_identity: None, amount_nanotos: tos * TOS }
}

#[track_caller]
fn assert_result(outcome: &Outcome, result: OrderResult, detail: &str) {
    assert_eq!(outcome.result, result, "{outcome:?}");
    assert!(outcome.detail.contains(detail), "{outcome:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_wallet_versions_pay_and_deploy() {
    for profile in [Profile::MlDsa44, Profile::MlDsa65] {
        let setup = Setup::new(profile).await;
        assert_result(&setup.deploy().await, OrderResult::Confirmed, "received");
        let recipient = setup.friend();
        let outcome = setup.run("pay-1", transfer(&recipient, 3)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 3.000000000 TOS");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proofs_must_be_for_this_wallet_and_this_pool() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    // The online machine leaves the pool's proof out, or puts another one there.
    let proof = setup.path("deposit-1").join(POOL_PROOF);
    std::fs::rename(&proof, setup.path("moved")).unwrap();
    assert!(setup.refused("deposit-1").await.contains("the proof of the pool does not hold"));
    let other = setup.path("deposit-1").join(WALLET_PROOF);
    #[cfg(unix)]
    std::os::unix::fs::symlink(other, &proof).unwrap();
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&proof).unwrap();
        for entry in other.read_dir().unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), proof.join(entry.file_name())).unwrap();
        }
    }
    assert!(setup.refused("deposit-1").await.contains("the proof of the pool does not hold"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn money_network_and_wallet_state_are_checked_before_signing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    let error = setup.prepare("deposit-1", deposit(900)).await.unwrap_err().to_string();
    assert!(error.contains("for payment and fees"), "{error}");
    let error = setup.prepare("deploy-2", deploy(10)).await.unwrap_err().to_string();
    assert!(error.contains("already deployed"), "{error}");
    let error = setup.prepare("pay", transfer(&account(0, [0x31; 32]), 1)).await.unwrap_err();
    assert!(error.to_string().contains("is paid by --to-identity"), "{error}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

    // The wallet's keys were replaced behind this identity file, which knows them neither
    // as its current authority nor as a candidate.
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
    setup.overwrite(|stored| {
        stored.epoch += 1;
        stored.primary_nonce = 0;
        stored.rescue_nonce = 0;
        stored.authority = authority;
    });
    for rescue in [false, true] {
        let error = setup.not_prepared("new", deposit(5), rescue).await;
        assert!(error.contains("obeys other keys than the current ones"), "{error}");
    }
    assert!(setup.identity("online").get("current").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
        assert_private(&setup.path(file));
    }
    // An existing output is never replaced.
    let error = setup.sign("deploy-1").await.unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
        "pause".to_owned(),
        "lock".to_owned(),
        "migrate --successor keys.json --policy 1".to_owned(),
        "migrate --successor keys.json --policy 2".to_owned(),
    ] {
        assert!(parse(&tail).is_ok(), "{tail}");
    }
    for tail in [
        "deposit --pool main --amount-nanotos 0".to_owned(),
        "upgrade --pool main".to_owned(),
        // A migration names its policy, and there are two.
        "migrate --successor keys.json".to_owned(),
        "migrate --successor keys.json --policy 0".to_owned(),
        "migrate --successor keys.json --policy 3".to_owned(),
    ] {
        assert!(parse(&tail).is_err(), "{tail}");
    }
    let keys = "owner new-keys --quantum-identity i --mnemonic-backup-file w --output k";
    assert!(Cli::try_parse_from(keys.split_whitespace()).is_ok());
    let keep = "owner keep-state --quantum-identity i --owner-config c --output s";
    assert!(Cli::try_parse_from(keep.split_whitespace()).is_ok());
    let check = "owner check-identity --quantum-identity i";
    assert!(Cli::try_parse_from(check.split_whitespace()).is_ok());
    // The check takes one public file and has no use for anything else.
    for more in ["--owner-config c", "--output o", "--pool-info p"] {
        assert!(Cli::try_parse_from(format!("{check} {more}").split_whitespace()).is_err());
    }
    assert!(Cli::try_parse_from("owner check-identity".split_whitespace()).is_err());
    let restore = "owner restore-state --quantum-identity i --owner-config c --output s";
    assert!(Cli::try_parse_from(restore.split_whitespace()).is_ok());
    let with = format!("{restore} --wallet-state kept.json");
    assert!(Cli::try_parse_from(with.split_whitespace()).is_ok());
    let sign = "owner sign --quantum-identity i --owner-config c --request d --output s";
    let parse = |tail: &str| Cli::try_parse_from(format!("{sign} {tail}").split_whitespace());
    assert!(parse("--adopt-chain-state").is_ok());
    assert!(parse("--new-ledger").is_ok());
    // A new ledger starts from the chain's state by itself.
    assert!(parse("--new-ledger --adopt-chain-state").is_err());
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

/// A path as the commands show it. Windows separates names with a backslash, which is
/// shown escaped.
fn shown_path(path: &Path) -> String {
    let path = path.display().to_string();
    if cfg!(windows) { path.replace('/', "\\").replace('\\', r"\\") } else { path }
}

/// The same place as a path that starts at the current directory.
fn relative(path: &Path) -> PathBuf {
    let names = |path: &Path| -> PathBuf {
        let path = path.canonicalize().unwrap();
        path.components().filter(|part| matches!(part, Component::Normal(_))).collect()
    };
    let here = names(&std::env::current_dir().unwrap());
    here.components().map(|_| "..").collect::<PathBuf>().join(names(path))
}

fn signed_message(setup: &Setup, name: &str) -> Message {
    let signed: SignedFile = read_json(&setup.path(name)).unwrap();
    let bytes = STANDARD.decode(&signed.message_boc).unwrap();
    Message::construct_from_cell(read_single_root_boc(bytes).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

// Windows takes no name with a control character.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[cfg(unix)]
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

#[cfg(windows)]
#[test]
fn only_a_regular_file_is_read() {
    let dir = tempfile::tempdir().unwrap();
    for path in [dir.path().to_owned(), PathBuf::from(r"\\.\NUL"), dir.path().join("NUL")] {
        assert!(read_json::<serde_json::Value>(&path).is_err(), "{}", path.display());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
            recipient_identity: None,
            adopt_chain_state: false,
        }),
        OwnerAction::Submit(SubmitCmd {
            files,
            signed: Some(nowhere),
            wait_seconds: 1,
            expect_request: None,
            no_broadcast: false,
            request: None,
        }),
    ];
    for action in actions {
        let url = Zeroizing::new("hashicorp://127.0.0.1:1?api_token=secret".to_owned());
        let result = OwnerCmd { action }.run_with("/nonexistent", Some(url)).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("a vault in a local file") && !error.contains("secret"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_validity_starts_at_the_older_block_of_the_proof() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.world().shard_age = 40;
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    let request: RequestFile = read_json(&setup.path("deploy-1").join(REQUEST_FILE)).unwrap();
    let block = setup.world().chain.now();
    assert_eq!(request.terms.deadline, block - 40 + DEFAULT_VALIDITY_SECONDS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
            OrderResult::Unknown
            | OrderResult::Failed
            | OrderResult::Already
            | OrderResult::Open => {}
        }
        let first = format!("first-{operation}");
        // The request was prepared on another machine; this one has no name for it yet.
        setup.forget_prepared();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    setup.forget_prepared();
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

#[track_caller]
fn assert_authority(identity: &serde_json::Value, section: &str, keys: &Path, policy: u8) {
    let keys: Successor = read_json(keys).unwrap();
    let authority = match section {
        "current" => &identity["current"],
        _ => &identity["candidate"]["authority"],
    };
    assert_eq!(authority["primary_key"], keys.primary_key, "{identity}");
    assert_eq!(authority["rescue_key"], keys.rescue_key, "{identity}");
    assert_eq!(authority["policy"], policy, "{identity}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keys_take_over_at_the_same_address_and_withdraw() {
    new_keys_take_over_at_the_same_address_and_withdraw_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keys_take_over_at_the_same_address_and_withdraw_mldsa65() {
    new_keys_take_over_at_the_same_address_and_withdraw_with(Profile::MlDsa65).await;
}

async fn new_keys_take_over_at_the_same_address_and_withdraw_with(profile: Profile) {
    let setup = Setup::new(profile).await;
    setup.deploy().await;
    let before = setup.stored();
    let first = setup.identity("online");
    let keys = setup.new_keys("keys-2", 0x61).await;

    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let after = setup.stored();
    assert_eq!(
        (after.epoch, after.primary_nonce, after.rescue_nonce, after.seqno, after.retired),
        (before.epoch + 1, 0, 0, 0, before.retired)
    );
    // The machine that read the result names the new authority as the current one. The
    // initial one, which fixes the address, is as it was.
    let online = setup.identity("online");
    assert_authority(&online, "current", &keys, 1);
    assert!(online.get("candidate").is_none(), "{online}");
    for field in ["address", "primary_key", "rescue_key", "wallet_id"] {
        assert_eq!(online[field], first[field]);
    }
    assert_ne!(online["current"]["primary_key"], online["primary_key"]);
    // The signing machine has seen no proof of it yet.
    let offline = setup.identity("offline");
    assert!(offline.get("current").is_none(), "{offline}");
    assert_eq!(offline["candidate"]["operation"], "migrate-1");
    assert_authority(&offline, "candidate", &keys, 1);

    // The new daily key withdraws. The proof of the request settles the signing machine.
    let wallet = setup.world().balance(&setup.wallet);
    let outcome = setup.run("withdraw-1", withdraw(30)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    assert!(setup.world().balance(&setup.wallet) > wallet + u128::from(29 * TOS));
    let offline = setup.identity("offline");
    assert_authority(&offline, "current", &keys, 1);
    assert!(offline.get("candidate").is_none(), "{offline}");
    assert_eq!(offline["address"], setup.wallet.to_string());

    // So does the new rescue key, and the result of the migration reads the same again.
    let friend = setup.friend();
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    let sent = setup.world().broadcasts.len();
    let outcome = setup.submit("migrate-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "later transactions moved the counters");
    assert_eq!(setup.world().broadcasts.len(), sent);
    assert_authority(&setup.identity("online"), "current", &keys, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_new_keys_command_makes_keys_that_a_migration_installs() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let cmd = NewKeysCmd {
        quantum_identity: setup.path("offline-identity.json"),
        mnemonic_backup_file: setup.path("new-words"),
        output: setup.path("new-keys"),
    };
    new_keys(&cmd, &setup.vault_url).await.unwrap();
    let words = std::fs::read_to_string(&cmd.mnemonic_backup_file).unwrap();
    assert_eq!(words.split(' ').count(), 24);
    assert_private(&cmd.mnemonic_backup_file);
    let keys: Successor = read_json(&cmd.output).unwrap();
    assert_eq!(keys.address, setup.wallet.to_string());
    let first = setup.identity("offline");
    assert_ne!(keys.primary_key, first["primary_key"]);
    assert_ne!(keys.rescue_key, first["rescue_key"]);
    // The public file holds two public keys and nothing of the words.
    let public = std::fs::read_to_string(&cmd.output).unwrap();
    assert!(words.split(' ').all(|word| word.len() < 3 || !public.contains(&format!(" {word} "))));
    // Neither file is written over, and the identity file is as it was.
    let error = new_keys(&cmd, &setup.vault_url).await.unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(setup.identity("offline"), first);
    assert!(new_keys(&cmd, "hashicorp://vault.example").await.is_err());

    // The present keys are still in the vault beside the new ones: they sign the migration.
    let outcome = setup.run("migrate-1", migrate(&cmd.output, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paused_daily_key_comes_back_only_with_a_migration() {
    a_paused_daily_key_comes_back_only_with_a_migration_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paused_daily_key_comes_back_only_with_a_migration_mldsa65() {
    a_paused_daily_key_comes_back_only_with_a_migration_with(Profile::MlDsa65).await;
}

async fn a_paused_daily_key_comes_back_only_with_a_migration_with(profile: Profile) {
    let setup = Setup::new(profile).await;
    setup.deploy().await;
    let before = setup.stored();
    let outcome = setup.run("pause-1", OrderArgs::Pause).await;
    assert_result(&outcome, OrderResult::Confirmed, "the daily key is paused");
    let after = setup.stored();
    assert_eq!(
        (after.epoch, after.primary_nonce, after.rescue_nonce, after.seqno, after.retired),
        (before.epoch + 1, 0, 0, before.seqno + 1, before.retired)
    );
    let online = setup.identity("online");
    assert_eq!(online["current"]["policy"], 2);
    assert_eq!(online["current"]["primary_key"], online["primary_key"]);
    assert_eq!(online["current"]["rescue_key"], online["rescue_key"]);

    // The daily key signs nothing now; the tool says so, and the wallet agrees.
    let error = setup.not_prepared("deposit-1", deposit(5), false).await;
    assert!(error.contains("the daily key of this wallet is paused"), "{error}");
    let friend = setup.friend();
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    // A second pause would change nothing.
    let error = setup.not_prepared("pause-2", OrderArgs::Pause, false).await;
    assert!(error.contains("already in that state"), "{error}");

    let keys = setup.new_keys("keys-2", 0x62).await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    assert_authority(&setup.identity("online"), "current", &keys, 1);
    let outcome = setup.run("withdraw-1", withdraw(30)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    assert_authority(&setup.identity("offline"), "current", &keys, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_wallet_takes_only_a_rescue_only_migration() {
    a_locked_wallet_takes_only_a_rescue_only_migration_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_wallet_takes_only_a_rescue_only_migration_mldsa65() {
    a_locked_wallet_takes_only_a_rescue_only_migration_with(Profile::MlDsa65).await;
}

async fn a_locked_wallet_takes_only_a_rescue_only_migration_with(profile: Profile) {
    let setup = Setup::new(profile).await;
    setup.deploy().await;
    let before = setup.stored();
    let bit = profile.retired_bit();
    let outcome = setup.run("lock-1", OrderArgs::Lock).await;
    assert_result(&outcome, OrderResult::Confirmed, "locked for good");
    let after = setup.stored();
    assert_eq!(
        (after.epoch, after.primary_nonce, after.rescue_nonce, after.seqno, after.retired),
        (before.epoch + 1, 0, 0, before.seqno, before.retired | bit)
    );
    assert_eq!(after.authority, before.authority);
    // The keys are the same, so the identity file has nothing new to name.
    let online = setup.identity("online");
    assert!(online.get("current").is_none() && online.get("candidate").is_none(), "{online}");
    let error = setup.not_prepared("deposit-1", deposit(5), false).await;
    assert!(error.contains("the daily algorithm of this wallet is locked"), "{error}");
    let error = setup.not_prepared("lock-2", OrderArgs::Lock, false).await;
    assert!(error.contains("already in that state"), "{error}");

    // A migration to policy 1 is not prepared, and the wallet refuses one that is signed
    // all the same: it keeps its keys, and only its epoch moves.
    let keys = setup.new_keys("keys-2", 0x63).await;
    let error = setup.not_prepared("migrate-1", migrate(&keys, 1), false).await;
    assert!(error.contains("only policy 2 can be installed"), "{error}");
    setup.world().advance(60);
    setup.forced("migrate-1", &migration(&keys, 1), PaymentRole::Rescue).await;
    let outcome = setup.submit("migrate-1").await;
    assert_result(&outcome, OrderResult::Failed, "refused the operation: exit code 1813");
    let failed = setup.stored();
    assert_eq!(failed.authority, before.authority);
    assert_eq!((failed.epoch, failed.retired), (before.epoch + 2, before.retired | bit));
    let online = setup.identity("online");
    assert!(online.get("current").is_none() && online.get("candidate").is_none(), "{online}");

    // The refused migration was signed past the ledger, so the signer asks first.
    let outcome = setup.run_after_a_request_made_elsewhere("migrate-2", migrate(&keys, 2)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    assert_authority(&setup.identity("online"), "current", &keys, 2);
    assert_eq!(setup.stored().retired, before.retired | bit);
    // Only the new rescue key withdraws.
    let error = setup.not_prepared("withdraw-0", withdraw(30), false).await;
    assert!(error.contains("paused"), "{error}");
    let outcome = setup.run_rescue("withdraw-1", withdraw(30)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    assert_authority(&setup.identity("offline"), "current", &keys, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_migration_promotes_nothing_and_keeps_the_old_keys() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let before = setup.stored();
    let keys = setup.new_keys("keys-2", 0x64).await;
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    assert_authority(&setup.identity("offline"), "candidate", &keys, 1);
    // The network withdraws its AUTH policy before the request arrives. The wallet uses
    // the request, moves to the next epoch, resets its nonces, and keeps its keys.
    setup.set_auth_policy(false);
    let outcome = setup.submit("migrate-1").await;
    assert_result(&outcome, OrderResult::Failed, "refused the operation");
    assert!(outcome.detail.contains("as before"), "{outcome:?}");
    let after = setup.stored();
    assert_eq!(after.authority, before.authority);
    assert_eq!(
        (after.epoch, after.primary_nonce, after.rescue_nonce, after.seqno),
        (before.epoch + 1, 0, 0, before.seqno)
    );
    let online = setup.identity("online");
    assert!(online.get("current").is_none() && online.get("candidate").is_none(), "{online}");
    // Read again, it is the same failure.
    assert_eq!(setup.submit("migrate-1").await.result, OrderResult::Failed);

    // The signing machine learns it from the next proof: its candidate goes, its current
    // authority and the old keys stay, and they still sign.
    setup.set_auth_policy(true);
    assert_authority(&setup.identity("offline"), "candidate", &keys, 1);
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let offline = setup.identity("offline");
    assert!(offline.get("current").is_none() && offline.get("candidate").is_none(), "{offline}");
    let friend = setup.friend();
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");

    // A migration to policy 1 without the AUTH policy is not even prepared.
    setup.set_auth_policy(false);
    let error = setup.not_prepared("migrate-2", migrate(&keys, 1), false).await;
    assert!(error.contains("needs the network's AUTH policy"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_candidate_is_kept_before_anything_is_sent_and_dropped_on_expiry() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x65).await;
    setup.world().advance(60);
    setup.world().lose_broadcasts = true;
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    let outcome = setup.submit_for("migrate-1", 1).await.unwrap();
    assert_result(&outcome, OrderResult::Unknown, "has not used the request yet");
    for machine in ["online", "offline"] {
        let identity = setup.identity(machine);
        assert!(identity.get("current").is_none(), "{identity}");
        assert_authority(&identity, "candidate", &keys, 1);
        assert_eq!(identity["candidate"]["operation"], "migrate-1");
    }
    // While it may still execute, no other request of the rescue key is signed.
    setup.world().advance(60);
    let friend = setup.friend();
    let error = setup.not_prepared("pay-1", transfer(&friend, 3), true).await;
    assert!(error.contains("signed for the operation migrate-1"), "{error}");

    // Proven expired, it leaves no candidate behind.
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    let outcome = setup.submit_for("migrate-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Expired, "{outcome:?}");
    let online = setup.identity("online");
    assert!(online.get("current").is_none() && online.get("candidate").is_none(), "{online}");
    setup.world().lose_broadcasts = false;
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_that_cannot_sign_are_not_installed() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x66).await;
    let good: Successor = read_json(&keys).unwrap();
    let write = |name: &str, change: &dyn Fn(&mut Successor)| {
        let mut successor = good.clone();
        change(&mut successor);
        let path = setup.path(&format!("{name}.keys"));
        std::fs::write(&path, serde_json::to_vec(&successor).unwrap()).unwrap();
        path
    };
    let flip = |key: &str| {
        let last = if key.ends_with('0') { "1" } else { "0" };
        format!("{}{last}", &key[..key.len() - 1])
    };

    // An all-zero rescue key is no key. Neither machine takes it.
    let zero = write("zero", &|successor| successor.rescue_key = "00".repeat(32));
    for policy in [1, 2] {
        let error = setup.not_prepared("migrate-0", migrate(&zero, policy), false).await;
        assert!(error.contains("the new rescue key is all zero"), "{error}");
    }
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    let request = setup.path("migrate-1").join(REQUEST_FILE);
    let original = std::fs::read(&request).unwrap();
    setup.edit_request("migrate-1", |request| {
        request["order"]["migrate"]["rescue_key"] = "00".repeat(32).into();
    });
    let error = setup.refused("migrate-1").await;
    assert!(error.contains("the new rescue key is all zero"), "{error}");
    std::fs::write(&request, original).unwrap();

    // A mistyped key of either role is a key that nobody holds. The online machine cannot
    // know; the signing machine finds no private key for it, and signs nothing.
    let other = write("other-wallet", &|successor| successor.address = setup.friend().to_string());
    let error = setup.not_prepared("migrate-2", migrate(&other, 1), false).await;
    assert!(error.contains("made for another wallet"), "{error}");
    for (name, role, policy) in [
        ("wrong-rescue", "rescue", 1),
        ("wrong-rescue-2", "rescue", 2),
        ("wrong-daily", "daily", 1),
    ] {
        let wrong = write(name, &|successor| match role {
            "rescue" => successor.rescue_key = flip(&good.rescue_key),
            _ => successor.primary_key = flip(&good.primary_key),
        });
        setup.world().advance(60);
        setup.prepare(name, migrate(&wrong, policy)).await.unwrap();
        let error = setup.refused(name).await;
        assert!(
            error.contains(&format!("no private key for the new {role} key")),
            "{name}: {error}"
        );
        let offline = setup.identity("offline");
        assert!(offline.get("candidate").is_none(), "{offline}");
    }
    // The keys of the other role alone do not pass either: the new keys of another draw.
    let second = setup.new_keys("keys-3", 0x67).await;
    let second: Successor = read_json(&second).unwrap();
    let mixed = write("mixed", &|successor| successor.rescue_key = second.rescue_key.clone());
    setup.world().advance(60);
    setup.prepare("mixed", migrate(&mixed, 1)).await.unwrap();
    // Both keys are held here, so this authority can be installed.
    setup.sign("mixed").await.unwrap();

    // The true file is signed.
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    let outcome = setup.run("migrate-3", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_rescue_key_changes_the_wallet() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x68).await;
    let before = setup.stored();
    for (name, order, args) in [
        ("pause-1", OwnerOrder::Pause, OrderArgs::Pause),
        ("lock-1", OwnerOrder::Lock, OrderArgs::Lock),
        ("migrate-1", migration(&keys, 1), migrate(&keys, 1)),
    ] {
        // `prepare` asks for the rescue key whether --rescue is given or not.
        setup.world().advance(60);
        setup.prepare(name, args).await.unwrap();
        let request: RequestFile = read_json(&setup.path(name).join(REQUEST_FILE)).unwrap();
        assert!(request.terms.rescue, "{name}");
        // A request for the daily key is not signed.
        setup.edit_request(name, |request| request["terms"]["rescue"] = false.into());
        let error = setup.refused(name).await;
        assert!(error.contains("from the rescue key only"), "{name}: {error}");
        // And the wallet itself takes none: the message leaves no trace.
        let message = setup.forced(name, &order, PaymentRole::Primary).await;
        assert!(!setup.world().deliver(message), "{name}");
        let now = setup.stored();
        assert_eq!((now.epoch, now.retired), (before.epoch, before.retired), "{name}");
        assert_eq!(now.authority, before.authority, "{name}");
    }
    // The same three, signed by the rescue key, are taken.
    let message = setup.forced("pause-9", &OwnerOrder::Pause, PaymentRole::Rescue).await;
    assert!(setup.world().deliver(message));
    assert_eq!(setup.stored().epoch, before.epoch + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_asks_for_its_own_words() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("lock-1", OrderArgs::Lock).await.unwrap();
    // The operation id alone does not sign a lock.
    let asked = Mutex::new(Vec::new());
    let only_id = |expected: &str| {
        asked.lock().unwrap().push(expected.to_owned());
        ensure!(expected == "lock-1", "the answer was not {expected}");
        Ok(())
    };
    let cmd = setup.sign_cmd("lock-1", "lock-1.signed");
    let records = setup.records("offline");
    let error = sign(&cmd, setup.clock(), &setup.vault_url, only_id).await.unwrap_err();
    assert!(error.to_string().contains(LOCK_ANSWER), "{error}");
    assert_eq!(*asked.lock().unwrap(), [LOCK_ANSWER]);
    assert!(!cmd.output.exists());
    assert_eq!(setup.records("offline"), records);

    asked.lock().unwrap().clear();
    let both = |expected: &str| {
        asked.lock().unwrap().push(expected.to_owned());
        Ok(())
    };
    sign(&cmd, setup.clock(), &setup.vault_url, both).await.unwrap();
    assert_eq!(*asked.lock().unwrap(), [LOCK_ANSWER, "lock-1"]);
    // The words are not a name an operation can have, so one answer never serves as both.
    assert!(check_name(LOCK_ANSWER, "the operation id").is_err());

    // No other operation asks for them.
    asked.lock().unwrap().clear();
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    setup.prepare("pause-1", OrderArgs::Pause).await.unwrap();
    let cmd = setup.sign_cmd("pause-1", "pause-1.signed");
    sign(&cmd, setup.clock(), &setup.vault_url, both).await.unwrap();
    assert_eq!(*asked.lock().unwrap(), ["pause-1"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_that_was_there_already_is_not_confirmed() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
    // A second pause is signed past the tool. The wallet executes it, and it changes
    // nothing but the epoch: that is not a confirmed pause.
    setup.world().advance(60);
    setup.forced("pause-2", &OwnerOrder::Pause, PaymentRole::Rescue).await;
    let outcome = setup.submit("pause-2").await;
    assert_result(&outcome, OrderResult::Already, "already in that state before this request");
    assert_eq!(setup.identity("online")["current"]["policy"], 2);

    let locked = setup.run_after_a_request_made_elsewhere("lock-1", OrderArgs::Lock).await;
    assert_eq!(locked.result, OrderResult::Confirmed);
    setup.world().advance(60);
    setup.forced("lock-2", &OwnerOrder::Lock, PaymentRole::Rescue).await;
    let outcome = setup.submit("lock-2").await;
    assert_result(&outcome, OrderResult::Already, "already in that state before this request");

    // The same keys and policy again.
    let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
    let current = authority_record(&trusted.current);
    let same = Successor {
        schema: SUCCESSOR_SCHEMA.to_owned(),
        address: setup.wallet.to_string(),
        primary_key: current.primary_key,
        rescue_key: current.rescue_key,
    };
    std::fs::write(setup.path("same"), serde_json::to_vec(&same).unwrap()).unwrap();
    let error = setup.not_prepared("migrate-1", migrate(&setup.path("same"), 2), false).await;
    assert!(error.contains("already in that state"), "{error}");
    setup.world().advance(60);
    setup.forced("migrate-2", &migration(&setup.path("same"), 2), PaymentRole::Rescue).await;
    let outcome = setup.submit("migrate-2").await;
    assert_result(&outcome, OrderResult::Already, "already in that state before this request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_state_from_before_the_next_proof_decides() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x69).await;
    setup.world().lose_broadcasts = true;
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    setup.submit_for("migrate-1", 1).await.unwrap();
    {
        let message = signed_message(&setup, "migrate-1.signed");
        let mut world = setup.world();
        assert!(world.deliver(message));
        world.advance(60);
    }
    // This machine lost what it read before the request was sent, as a machine has that
    // did not send it. It cannot compare, and confirms nothing.
    let path = setup.path("online-ledger.json");
    let mut ledger: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for record in ledger["records"].as_array_mut().unwrap() {
        if record["operation"] == "migrate-1" {
            assert!(record.as_object_mut().unwrap().remove("before").is_some());
        }
    }
    std::fs::write(&path, serde_json::to_vec(&ledger).unwrap()).unwrap();
    let outcome = setup.submit("migrate-1").await;
    assert_result(&outcome, OrderResult::Unknown, "did not read the wallet's state before");
    let online = setup.identity("online");
    assert!(online.get("current").is_none(), "{online}");
    assert_authority(&online, "candidate", &keys, 1);

    // The next proof shows the wallet with exactly the candidate's authority in a later
    // epoch, and settles both machines.
    setup.world().lose_broadcasts = false;
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    for machine in ["online", "offline"] {
        let identity = setup.identity(machine);
        assert_authority(&identity, "current", &keys, 1);
        assert!(identity.get("candidate").is_none(), "{identity}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_authority_voids_the_requests_signed_before_it() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    // A deposit is signed with the daily key and not sent.
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    let pool = setup.world().balance(&setup.pool);
    // The pause leaves the daily slot alone, so it is signed beside the open deposit.
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);

    // The deposit cannot execute any more, and nothing is sent for it.
    let sent = setup.world().broadcasts.len();
    let outcome = setup.submit_for("deposit-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
    assert_eq!(setup.world().broadcasts.len(), sent);
    assert_eq!(setup.world().balance(&setup.pool), pool);
    // Its name stays taken, as that of the pause does; another name is free at once.
    for (name, order) in [("deposit-1", deposit(5)), ("pause-1", deposit(5))] {
        setup.world().advance(60);
        let cmd = PrepareCmd { rescue: true, ..setup.prepare_cmd(name, "again", order) };
        let error = format!("{:#}", prepare(&cmd, setup.clock()).await.unwrap_err());
        assert!(error.contains("earlier wallet authority"), "{name}: {error}");
    }
    let outcome = setup.run_rescue("deposit-2", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");

    // One operation id, one request: the signed pause under another name is refused.
    rename_signed(&setup, "pause-1", "pause-9");
    let error = setup.submit_for("pause-9", 1).await.unwrap_err().to_string();
    assert!(error.contains("already signed as the operation pause-1;"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_migrated_wallet_is_restored_on_a_new_machine_from_the_new_words() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let (words, keys) = setup.make_keys("keys-2").await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");

    // The signing machine and its vault are gone. What is left: the new words, and the
    // identity file that names the new keys as the current ones.
    let third = setup.machine("third", "online");
    let restored = Restored::read(&third.0.quantum_identity, &words).unwrap();
    assert_eq!(restored.matched, RestoredAs::Current);
    // The address is that of the first keys, not one the new keys would give.
    assert_eq!(restored.address, setup.wallet.to_string());
    {
        let vault = SecretVaultBuilder::from_url(&third.1).await.unwrap();
        restored.store(&vault, None).await.unwrap();
        // Restoring twice changes nothing.
        restored.store(&vault, None).await.unwrap();
        // The records have the names of later keys; the names of the first keys are free.
        let address = setup.wallet.to_string();
        for role in [Role::Primary87, Role::Rescue] {
            assert!(!vault.exists(&role_id(&address, role)).await.unwrap());
        }
    }
    // Words of other keys are not taken for this wallet.
    let (other_words, _) = setup.make_keys("keys-3").await;
    let error = Restored::read(&third.0.quantum_identity, &other_words).err().unwrap();
    assert!(error.to_string().contains("derive neither the first keys"), "{error}");
    // Nor the right words with an identity file that does not name their keys.
    let error = Restored::read(&setup.path("identity.json"), &words).err().unwrap();
    assert!(error.to_string().contains("derive neither the first keys"), "{error}");

    // The new machine withdraws with the daily key, and pays with the rescue key.
    let wallet = setup.world().balance(&setup.wallet);
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(30)).await.unwrap();
    setup.sign_on(&third, "withdraw-1").await.unwrap();
    let outcome = setup.submit("withdraw-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    assert!(setup.world().balance(&setup.wallet) > wallet + u128::from(29 * TOS));

    setup.world().advance(60);
    let friend = setup.friend();
    let cmd =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-1", "pay-1", transfer(&friend, 3)) };
    prepare(&cmd, setup.clock()).await.unwrap();
    setup.sign_on(&third, "pay-1").await.unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 3.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_machine_can_hold_one_key_of_the_new_pair() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let (words, keys) = setup.make_keys("keys-2").await;
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();

    // The daily machine takes the new daily key while the change is only recorded.
    let daily = setup.machine("daily", "offline");
    let restored = Restored::read(&daily.0.quantum_identity, &words).unwrap();
    assert_eq!(restored.matched, RestoredAs::Candidate);
    let address = setup.wallet.to_string();
    let new: Successor = read_json(&keys).unwrap();
    let new_daily = hex::decode(&new.primary_key).unwrap();
    let new_rescue = hex::decode(&new.rescue_key).unwrap();
    let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
    let birth = trusted.wallet.birth();
    let daily_id = key_id(&address, Role::Primary87, &new_daily, &birth.primary_key);
    let rescue_id = key_id(&address, Role::Rescue, &new_rescue, &birth.rescue_key);
    {
        let vault = SecretVaultBuilder::from_url(&daily.1).await.unwrap();
        restored.store(&vault, Some(OnlyKey::Daily)).await.unwrap();
        assert!(vault.exists(&daily_id).await.unwrap());
        assert!(!vault.exists(&rescue_id).await.unwrap());
    }
    assert_eq!(setup.submit("migrate-1").await.result, OrderResult::Confirmed);

    // A rescue machine takes the new rescue key, and that key only.
    let rescue = setup.machine("rescue", "online");
    let restored = Restored::read(&rescue.0.quantum_identity, &words).unwrap();
    assert_eq!(restored.matched, RestoredAs::Current);
    {
        let vault = SecretVaultBuilder::from_url(&rescue.1).await.unwrap();
        restored.store(&vault, Some(OnlyKey::Rescue)).await.unwrap();
        assert!(vault.exists(&rescue_id).await.unwrap());
        assert!(!vault.exists(&daily_id).await.unwrap());
    }

    // The daily machine signs a daily order, and no order of the rescue key.
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(30)).await.unwrap();
    let error = setup.sign_on(&rescue, "withdraw-1").await.unwrap_err().to_string();
    assert!(error.contains("does not hold the wallet's current daily key"), "{error}");
    setup.sign_on(&daily, "withdraw-1").await.unwrap();
    let outcome = setup.submit("withdraw-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
    // Its copy of the identity file took the recorded change over from the proof.
    let identity: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&daily.0.quantum_identity).unwrap()).unwrap();
    assert_authority(&identity, "current", &keys, 1);

    setup.world().advance(60);
    let friend = setup.friend();
    let cmd =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-1", "pay-1", transfer(&friend, 3)) };
    prepare(&cmd, setup.clock()).await.unwrap();
    let error = setup.sign_on(&daily, "pay-1").await.unwrap_err().to_string();
    assert!(error.contains("does not hold the wallet's current rescue key"), "{error}");
    setup.sign_on(&rescue, "pay-1").await.unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 3.0");
    // With the rescue key alone no pause is refused for want of the daily key.
    setup.world().advance(60);
    setup.prepare("pause-1", OrderArgs::Pause).await.unwrap();
    setup.sign_on(&rescue, "pause-1").await.unwrap();
    assert_eq!(setup.submit("pause-1").await.result, OrderResult::Confirmed);
}

#[test]
fn restore_and_create_take_one_key_only() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Restore {
        #[command(flatten)]
        restore: RestoreCmd,
    }
    let head = "restore --quantum-identity i --mnemonic-backup-file w";
    for (tail, ok) in
        [("", true), (" --only daily", true), (" --only rescue", true), (" --only both", false)]
    {
        let parsed = Restore::try_parse_from(format!("{head}{tail}").split_whitespace());
        assert_eq!(parsed.is_ok(), ok, "{tail}");
    }
    #[derive(clap::Parser)]
    struct Create {
        #[arg(long)]
        version: Option<String>,
        #[command(flatten)]
        create: CreateOptions,
    }
    let head = "create --type quantum --quantum-global-id 1 --quantum-namespace 42 \
                --quantum-identity i --mnemonic-backup-file w";
    for (tail, ok) in [("", true), (" --only daily", true), (" --only rescue", true)] {
        let parsed = Create::try_parse_from(format!("{head}{tail}").split_whitespace());
        assert_eq!(parsed.is_ok(), ok, "{tail}");
    }
    assert!(Create::try_parse_from("create --only daily".split_whitespace()).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authority_that_changed_again_drops_nothing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let second = setup.new_keys("keys-2", 0x71).await;
    let outcome = setup.run("migrate-1", migrate(&second, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    // The signing machine's file has the change as a candidate; it was installed. Then
    // another request, which neither file here has seen, installs third keys.
    let third = setup.new_keys("keys-3", 0x72).await;
    setup.world().advance(60);
    let message = setup.forced("elsewhere", &migration(&third, 1), PaymentRole::Rescue).await;
    {
        let mut world = setup.world();
        assert!(world.deliver(message));
        world.advance(60);
    }
    let kept = |machine: &str| std::fs::read(setup.path(&format!("{machine}-identity.json")));
    let (online, offline) = (kept("online").unwrap(), kept("offline").unwrap());
    assert_authority(&setup.identity("offline"), "candidate", &second, 1);

    // The file that names the second keys as current.
    let error = setup.not_prepared("deposit-1", deposit(5), false).await;
    assert!(error.contains("obeys other keys than the current ones"), "{error}");
    assert!(error.contains("nothing was removed"), "{error}");
    // The file that has them as a candidate: it cannot know whether they were installed,
    // and does not say that they were not.
    let cmd = PrepareCmd {
        files: TrustedFiles {
            quantum_identity: setup.path("offline-identity.json"),
            ..setup.files("online")
        },
        ..setup.prepare_cmd("deposit-2", "deposit-2", deposit(5))
    };
    let error = format!("{:#}", prepare(&cmd, setup.clock()).await.unwrap_err());
    assert!(error.contains("changed again by another request"), "{error}");
    assert!(error.contains("the recorded candidate stay"), "{error}");
    for claim in ["did not take", "never", "not installed", "drops"] {
        assert!(!error.contains(claim), "{claim}: {error}");
    }
    // Both files are as they were, candidate included, and every key is in the vault.
    assert_eq!(kept("online").unwrap(), online);
    assert_eq!(kept("offline").unwrap(), offline);
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    let birth = trusted.wallet.birth();
    let address = setup.wallet.to_string();
    let vault = SecretVaultBuilder::from_url(&setup.vault_url).await.unwrap();
    let mut held = vec![(birth.primary_key.clone(), birth.rescue_key.to_vec())];
    for file in [&second, &third] {
        let keys: Successor = read_json(file).unwrap();
        held.push((hex::decode(keys.primary_key).unwrap(), hex::decode(keys.rescue_key).unwrap()));
    }
    for (daily, rescue) in held {
        let id = key_id(&address, Role::Primary87, &daily, &birth.primary_key);
        vault::load_bound(&vault, &id, Role::Primary87, &daily).await.unwrap();
        let id = key_id(&address, Role::Rescue, &rescue, &birth.rescue_key);
        vault::load_bound(&vault, &id, Role::Rescue, &rescue).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_proof_does_not_settle_a_candidate() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x73).await;
    assert_eq!(setup.run("migrate-1", migrate(&keys, 1)).await.result, OrderResult::Confirmed);
    // Two requests, each with a proof that shows the new keys installed.
    setup.world().advance(60);
    setup.prepare("older", deposit(5)).await.unwrap();
    setup.world().advance(60);
    setup.prepare("newer", deposit(6)).await.unwrap();
    let path = setup.path("offline-identity.json");
    let with_candidate = std::fs::read(&path).unwrap();
    assert_authority(&setup.identity("offline"), "candidate", &keys, 1);
    setup.sign("newer").await.unwrap();
    assert_authority(&setup.identity("offline"), "current", &keys, 1);

    // An earlier copy of the identity file comes back. The older proof is behind what the
    // ledger has seen, so it decides nothing about the candidate.
    std::fs::write(&path, &with_candidate).unwrap();
    let error = setup.refused("older").await;
    assert!(error.contains("older than the newest state this machine has seen"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), with_candidate);
    // A proof that is not older does.
    assert_eq!(setup.submit("newer").await.result, OrderResult::Confirmed);
    let outcome = setup.run("deposit-3", deposit(7)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 7.0");
    assert_authority(&setup.identity("offline"), "current", &keys, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_candidate_without_a_signature_gives_no_authority() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x74).await;
    let new: Successor = read_json(&keys).unwrap();
    // A signing run stopped after it had written the candidate and before it signed:
    // the file names a change that no signature and no ledger record exists for.
    let path = setup.path("offline-identity.json");
    let mut identity = setup.identity("offline");
    identity["candidate"] = serde_json::json!({
        "operation": "migrate-0",
        "request_hash": "ab".repeat(32),
        "epoch": setup.stored().epoch,
        "authority": { "primary_key": new.primary_key, "rescue_key": new.rescue_key, "policy": 1 },
    });
    std::fs::write(&path, serde_json::to_vec(&identity).unwrap()).unwrap();
    let records = setup.records("offline");

    // Orders are signed by the current keys as before, daily and rescue, and the
    // candidate stays what it is.
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let friend = setup.friend();
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    let now = setup.identity("offline");
    assert!(now.get("current").is_none(), "{now}");
    assert_eq!(now["candidate"]["operation"], "migrate-0");
    assert_eq!(setup.records("offline"), records + 2);
    // The wallet has its first keys, whatever the file holds as a candidate.
    let trusted = Trusted::load(&setup.files("offline"), setup.clock()).unwrap();
    assert_eq!(trusted.current, trusted.wallet.birth().authority());
    assert_eq!(setup.stored().authority, trusted.current.cell().unwrap());

    // The next change that is signed takes its place, and is settled by its own proof.
    let outcome = setup.run("migrate-1", migrate(&keys, 2)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let now = setup.identity("offline");
    assert_eq!(now["candidate"]["operation"], "migrate-1");
    assert_ne!(now["candidate"]["request_hash"], "ab".repeat(32));
    assert_authority(&now, "candidate", &keys, 2);
    let outcome = setup.run_rescue("pay-2", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    let now = setup.identity("offline");
    assert_authority(&now, "current", &keys, 2);
    assert!(now.get("candidate").is_none(), "{now}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keys_are_made_only_in_the_vault_that_holds_the_rescue_key() {
    let setup = Setup::new(Profile::MlDsa87).await;
    let cmd = NewKeysCmd {
        quantum_identity: setup.path("offline-identity.json"),
        mnemonic_backup_file: setup.path("words"),
        output: setup.path("keys"),
    };
    let nothing_written = || {
        assert!(!cmd.mnemonic_backup_file.exists(), "words without keys");
        assert!(!cmd.output.exists());
    };
    let url = |name: &str| {
        format!("file://{}?master_key={}", setup.path(name).display(), "cd".repeat(32))
    };
    // A path where no vault is: none is made there.
    let error = new_keys(&cmd, &url("mistyped.json")).await.unwrap_err().to_string();
    assert!(error.contains("there is no vault at"), "{error}");
    assert!(error.contains("nothing was written"), "{error}");
    assert!(!setup.path("mistyped.json").exists());
    nothing_written();
    // A vault of something else.
    drop(SecretVaultBuilder::from_url_reserving_file(&url("other.json")).await.unwrap());
    assert!(setup.path("other.json").exists());
    let error = new_keys(&cmd, &url("other.json")).await.unwrap_err().to_string();
    assert!(error.contains("does not hold the wallet's current rescue key"), "{error}");
    nothing_written();
    // The right vault.
    new_keys(&cmd, &setup.vault_url).await.unwrap();
    assert!(cmd.mnemonic_backup_file.exists() && cmd.output.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_keeps_the_name_it_was_prepared_under() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    let request: RequestFile = read_json(&setup.path("pay-1").join(REQUEST_FILE)).unwrap();
    let bytes = STANDARD.decode(&request.request_boc).unwrap();
    let hash = hash_text(&read_single_root_boc(bytes).unwrap());
    assert!(setup.prepared().contains(&("pay-1".to_owned(), hash.clone())));

    // The signed file, never submitted, with another name written into it. The signature
    // does not contain the name; the machine that prepared the request knows it.
    rename_signed(&setup, "pay-1", "other");
    let (records, sent) = (setup.records("online"), setup.world().broadcasts.len());
    let error = format!("{:#}", setup.submit_for("other", 1).await.unwrap_err());
    assert!(error.contains("prepared on this machine as the operation pay-1"), "{error}");
    assert_eq!(setup.records("online"), records);
    assert_eq!(setup.world().broadcasts.len(), sent);
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 5.0");

    // A prepared request is no signature: it takes no slot and no name. The same
    // business is prepared again, another one beside it, and each name is kept once.
    setup.world().advance(60);
    for output in ["a-1", "a-2"] {
        let cmd = setup.prepare_cmd("pay-a", output, transfer(&friend, 6));
        prepare(&cmd, setup.clock()).await.unwrap();
        setup.world().advance(60);
    }
    setup.prepare("pay-b", transfer(&friend, 7)).await.unwrap();
    let names: Vec<String> = setup.prepared().into_iter().map(|(name, _)| name).collect();
    assert_eq!(names.iter().filter(|name| *name == "pay-a").count(), 1, "{names:?}");
    assert!(names.contains(&"pay-b".to_owned()), "{names:?}");
    setup.sign("pay-b").await.unwrap();
    assert_result(&setup.submit("pay-b").await, OrderResult::Confirmed, "received 7.0");

    // A ledger written before prepared requests were kept is read as it is.
    setup.forget_prepared();
    assert!(setup.prepared().is_empty());
    let outcome = setup.run("pay-c", transfer(&friend, 8)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 8.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_request_points_to_the_request_that_replaced_it() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.world().lose_broadcasts = true;
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    setup.submit_for("pay-1", 1).await.unwrap();
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    let outcome = setup.submit_for("pay-1", 1).await.unwrap();
    assert_result(&outcome, OrderResult::Expired, "prepare it again");
    std::fs::rename(setup.path("pay-1.signed"), setup.path("old.signed")).unwrap();

    // The business is prepared again under its name, and executed.
    setup.world().lose_broadcasts = false;
    setup.world().advance(60);
    let cmd = setup.prepare_cmd("pay-1", "pay-1-again", transfer(&friend, 5));
    prepare(&cmd, setup.clock()).await.unwrap();
    let cmd = setup.sign_cmd("pay-1-again", "pay-1.signed");
    sign(&cmd, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 5.0");

    // The expired file does not tell the owner to prepare the payment once more.
    let outcome = setup.submit_for("old", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Expired, "{outcome:?}");
    assert!(outcome.detail.contains("went on with another request"), "{outcome:?}");
    assert!(!outcome.detail.contains("prepare it again"), "{outcome:?}");
}

#[cfg(unix)]
#[test]
fn a_refused_vault_directory_is_named() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let open = dir.path().join("open\u{202e}\u{1b}[2J");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::create_dir(open.join("vault")).unwrap();
    let url = format!("file://{}/vault/v.json?master_key={}", open.display(), "ab".repeat(32));
    let error = format!("{:#}", require_file_vault(&url).unwrap_err());
    // The directory, its mode and its owner; no part of the password; nothing that a
    // terminal would act on.
    assert!(error.contains("mode 0777") && error.contains("owner uid"), "{error}");
    assert!(error.contains("chmod go-w"), "{error}");
    assert!(!error.contains("abab"), "{error}");
    assert!(!error.contains('\u{1b}') && !error.contains('\u{202e}'), "{error:?}");
    assert!(error.contains("\\u{202e}"), "{error}");
    // A malformed address is not quoted: it can hold the password.
    let error = format!("{:#}", require_file_vault("file:///tmp/v.json?abab").unwrap_err());
    assert!(error.contains("not a valid vault address") && !error.contains("abab"), "{error}");
}

/// Which file `submit` is given.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Look {
    Signed,
    Request,
}

impl Setup {
    /// `submit` for the signed file of an operation, or for its request directory.
    fn given(&self, operation: &str, look: Look, no_broadcast: bool) -> SubmitCmd {
        let (signed, request) = match look {
            Look::Signed => (Some(self.path(&format!("{operation}.signed"))), None),
            Look::Request => (None, Some(self.path(operation))),
        };
        SubmitCmd {
            files: self.files("online"),
            signed,
            wait_seconds: 1,
            expect_request: None,
            no_broadcast,
            request,
        }
    }

    async fn submit_as(&self, cmd: &SubmitCmd) -> anyhow::Result<Outcome> {
        submit(cmd, self.clock(), &self.rpc, Duration::from_millis(100)).await
    }

    /// One look that sends nothing.
    async fn observe(&self, operation: &str, look: Look) -> Outcome {
        self.submit_as(&self.given(operation, look, true)).await.unwrap()
    }

    /// The hash `prepare` printed for a request directory.
    fn request_hash(&self, directory: &str) -> String {
        let request: RequestFile = read_json(&self.path(directory).join(REQUEST_FILE)).unwrap();
        let bytes = STANDARD.decode(&request.request_boc).unwrap();
        hash_text(&read_single_root_boc(bytes).unwrap())
    }

    /// Everything the online machine keeps: its ledger and its identity file.
    fn kept(&self) -> (Vec<u8>, Vec<u8>) {
        let read = |name: &str| std::fs::read(self.path(name)).unwrap();
        (read("online-ledger.json"), read("online-identity.json"))
    }

    fn sent(&self) -> usize {
        self.world().broadcasts.len()
    }

    /// The expiries the online ledger keeps for requests it holds no signature of.
    fn expiries(&self) -> Vec<serde_json::Value> {
        let text = std::fs::read(self.path("online-ledger.json")).unwrap();
        let ledger: serde_json::Value = serde_json::from_slice(&text).unwrap();
        ledger.get("expired").and_then(|list| list.as_array()).cloned().unwrap_or_default()
    }

    /// Somebody else sends the signed message of an operation.
    fn deliver_signed(&self, operation: &str) {
        let message = signed_message(self, &format!("{operation}.signed"));
        let mut world = self.world();
        assert!(world.deliver(message));
        world.publish();
    }
}

fn line(outcome: &Outcome) -> serde_json::Value {
    serde_json::to_value(outcome).unwrap()
}

/// Keep a real result line, or the text of a refusal, for the programs that read them.
/// Only when a directory is named; no test depends on it.
fn keep_sample(name: &str, text: &str) {
    let Some(directory) = std::env::var_os("TOS_OWNER_SUBMIT_SAMPLES") else { return };
    std::fs::write(Path::new(&directory).join(name), format!("{text}\n")).unwrap();
}

fn keep_line(name: &str, outcome: &Outcome) {
    keep_sample(&format!("{name}.json"), &serde_json::to_string(outcome).unwrap());
}

/// The fields of a result line that only some results have.
const AMOUNT_FIELDS: [&str; 4] =
    ["requested_nanotos", "credited_nanotos", "pool_paid_nanotos", "arrived_nanotos"];

/// Look with the request file, then with the signed file. The two result lines differ only
/// in the message hash, which a request file does not have; nothing was sent; and the
/// look without the signed file left this machine as it was, but for the proof of an
/// expiry.
async fn look_both_ways(setup: &Setup, operation: &str) -> Outcome {
    let (kept, sent) = (setup.kept(), setup.sent());
    let unsigned = setup.observe(operation, Look::Request).await;
    let mut ledger: serde_json::Value =
        serde_json::from_slice(&std::fs::read(setup.path("online-ledger.json")).unwrap()).unwrap();
    let expiry = ledger.as_object_mut().unwrap().remove("expired");
    assert_eq!(expiry.is_some(), unsigned.result == OrderResult::Expired, "{unsigned:?}");
    let then: serde_json::Value = serde_json::from_slice(&kept.0).unwrap();
    assert_eq!(ledger, then, "a look without the signed file changed the ledger");
    assert_eq!(setup.kept().1, kept.1, "a look without the signed file changed the identity file");

    let signed = setup.observe(operation, Look::Signed).await;
    assert_eq!(setup.sent(), sent, "an observation sent something");
    let (mut first, mut second) = (line(&unsigned), line(&signed));
    assert!(first["message_hash"].is_null(), "{first}");
    let file: SignedFile = read_json(&setup.path(&format!("{operation}.signed"))).unwrap();
    let message = read_single_root_boc(STANDARD.decode(&file.message_boc).unwrap()).unwrap();
    assert_eq!(second["message_hash"], hash_text(&message));
    for line in [&mut first, &mut second] {
        line.as_object_mut().unwrap().remove("message_hash");
        if unsigned.result == OrderResult::Expired {
            // The second answer comes from the ledger, which reads no wallet state.
            line.as_object_mut().unwrap().remove("authority_changed");
        }
    }
    assert_eq!(first, second);
    assert_eq!(signed.request_hash, setup.request_hash(operation));
    assert_eq!(signed.operation, operation);
    signed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_observation_sends_nothing_and_reads_the_same_from_either_file() {
    an_observation_sends_nothing_and_reads_the_same_from_either_file_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_observation_sends_nothing_and_reads_the_same_from_either_file_mldsa65() {
    an_observation_sends_nothing_and_reads_the_same_from_either_file_with(Profile::MlDsa65).await;
}

async fn an_observation_sends_nothing_and_reads_the_same_from_either_file_with(profile: Profile) {
    let setup = Setup::new(profile).await;
    setup.deploy().await;
    let friend = setup.friend();
    assert_eq!(setup.sent(), 1);

    // Open: signed, not sent, the deadline ahead. Looking records nothing as sent.
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    let records = setup.records("online");
    let outcome = look_both_ways(&setup, "pay-1").await;
    assert_result(&outcome, OrderResult::Open, "nothing was sent");
    assert_eq!(outcome.authority_changed, Some(false));
    assert_eq!(setup.records("online"), records);
    assert!(AMOUNT_FIELDS.iter().all(|field| line(&outcome).get(field).is_none()));
    keep_line("open", &outcome);
    let balance = setup.world().balance(&friend);

    // Confirmed: somebody else sent it.
    setup.deliver_signed("pay-1");
    let outcome = look_both_ways(&setup, "pay-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.000000000 TOS");
    assert!(setup.world().balance(&friend) > balance + u128::from(4 * TOS));

    // Failed: the wallet used the request and had no money for the transfer.
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(800)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    {
        let mut world = setup.world();
        let mut poor = world.chain.get_account(&setup.wallet).unwrap().clone();
        poor.set_balance(CurrencyCollection::with_coins(5 * TOS));
        world.chain.set_account(setup.wallet.clone(), poor);
    }
    setup.deliver_signed("deposit-1");
    let outcome = look_both_ways(&setup, "deposit-1").await;
    assert_result(&outcome, OrderResult::Failed, "skipped the transfer");
    assert!(AMOUNT_FIELDS.iter().all(|field| line(&outcome).get(field).is_none()));
    keep_line("failed", &outcome);
    setup.world().fund(&setup.wallet, 1_000 * TOS);

    // Unknown: the wallet used the request, and the endpoint has no history of the target.
    setup.world().advance(60);
    setup.prepare("pay-2", transfer(&friend, 6)).await.unwrap();
    setup.sign("pay-2").await.unwrap();
    setup.deliver_signed("pay-2");
    setup.world().hidden.insert(friend.to_string());
    let outcome = look_both_ways(&setup, "pay-2").await;
    assert_result(&outcome, OrderResult::Unknown, "the target account is not found");
    assert!(outcome.detail.ends_with("; run this command again"), "{outcome:?}");
    assert_eq!(outcome.authority_changed, Some(false));
    keep_line("unknown", &outcome);
    // An observation looks once, however long it is told to wait.
    for look in [Look::Request, Look::Signed] {
        let cmd = SubmitCmd { wait_seconds: 7_200, ..setup.given("pay-2", look, true) };
        let once = tokio::time::timeout(Duration::from_secs(120), setup.submit_as(&cmd)).await;
        assert_eq!(once.expect("the observation waited").unwrap().result, OrderResult::Unknown);
    }
    setup.world().hidden.clear();

    // Expired: never sent, and the chain is at the deadline.
    setup.world().advance(60);
    setup.prepare("pay-3", transfer(&friend, 7)).await.unwrap();
    setup.sign("pay-3").await.unwrap();
    setup.world().advance(DEFAULT_VALIDITY_SECONDS);
    let outcome = look_both_ways(&setup, "pay-3").await;
    assert_result(&outcome, OrderResult::Expired, "prepare it again");
    keep_line("expired", &outcome);

    // Through all of it only the deployment went over the endpoint.
    assert_eq!(setup.sent(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_in_the_place_of_another_is_refused_before_anything_is_sent() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    // Two payments are signed and neither is sent: one by each key.
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    let rescue =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-2", "pay-2", transfer(&friend, 7)) };
    prepare(&rescue, setup.clock()).await.unwrap();
    setup.sign("pay-2").await.unwrap();
    let (first, second) = (setup.request_hash("pay-1"), setup.request_hash("pay-2"));
    assert_ne!(first, second);
    let (kept, sent) = (setup.kept(), setup.sent());
    let refused = async |cmd: SubmitCmd| {
        let error = format!("{:#}", setup.submit_as(&cmd).await.expect_err("it was accepted"));
        assert_eq!(setup.kept(), kept, "{error}");
        assert_eq!(setup.sent(), sent, "{error}");
        error
    };

    // The signed file of the second payment where the first is expected, with and without
    // the leave to send.
    for no_broadcast in [false, true] {
        let cmd = SubmitCmd {
            expect_request: Some(first.clone()),
            ..setup.given("pay-2", Look::Signed, no_broadcast)
        };
        let error = refused(cmd).await;
        let expected = format!(
            "the signed file holds the request {second}, not the expected {first}; nothing was \
             sent"
        );
        assert_eq!(error, expected);
        keep_sample("refused-another-request.stderr", &error);
    }
    // The same for a request directory.
    let cmd = SubmitCmd {
        expect_request: Some(first.clone()),
        ..setup.given("pay-2", Look::Request, true)
    };
    let error = refused(cmd).await;
    assert!(
        error.starts_with(&format!("the request file holds the request {second}, not the")),
        "{error}"
    );

    // The first payment under another name. Its signature does not hold the name, so the
    // hash is the expected one; the machine that prepared it knows its name.
    rename_signed(&setup, "pay-1", "other");
    let cmd = SubmitCmd {
        expect_request: Some(first.clone()),
        ..setup.given("other", Look::Signed, false)
    };
    let error = refused(cmd).await;
    assert!(error.contains("prepared on this machine as the operation pay-1"), "{error}");
    keep_sample("refused-another-name.stderr", &error);

    // An expected hash has one spelling.
    for malformed in [String::new(), "abc".to_owned(), first.to_uppercase(), format!("{first}0")] {
        let cmd = SubmitCmd {
            expect_request: Some(malformed),
            ..setup.given("pay-1", Look::Signed, false)
        };
        let error = refused(cmd).await;
        assert!(error.contains("64 lowercase hex digits"), "{error}");
    }

    // The expected file goes on, and its result line names the request and the order.
    let cmd = SubmitCmd {
        expect_request: Some(first.clone()),
        ..setup.given("pay-1", Look::Signed, false)
    };
    let outcome = setup.submit_as(&SubmitCmd { wait_seconds: 60, ..cmd }).await.unwrap();
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    assert_eq!((outcome.operation.as_str(), outcome.order), ("pay-1", "transfer"));
    assert_eq!(outcome.request_hash, first);
    assert_eq!(setup.sent(), sent + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_file_counts_only_as_the_request_it_stores() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(10)).await.unwrap();
    let hash = setup.request_hash("withdraw-1");
    let path = setup.path("withdraw-1").join(REQUEST_FILE);
    let original = std::fs::read(&path).unwrap();
    let (kept, sent) = (setup.kept(), setup.sent());
    let refused = async |cmd: SubmitCmd| {
        let error = format!("{:#}", setup.submit_as(&cmd).await.expect_err("it was accepted"));
        assert_eq!(setup.kept(), kept, "{error}");
        assert_eq!(setup.sent(), sent, "{error}");
        error
    };
    let look = || SubmitCmd {
        expect_request: Some(hash.clone()),
        ..setup.given("withdraw-1", Look::Request, true)
    };

    // Each of these fields alone would give the request another fate: an expired one, a
    // used one, one of another epoch, key, amount or name. The stored bytes are as they were.
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit); 7] = [
        ("deadline", |r| r["terms"]["deadline"] = START.into()),
        ("nonce", |r| r["terms"]["nonce"] = 0.into()),
        ("epoch", |r| r["terms"]["epoch"] = 1.into()),
        ("key", |r| r["terms"]["rescue"] = true.into()),
        ("authority", |r| r["terms"]["authority_hash"] = "ab".repeat(32).into()),
        ("order", |r| r["order"]["withdraw"]["amount_nanotos"] = (11 * TOS).into()),
        ("operation", |r| r["operation"] = "withdraw-2".into()),
    ];
    for (name, edit) in cases {
        std::fs::write(&path, &original).unwrap();
        setup.edit_request("withdraw-1", edit);
        let error = refused(look()).await;
        let expected =
            "the request file is not the request its terms produce; nothing was recorded";
        assert_eq!(error, expected, "{name}");
        keep_sample("refused-edited-request.stderr", &error);
    }
    // A field the format does not have, and another format.
    std::fs::write(&path, &original).unwrap();
    setup.edit_request("withdraw-1", |r| r["note"] = "x".into());
    assert!(refused(look()).await.contains("unexpected content"));
    std::fs::write(&path, &original).unwrap();
    setup.edit_request("withdraw-1", |r| r["schema"] = "tos-owner-request-v0".into());
    assert!(refused(look()).await.contains("unsupported request format"));
    std::fs::write(&path, &original).unwrap();

    // A request directory only observes, and takes the place of the signed file.
    let error = refused(SubmitCmd { no_broadcast: false, ..look() }).await;
    assert_eq!(error, "--request only observes; add --no-broadcast");
    keep_sample("refused-request-without-no-broadcast.stderr", &error);
    let both = SubmitCmd { signed: Some(setup.path("withdraw-1.signed")), ..look() };
    assert!(refused(both).await.contains("not both"));
    let neither = SubmitCmd { request: None, ..look() };
    assert!(refused(neither).await.contains("--signed"));

    // Neither the proofs beside the file nor its checkpoint are read.
    std::fs::remove_dir_all(setup.path("withdraw-1").join(WALLET_PROOF)).unwrap();
    std::fs::remove_dir_all(setup.path("withdraw-1").join(POOL_PROOF)).unwrap();
    setup.edit_request("withdraw-1", |r| r["checkpoint"]["seqno"] = 1.into());
    let outcome = setup.submit_as(&look()).await.unwrap();
    assert_result(&outcome, OrderResult::Open, "nothing was sent");
    assert_eq!(line(&outcome)["message_hash"], serde_json::Value::Null);
    assert_eq!((outcome.order, outcome.request_hash.as_str()), ("withdraw", hash.as_str()));
    assert_eq!((setup.kept(), setup.sent()), (kept.clone(), sent));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expiry_seen_without_the_signature_is_kept_when_the_nonce_is_used_later() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    // It is signed, and the signed file is not at hand on the online machine.
    setup.sign("pay-1").await.unwrap();
    let hash = setup.request_hash("pay-1");
    setup.world().advance(DEFAULT_VALIDITY_SECONDS);

    let (records, identity) = (setup.records("online"), setup.kept().1);
    let first = setup.observe("pay-1", Look::Request).await;
    assert_result(&first, OrderResult::Expired, "prepare it again");
    assert_eq!(first.authority_changed, Some(false));
    // Only the proof is kept: no signed record, and the identity file as it was.
    let expiries = setup.expiries();
    assert_eq!(expiries.len(), 1, "{expiries:?}");
    assert_eq!(expiries[0]["request_hash"], hash);
    assert_eq!(expiries[0]["operation"], "pay-1");
    let deadline = expiries[0]["deadline"].as_u64().unwrap();
    assert!(expiries[0]["proven_by"]["account_utime"].as_u64().unwrap() >= deadline);
    assert_eq!(setup.records("online"), records);
    assert_eq!(setup.kept().1, identity);

    // The run stopped before its answer was read. The next one gives the same answer from
    // the ledger, without a look at the chain.
    let kept = setup.kept();
    let again = setup.observe("pay-1", Look::Request).await;
    assert_result(&again, OrderResult::Expired, "prepare it again");
    assert_eq!(again.authority_changed, None);
    assert_eq!(setup.kept(), kept);

    // The business goes on under its name with a new request, which uses the nonce.
    setup.world().advance(60);
    let cmd = setup.prepare_cmd("pay-1", "again", transfer(&friend, 5));
    prepare(&cmd, setup.clock()).await.unwrap();
    setup.sign("again").await.unwrap();
    assert_result(&setup.submit("again").await, OrderResult::Confirmed, "received 5.0");

    // The first request is still known to have expired, from either file, also with the
    // leave to send; nothing is sent and no signed record is made for it.
    let (records, sent) = (setup.records("online"), setup.sent());
    let unsigned = setup.observe("pay-1", Look::Request).await;
    assert_result(&unsigned, OrderResult::Expired, "went on with another request");
    for no_broadcast in [true, false] {
        let cmd = setup.given("pay-1", Look::Signed, no_broadcast);
        let signed = setup.submit_as(&cmd).await.unwrap();
        assert_result(&signed, OrderResult::Expired, "went on with another request");
        assert_eq!(signed.request_hash, hash);
    }
    assert_eq!((setup.records("online"), setup.sent()), (records, sent));
    assert_eq!(setup.expiries().len(), 1);

    // The proof belongs to the name it was stored under. A transfer does not hold its
    // name, so a file that gives it another one stores the same request.
    setup.forget_prepared();
    setup.edit_request("pay-1", |request| request["operation"] = "other".into());
    let cmd = setup.given("pay-1", Look::Request, true);
    let error = format!("{:#}", setup.submit_as(&cmd).await.unwrap_err());
    assert!(error.contains("recorded as expired under the operation pay-1"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_change_of_authority_only_a_found_transaction_decides() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    // One deposit is executed. A second one is signed and not sent. Then the daily key
    // is paused, which voids the second.
    assert_eq!(setup.run("deposit-1", deposit(5)).await.result, OrderResult::Confirmed);
    setup.world().advance(60);
    setup.prepare("deposit-2", deposit(6)).await.unwrap();
    setup.sign("deposit-2").await.unwrap();
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
    let sent = setup.sent();

    // Executed, and within the transactions that are searched: confirmed, from either file.
    let outcome = look_both_ways(&setup, "deposit-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    assert_eq!(outcome.authority_changed, Some(true));

    // Not executed. Without the signed file nothing is recorded, and the answer is
    // unknown: that no transaction was found does not prove that there is none.
    let (kept, pool) = (setup.kept(), setup.world().balance(&setup.pool));
    let unsigned = setup.observe("deposit-2", Look::Request).await;
    assert_result(&unsigned, OrderResult::Unknown, "the transaction of the wallet is not found");
    assert_eq!(unsigned.authority_changed, Some(true));
    assert_eq!(setup.kept(), kept);
    assert!(setup.expiries().is_empty());
    keep_line("unknown-authority-changed", &unsigned);
    // The signing machine does not sign the name again.
    setup.world().advance(60);
    let cmd = PrepareCmd { rescue: true, ..setup.prepare_cmd("deposit-2", "again", deposit(6)) };
    prepare(&cmd, setup.clock()).await.unwrap();
    let error = setup.refused("again").await;
    assert!(error.contains("earlier wallet authority"), "{error}");
    // With the signed file the answer is the same, and the online machine does not
    // prepare the name again either.
    let signed = setup.observe("deposit-2", Look::Signed).await;
    assert_result(&signed, OrderResult::Unknown, "the transaction of the wallet is not found");
    assert_eq!(signed.authority_changed, Some(true));
    let cmd = PrepareCmd { rescue: true, ..setup.prepare_cmd("deposit-2", "again-2", deposit(6)) };
    let error = format!("{:#}", prepare(&cmd, setup.clock()).await.unwrap_err());
    assert!(error.contains("earlier wallet authority"), "{error}");
    // Time does not turn it into an expiry.
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    for look in [Look::Request, Look::Signed] {
        let outcome = setup.observe("deposit-2", look).await;
        assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
        assert_eq!(outcome.authority_changed, Some(true));
    }
    assert!(setup.expiries().is_empty());

    // An endpoint without the wallet's history, and an execution further back than the
    // search goes, leave the executed deposit unknown as well.
    setup.world().hidden.insert(setup.wallet.to_string());
    let outcome = setup.observe("deposit-1", Look::Request).await;
    assert_result(&outcome, OrderResult::Unknown, "the transaction of the wallet is not found");
    assert_eq!(outcome.authority_changed, Some(true));
    setup.world().hidden.clear();
    {
        let mut world = setup.world();
        for _ in 0..HISTORY_LIMIT {
            world.fund(&setup.wallet, TOS / 100);
        }
        world.publish();
    }
    for look in [Look::Request, Look::Signed] {
        let outcome = setup.observe("deposit-1", look).await;
        assert_result(&outcome, OrderResult::Unknown, "budget exhausted");
        assert_eq!(outcome.authority_changed, Some(true));
    }
    assert_eq!(setup.sent(), sent);
    assert_eq!(setup.world().balance(&setup.pool), pool);

    // There is no result that would release a name after a change of authority.
    let names: Vec<_> = [
        OrderResult::Confirmed,
        OrderResult::Failed,
        OrderResult::Already,
        OrderResult::Expired,
        OrderResult::Unknown,
        OrderResult::Open,
    ]
    .iter()
    .map(|result| serde_json::to_value(result).unwrap())
    .collect();
    assert_eq!(names, ["confirmed", "failed", "already", "expired", "unknown", "open"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsigned_look_at_a_change_of_the_keys_records_no_authority() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x64).await;
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    // Somebody else sends the migration. This machine never read the wallet before it.
    setup.deliver_signed("migrate-1");
    let kept = setup.kept();
    let unsigned = setup.observe("migrate-1", Look::Request).await;
    assert_result(&unsigned, OrderResult::Unknown, "did not read the wallet's state before");
    assert_eq!((unsigned.order, unsigned.authority_changed), ("migrate", Some(true)));
    // Neither a signed record nor a candidate: the files are as they were.
    assert_eq!(setup.kept(), kept);
    assert!(setup.identity("online").get("candidate").is_none());
    // The signed file gives the same answer and keeps the authority as a candidate.
    let signed = setup.observe("migrate-1", Look::Signed).await;
    assert_result(&signed, OrderResult::Unknown, "did not read the wallet's state before");
    assert_eq!(setup.identity("online")["candidate"]["operation"], "migrate-1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_result_line_carries_the_amounts_of_each_order() {
    the_result_line_carries_the_amounts_of_each_order_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_result_line_carries_the_amounts_of_each_order_mldsa65() {
    the_result_line_carries_the_amounts_of_each_order_with(Profile::MlDsa65).await;
}

async fn the_result_line_carries_the_amounts_of_each_order_with(profile: Profile) {
    let setup = Setup::new(profile).await;
    let friend = setup.friend();
    let nano = |tos: u64| (u128::from(tos) * u128::from(TOS)).to_string();
    // The fields of a line, with the amounts as numbers.
    let numbers = |outcome: &Outcome| -> BTreeMap<String, u128> {
        let line = line(outcome);
        AMOUNT_FIELDS
            .iter()
            .filter_map(|field| {
                Some(((*field).to_owned(), line.get(field)?.as_str()?.parse().ok()?))
            })
            .collect()
    };
    let fields = |outcome: &Outcome| -> Vec<String> { numbers(outcome).into_keys().collect() };
    let sample = |name: &str, outcome: &Outcome| {
        if profile == Profile::MlDsa87 {
            keep_line(name, outcome);
        }
    };

    // A deployment, a deposit and a transfer: what was ordered, and what the target was
    // credited with.
    let outcome = setup.deploy().await;
    assert_eq!(outcome.result, OrderResult::Confirmed, "{outcome:?}");
    assert_eq!(outcome.order, "deploy-pool");
    assert_eq!(fields(&outcome), ["credited_nanotos", "requested_nanotos"]);
    assert_eq!(line(&outcome)["requested_nanotos"], nano(100));
    assert_eq!(line(&outcome)["credited_nanotos"], nano(100));
    assert_eq!(outcome.authority_changed, Some(false));
    sample("confirmed-deploy-pool", &outcome);

    let outcome = setup.run("deposit-1", deposit(50)).await;
    assert_eq!((outcome.result, outcome.order), (OrderResult::Confirmed, "deposit"));
    assert_eq!(fields(&outcome), ["credited_nanotos", "requested_nanotos"]);
    assert_eq!(line(&outcome)["requested_nanotos"], nano(50));
    assert_eq!(line(&outcome)["credited_nanotos"], nano(50));
    sample("confirmed-deposit", &outcome);

    let outcome = setup.run("pay-1", transfer(&friend, 3)).await;
    assert_eq!((outcome.result, outcome.order), (OrderResult::Confirmed, "transfer"));
    assert_eq!(fields(&outcome), ["credited_nanotos", "requested_nanotos"]);
    assert_eq!(line(&outcome)["requested_nanotos"], nano(3));
    assert_eq!(line(&outcome)["credited_nanotos"], nano(3));
    sample("confirmed-transfer", &outcome);

    // A withdrawal: what was ordered, what the pool took from its balance, and what the
    // wallet was credited with.
    let withdrawal = async |operation: &str, order: OrderArgs| {
        let pool = setup.world().balance(&setup.pool);
        let outcome = setup.run(operation, order).await;
        assert_eq!((outcome.result, outcome.order), (OrderResult::Confirmed, "withdraw"));
        assert_eq!(fields(&outcome), ["arrived_nanotos", "pool_paid_nanotos", "requested_nanotos"]);
        let amounts = numbers(&outcome);
        // The pool's balance fell by what the line says it paid, and by its storage fee.
        let left = setup.world().balance(&setup.pool);
        let storage = (pool - left).checked_sub(amounts["pool_paid_nanotos"]);
        assert!(storage.is_some_and(|fee| fee < u128::from(TOS / 1_000)), "{outcome:?}");
        // What arrived is the payment and the rest of the attached value.
        let most = amounts["pool_paid_nanotos"] + u128::from(DEFAULT_WITHDRAW_ATTACH);
        assert!(amounts["arrived_nanotos"] <= most, "{outcome:?}");
        assert!(amounts["arrived_nanotos"] >= amounts["pool_paid_nanotos"], "{outcome:?}");
        (outcome, amounts, left)
    };
    let (outcome, amounts, _) = withdrawal("withdraw-1", withdraw(30)).await;
    assert_eq!(amounts["requested_nanotos"], u128::from(30 * TOS));
    assert_eq!(amounts["pool_paid_nanotos"], u128::from(30 * TOS));
    sample("confirmed-withdraw", &outcome);

    // More than the pool has above its reserve: it pays less, and the line says how much.
    let (outcome, amounts, left) = withdrawal("withdraw-2", withdraw(500)).await;
    assert_eq!(amounts["requested_nanotos"], u128::from(500 * TOS));
    assert!(amounts["pool_paid_nanotos"] < u128::from(121 * TOS), "{outcome:?}");
    assert!(amounts["pool_paid_nanotos"] > u128::from(118 * TOS), "{outcome:?}");
    assert!(left <= u128::from(TOS), "{left}");
    sample("confirmed-withdraw-partial", &outcome);

    // Everything: the order names an amount that no pool holds. The line keeps that
    // amount as it was ordered, beside what the pool paid.
    assert_eq!(setup.run("deposit-2", deposit(40)).await.result, OrderResult::Confirmed);
    let all = OrderArgs::Withdraw {
        pool: "main".to_owned(),
        amount_nanotos: 1_000_000_000 * TOS,
        attach_nanotos: DEFAULT_WITHDRAW_ATTACH,
    };
    let (outcome, amounts, left) = withdrawal("withdraw-3", all).await;
    assert_eq!(line(&outcome)["requested_nanotos"], "1000000000000000000");
    assert!(amounts["pool_paid_nanotos"] > u128::from(39 * TOS), "{outcome:?}");
    assert!(amounts["pool_paid_nanotos"] < u128::from(41 * TOS), "{outcome:?}");
    assert!(left <= u128::from(TOS), "{left}");
    sample("confirmed-withdraw-all", &outcome);

    // The other orders move no amount of their own.
    let outcome = setup.run("operator-1", change_operator(NEW_OPERATOR)).await;
    assert_eq!((outcome.result, outcome.order), (OrderResult::Confirmed, "change-operator"));
    assert!(fields(&outcome).is_empty(), "{outcome:?}");
    sample("confirmed-change-operator", &outcome);
    let keys = setup.new_keys("keys-2", 0x65).await;
    for (operation, order, name) in [
        ("migrate-1", migrate(&keys, 1), "migrate"),
        ("pause-1", OrderArgs::Pause, "pause"),
        ("lock-1", OrderArgs::Lock, "lock"),
    ] {
        let outcome = setup.run(operation, order).await;
        assert_eq!((outcome.result, outcome.order), (OrderResult::Confirmed, name), "{outcome:?}");
        assert!(fields(&outcome).is_empty(), "{outcome:?}");
        // The request was made for the epoch before this operation.
        assert_eq!(outcome.authority_changed, Some(true));
        sample(&format!("confirmed-{name}"), &outcome);
    }
    // Every line has the same fields before the amounts.
    let last = line(&outcome);
    let mut names: Vec<&String> = last.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(
        names,
        [
            "authority_changed",
            "detail",
            "message_hash",
            "operation",
            "order",
            "request_hash",
            "result"
        ]
    );
}

#[test]
fn the_submit_options_parse_as_documented() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        owner: OwnerCmd,
    }
    let hash = "0123456789abcdef".repeat(4);
    let head = "owner submit --quantum-identity i --owner-config c";
    let parse = |tail: &str| Cli::try_parse_from(format!("{head} {tail}").split_whitespace());
    for tail in [
        "--signed s".to_owned(),
        "--signed s --wait-seconds 30".to_owned(),
        format!("--signed s --expect-request {hash}"),
        format!("--signed s --expect-request {hash} --no-broadcast"),
        format!("--request d --expect-request {hash} --no-broadcast"),
        // Refused by the command itself, with the words to add.
        "--request d".to_owned(),
    ] {
        assert!(parse(&tail).is_ok(), "{tail}");
    }
    for tail in [
        String::new(),
        "--no-broadcast".to_owned(),
        "--signed s --request d --no-broadcast".to_owned(),
        "--signed s --expect-request abc".to_owned(),
        format!("--signed s --expect-request {}", hash.to_uppercase()),
        format!("--signed s --expect-request {hash}0"),
        "--signed s --expect-request".to_owned(),
    ] {
        assert!(parse(&tail).is_err(), "{tail}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_wallet_takes_no_order_and_is_restored_with_its_kept_state() {
    for profile in [Profile::MlDsa44, Profile::MlDsa87, Profile::MlDsa65] {
        let setup = Setup::new(profile).await;
        setup.deploy().await;
        // Signed while the wallet was active, and not sent yet.
        setup.world().advance(60);
        setup.prepare("deposit-1", deposit(5)).await.unwrap();
        setup.sign("deposit-1").await.unwrap();
        let before = setup.stored();
        let sent = setup.world().broadcasts.len();
        let frozen = setup.freeze_wallet();
        assert_eq!(setup.wallet_status(), AccountStatus::AccStateFrozen);

        // Nothing is prepared or sent for a frozen wallet, and each command says what to do.
        let error = setup.not_prepared("deposit-2", deposit(5), false).await;
        assert!(error.contains("is frozen") && error.contains("restore-state"), "{error}");
        assert!(error.contains(&frozen), "{error}");
        let error = format!("{:#}", setup.submit_for("deposit-1", 1).await.unwrap_err());
        assert!(error.contains("is frozen") && error.contains("restore-state"), "{error}");
        assert_eq!(setup.world().broadcasts.len(), sent);
        // A read for an account that may be new does not take a frozen one for it.
        {
            let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
            let provider = trusted.online().unwrap();
            let live = ReadPolicy::Live;
            let read = provider.read_funded_account_with_config(&setup.wallet, &[], &live).await;
            let error = format!("{:#}", read.err().unwrap());
            assert!(error.contains("raw funded account is not uninitialized"), "{error}");
        }

        // The chain itself takes no later state from an owner-signed message: it would
        // have to give the address, which only the first state does.
        let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
        let kept = setup.ledger_json("online")["states"].as_array().unwrap().clone();
        let kept = kept.iter().find(|kept| kept["state_hash"] == frozen.as_str()).unwrap();
        let data = read_state_boc(kept["data_boc"].as_str().unwrap()).unwrap();
        let state = wallet_self_pay::state_init(profile, data).unwrap();
        assert_ne!(&state, trusted.wallet.init());
        let mut signed = signed_message(&setup, "deposit-1.signed");
        signed.set_state_init(state);
        assert!(!setup.world().deliver(signed));
        assert_eq!(setup.wallet_status(), AccountStatus::AccStateFrozen);

        // The online ledger kept the state when it read the wallet last. A transfer from
        // any account carries it, and the account is as it was.
        setup.restore_state(None, "state.boc").await.unwrap();
        assert!(setup.send_state("state.boc"));
        assert_eq!(setup.wallet_status(), AccountStatus::AccStateActive);
        let after = setup.stored();
        assert_eq!(
            (after.epoch, after.primary_nonce, after.rescue_nonce, after.seqno, after.retired),
            (before.epoch, before.primary_nonce, before.rescue_nonce, before.seqno, before.retired)
        );
        assert_eq!(after.authority, before.authority);
        let error = format!("{:#}", setup.restore_state(None, "again.boc").await.unwrap_err());
        assert!(error.contains("there is nothing to restore"), "{error}");

        // The order that was signed before goes on, and so do new ones of either key.
        assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
        let outcome = setup.run("deposit-2", deposit(5)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
        let friend = setup.friend();
        let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_wallet_is_restored_only_with_the_state_it_was_frozen_with() {
    let setup = Setup::new(Profile::MlDsa87).await;
    // Before the first order there is no state to keep.
    let error = format!("{:#}", setup.keep_state("early.json").await.unwrap_err());
    assert!(error.contains("no state to keep yet"), "{error}");
    let error = format!("{:#}", setup.restore_state(None, "early.boc").await.unwrap_err());
    assert!(error.contains("No kept state restores it"), "{error}");
    setup.deploy().await;
    setup.keep_state("old.json").await.unwrap();
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    setup.keep_state("kept.json").await.unwrap();
    // A file that is there is not replaced.
    assert!(setup.keep_state("kept.json").await.is_err());
    let refused = async |kept: Option<&str>, output: &str| {
        let result = setup.restore_state(kept, output).await;
        let error = format!("{:#}", result.expect_err("a state was written"));
        assert!(!setup.path(output).exists());
        error
    };
    let error = refused(Some("kept.json"), "bad-0").await;
    assert!(error.contains("there is nothing to restore"), "{error}");

    let frozen = setup.freeze_wallet();
    let kept: StateFile = read_json(&setup.path("kept.json")).unwrap();
    assert_eq!(kept.state_hash, frozen);
    let error = format!("{:#}", setup.keep_state("late.json").await.unwrap_err());
    assert!(error.contains("there is nothing to keep"), "{error}");
    // A read that expects a new or an active account does not take a frozen one.
    {
        let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
        let provider = trusted.online().unwrap();
        let live = ReadPolicy::Live;
        let read = provider.read_funded_account_with_config(&setup.wallet, &[], &live).await;
        let error = format!("{:#}", read.err().unwrap());
        assert!(error.contains("raw funded account is not uninitialized"), "{error}");
    }

    // Both sources give the same state.
    setup.restore_state(None, "ledger.boc").await.unwrap();
    setup.restore_state(Some("kept.json"), "file.boc").await.unwrap();
    assert_eq!(
        std::fs::read(setup.path("ledger.boc")).unwrap(),
        std::fs::read(setup.path("file.boc")).unwrap()
    );
    // A file that is there is not replaced.
    assert!(setup.restore_state(None, "ledger.boc").await.is_err());

    // A machine whose ledger never saw the wallet's last state has nothing to restore
    // it with, and says what is needed.
    setup.edit_ledger("online", |ledger| {
        ledger.as_object_mut().unwrap().remove("states");
    });
    let error = refused(None, "bad-1").await;
    assert!(error.contains(&frozen) && error.contains("--wallet-state"), "{error}");

    // Not an older state, not the first one, not another wallet's file, not rubbish.
    let error = refused(Some("old.json"), "bad-2").await;
    assert!(error.contains("not the one this account was frozen with"), "{error}");
    let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
    let first = trusted.wallet.init().data().cloned().unwrap();
    let write = |name: &str, file: &StateFile| {
        std::fs::write(setup.path(name), serde_json::to_vec(file).unwrap()).unwrap();
    };
    let first = StateFile { data_boc: STANDARD.encode(write_boc(&first).unwrap()), ..kept.clone() };
    write("first.json", &first);
    let error = refused(Some("first.json"), "bad-3").await;
    assert!(error.contains("not the one this account was frozen with"), "{error}");
    write("other.json", &StateFile { address: setup.friend().to_string(), ..kept.clone() });
    let error = refused(Some("other.json"), "bad-4").await;
    assert!(error.contains("written for another wallet"), "{error}");
    write("format.json", &StateFile { schema: "other".to_owned(), ..kept.clone() });
    let error = refused(Some("format.json"), "bad-5").await;
    assert!(error.contains("unsupported wallet state format"), "{error}");
    for (data, expected) in [
        ("AAAA".to_owned(), "invalid wallet state"),
        ("A".repeat((16 << 10) + 4), "empty or too large"),
        (String::new(), "empty or too large"),
    ] {
        write("rubbish.json", &StateFile { data_boc: data, ..kept.clone() });
        let error = refused(Some("rubbish.json"), "bad-6").await;
        assert!(error.contains(expected), "{error}");
    }
    assert_eq!(setup.wallet_status(), AccountStatus::AccStateFrozen);

    // A state that is not the frozen one restores nothing on the chain either.
    let wrong =
        wallet_self_pay::state_init(Profile::MlDsa87, read_state_boc(&first.data_boc).unwrap())
            .unwrap();
    let boc = write_boc(&wrong.write_to_new_cell().unwrap().into_cell().unwrap()).unwrap();
    std::fs::write(setup.path("wrong.boc"), STANDARD.encode(boc)).unwrap();
    setup.send_state("wrong.boc");
    assert_eq!(setup.wallet_status(), AccountStatus::AccStateFrozen);

    assert!(setup.send_state("file.boc"));
    assert_eq!(setup.wallet_status(), AccountStatus::AccStateActive);
    let outcome = setup.run("deposit-2", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_that_is_gone_is_never_deployed_with_its_first_keys() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x73).await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    // An order that was signed before the account went away.
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    let sent = setup.world().broadcasts.len();

    // Deleted: there is nothing to prepare for, to send to, or to keep.
    setup.delete();
    let error = setup.not_prepared("deposit-2", deposit(5), false).await;
    assert!(error.contains("does not exist on the chain"), "{error}");
    let error = format!("{:#}", setup.submit_for("deposit-1", 1).await.unwrap_err());
    assert!(error.contains("does not exist on the chain"), "{error}");
    let error = format!("{:#}", setup.keep_state("gone.json").await.unwrap_err());
    assert!(error.contains("does not exist on the chain"), "{error}");
    // Only a read of the wallet in any condition answers that; the others fail as before.
    {
        let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
        let provider = trusted.online().unwrap();
        let live = ReadPolicy::Live;
        let read = provider.read_funded_account_with_config(&setup.wallet, &[], &live).await;
        let error = format!("{:#}", read.err().unwrap());
        assert!(error.contains("proven account is not active"), "{error}");
    }

    // Funded again, the chain would take the wallet's first state, and with it the first
    // keys. A machine that knows the later keys does not help with that.
    {
        let mut world = setup.world();
        let wallet = setup.wallet.clone();
        world.fund(&wallet, 100 * TOS);
        world.advance(60);
    }
    assert_eq!(setup.wallet_status(), AccountStatus::AccStateUninit);
    let error = setup.not_prepared("deposit-3", deposit(5), false).await;
    assert!(error.contains("FIRST keys") && error.contains("nothing is prepared"), "{error}");
    let error = format!("{:#}", setup.submit_for("deposit-1", 1).await.unwrap_err());
    assert!(error.contains("FIRST keys"), "{error}");

    // A request from a machine that knows nothing of the wallet's history: the signing
    // machine, which knows the later keys, refuses it.
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(setup.path("online.json")).unwrap()).unwrap();
    config["ledger"] = setup.path("blank-ledger.json").to_str().unwrap().into();
    std::fs::write(setup.path("blank.json"), serde_json::to_vec(&config).unwrap()).unwrap();
    std::fs::copy(setup.path("identity.json"), setup.path("blank-identity.json")).unwrap();
    let cmd = PrepareCmd {
        files: setup.files("blank"),
        new_ledger: true,
        ..setup.prepare_cmd("fresh-1", "fresh-1", deposit(5))
    };
    prepare(&cmd, setup.clock()).await.unwrap();
    let error = setup.refused("fresh-1").await;
    assert!(error.contains("FIRST keys"), "{error}");
    assert_eq!(setup.world().broadcasts.len(), sent);
    assert_eq!(setup.wallet_status(), AccountStatus::AccStateUninit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_wallet_version_obeys_its_rescue_key() {
    let setup = Setup::new(Profile::MlDsa44).await;
    setup.deploy().await;
    let friend = setup.friend();
    let credit = |credit: u64| {
        let mut world = setup.world();
        let mut config = world.chain.config_params().clone();
        let mut prices = config.gas_prices(false).unwrap();
        prices.gas_credit = credit;
        config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
        world.chain.set_config(config).unwrap();
    };
    // Its rescue check costs what the later versions' costs: the default credit is not
    // enough for it, and nothing is prepared that the chain would drop.
    credit(20_000);
    let error = setup.not_prepared("early", transfer(&friend, 1), true).await;
    assert!(error.contains("gas credit"), "{error}");
    credit(32_000);

    let before = setup.world().balance(&friend);
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    assert!(setup.world().balance(&friend) > before + u128::from(2 * TOS));
    let stored = setup.stored();
    assert_eq!((stored.primary_nonce, stored.rescue_nonce), (1, 1));
    // Without the network's AUTH policy too.
    setup.set_auth_policy(false);
    let outcome = setup.run_rescue("pay-2", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    setup.set_auth_policy(true);

    // The rescue key pauses the daily key, pays while it is paused, and installs new keys.
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
    setup.not_prepared("deposit-1", deposit(5), false).await;
    let outcome = setup.run_rescue("deposit-2", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let keys = setup.new_keys("keys-2", 0x44).await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let outcome = setup.run("deposit-3", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let outcome = setup.run_rescue("pay-3", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    assert_eq!(setup.run("lock-1", OrderArgs::Lock).await.result, OrderResult::Confirmed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rescue_key_changes_the_wallet_without_the_auth_policy() {
    for profile in [Profile::MlDsa44, Profile::MlDsa87] {
        let setup = Setup::new(profile).await;
        setup.deploy().await;
        setup.set_auth_policy(false);
        // The daily key depends on the parameter; nothing is prepared for it.
        setup.not_prepared("deposit-1", deposit(5), false).await;
        assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
        let friend = setup.friend();
        let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
        // `self-pay-send --rescue` proves the wallet without the parameter, and its check
        // of the network asks for it for the daily key only.
        {
            let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
            let provider = trusted.online().unwrap();
            let params = send_config_params(true, false);
            let live = ReadPolicy::Live;
            let read = provider.read_funded_account_with_config(&setup.wallet, &params, &live);
            let state = read.await.unwrap();
            let birth = trusted.wallet.birth();
            let deadline = state.evidence().block_gen_utime + 600;
            check_network(&state, birth, deadline, PaymentRole::Rescue).unwrap();
            assert!(check_network(&state, birth, deadline, PaymentRole::Primary).is_err());
        }
        // New keys with a working daily key need the parameter, and the contract would
        // refuse them; a rescue-only authority does not.
        let keys = setup.new_keys("keys-2", 0x48).await;
        let error = setup.not_prepared("migrate-1", migrate(&keys, 1), false).await;
        assert!(error.contains("needs the network's AUTH policy"), "{error}");
        let outcome = setup.run("migrate-2", migrate(&keys, 2)).await;
        assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
        let outcome = setup.run_rescue("pay-2", transfer(&friend, 3)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
        assert_eq!(setup.run("lock-1", OrderArgs::Lock).await.result, OrderResult::Confirmed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_signed_elsewhere_stops_the_signer_until_the_owner_decides() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    // A second machine signs with a copy of this ledger; this one never hears of it.
    let ledger = setup.path("offline-ledger.json");
    std::fs::copy(&ledger, setup.path("copy.json")).unwrap();
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    std::fs::copy(setup.path("copy.json"), &ledger).unwrap();

    setup.world().advance(60);
    setup.prepare("deposit-2", deposit(5)).await.unwrap();
    let error = setup.refused("deposit-2").await;
    assert!(error.contains("the daily key's nonce went from 0 to 2"), "{error}");
    assert!(error.contains("1 of these requests were not signed with this ledger"), "{error}");
    assert!(error.contains("--adopt-chain-state"), "{error}");
    assert_eq!(std::fs::read(&ledger).unwrap(), std::fs::read(setup.path("copy.json")).unwrap());

    // The option alone decides nothing: the words must be typed.
    let cmd =
        SignCmd { adopt_chain_state: true, ..setup.sign_cmd("deposit-2", "deposit-2.signed") };
    let no = |_: &str| -> anyhow::Result<()> { bail!("not confirmed") };
    let error = sign(&cmd, setup.clock(), &setup.vault_url, no).await.unwrap_err();
    assert!(error.to_string().contains("not confirmed"), "{error}");
    assert_eq!(std::fs::read(&ledger).unwrap(), std::fs::read(setup.path("copy.json")).unwrap());
    assert!(!setup.path("deposit-2.signed").exists());
    let mut asked = Vec::new();
    let yes = |expected: &str| {
        asked.push(expected.to_owned());
        Ok(())
    };
    sign(&cmd, setup.clock(), &setup.vault_url, yes).await.unwrap();
    assert_eq!(asked, ["adopt chain state", "deposit-2"]);

    // The decision is in the ledger, with what it was about.
    let recorded = setup.ledger_json("offline");
    let adoption = &recorded["adoptions"][0];
    assert_eq!(adoption["new_ledger"], false, "{adoption}");
    assert_eq!(adoption["before"]["primary_nonce"], 0, "{adoption}");
    assert_eq!(adoption["after"]["primary_nonce"], 2, "{adoption}");
    assert_eq!(adoption["gaps"][0]["nonces"]["unsigned"], 1, "{adoption}");
    // For both keys of this vault, each from where the ledger answered before.
    let roles = adoption["roles"].as_array().unwrap();
    assert_eq!(roles.len(), 2, "{adoption}");
    assert_eq!(roles[0]["role"], "daily", "{adoption}");
    assert_eq!(roles[0]["before"]["nonce"], 0, "{adoption}");
    assert_eq!(roles[0]["after"]["nonce"], 2, "{adoption}");
    assert_eq!(roles[1]["role"], "rescue", "{adoption}");
    assert_eq!(roles[1]["after"]["nonce"], 0, "{adoption}");
    assert_eq!(recorded["adoptions"].as_array().unwrap().len(), 1);
    assert_result(&setup.submit("deposit-2").await, OrderResult::Confirmed, "received 5.0");

    // From here on the ledger accounts for the wallet again, and the option is refused.
    setup.world().advance(60);
    setup.prepare("deposit-3", deposit(5)).await.unwrap();
    let error = format!("{:#}", setup.sign_adopting("deposit-3").await.unwrap_err());
    assert!(error.contains("there is nothing to adopt"), "{error}");
    setup.sign("deposit-3").await.unwrap();
    assert_eq!(setup.ledger_json("offline")["adoptions"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_wallet_made_elsewhere_stops_the_signer() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    // A pause that the rescue key signed outside this machine's ledger.
    setup.world().advance(60);
    setup.forced("pause-9", &OwnerOrder::Pause, PaymentRole::Rescue).await;
    assert_eq!(setup.submit("pause-9").await.result, OrderResult::Confirmed);
    let friend = setup.friend();
    setup.world().advance(60);
    let cmd =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-1", "pay-1", transfer(&friend, 3)) };
    prepare(&cmd, setup.clock()).await.unwrap();
    // The identity file of the signing machine names the authority from before.
    let error = setup.refused("pay-1").await;
    assert!(error.contains("obeys other keys than the current ones"), "{error}");
    // With the file that names the present authority, the ledger still has no request
    // that ended the epoch.
    std::fs::copy(setup.path("online-identity.json"), setup.path("offline-identity.json")).unwrap();
    let error = setup.refused("pay-1").await;
    assert!(error.contains("the wallet went from epoch 0 to epoch 1"), "{error}");
    assert!(error.contains("--adopt-chain-state"), "{error}");
    setup.sign_adopting("pay-1").await.unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 3.0");
    let ledger = setup.ledger_json("offline");
    assert_eq!(ledger["adoptions"][0]["gaps"][0]["epochs"]["unsigned"], 1, "{ledger}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_ledger_on_a_used_wallet_records_where_it_started() {
    let setup = Setup::new(Profile::MlDsa87).await;
    // On a wallet that was never used there is nothing to record.
    setup.world().advance(60);
    setup.prepare("deploy-1", deploy(100)).await.unwrap();
    setup.sign("deploy-1").await.unwrap();
    assert!(setup.ledger_json("offline").get("adoptions").is_none());
    assert_result(&setup.submit("deploy-1").await, OrderResult::Confirmed, "received 100.0");

    // The ledger is lost. A new one starts from the chain's state, on the answer that
    // starts it, and says so in its first entry.
    let ledger = setup.path("offline-ledger.json");
    std::fs::rename(&ledger, setup.path("lost.json")).unwrap();
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    let cmd = SignCmd { new_ledger: true, ..setup.sign_cmd("deposit-1", "deposit-1.signed") };
    let mut asked = Vec::new();
    let yes = |expected: &str| {
        asked.push(expected.to_owned());
        Ok(())
    };
    sign(&cmd, setup.clock(), &setup.vault_url, yes).await.unwrap();
    assert_eq!(asked, ["new ledger", "deposit-1"]);
    let recorded = setup.ledger_json("offline");
    let adoption = &recorded["adoptions"][0];
    assert_eq!(adoption["new_ledger"], true, "{adoption}");
    assert!(adoption["before"].is_null(), "{adoption}");
    assert_eq!(adoption["gaps"][0]["history"]["primary_nonce"], 1, "{adoption}");
    assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
    let outcome = setup.run("deposit-2", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    assert_eq!(setup.ledger_json("offline")["adoptions"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_this_machine_signed_is_never_taken_for_a_request_made_elsewhere() {
    let setup = Setup::new(Profile::MlDsa87).await;
    // The first use, which activates the wallet, and an order whose result the signing
    // machine never sees: it sees no result at all.
    setup.deploy().await;
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    // A request that was signed and never sent, and the one that took its nonce later.
    setup.world().advance(60);
    setup.prepare("deposit-2", deposit(5)).await.unwrap();
    setup.sign("deposit-2").await.unwrap();
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    let outcome = setup.run("deposit-3", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    // The other key, operations on the wallet itself, and the epochs they start.
    let friend = setup.friend();
    let outcome = setup.run_rescue("pay-1", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
    let outcome = setup.run_rescue("pay-2", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    let keys = setup.new_keys("keys-2", 0x74).await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let outcome = setup.run("deposit-4", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let outcome = setup.run_rescue("pay-3", transfer(&friend, 3)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 3.0");
    let ledger = setup.ledger_json("offline");
    assert!(ledger.get("adoptions").is_none(), "{ledger}");
}

/// `prepare` run with the signing machine's own ledger sees what another machine did. It
/// signs nothing, so it answers for nothing: `sign` still stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_at_the_wallet_with_the_signing_ledger_answers_for_nothing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    // A second machine signs with a copy of this ledger; this one never hears of it.
    let ledger = setup.path("offline-ledger.json");
    std::fs::copy(&ledger, setup.path("copy.json")).unwrap();
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    std::fs::copy(setup.path("copy.json"), &ledger).unwrap();

    // The next request is prepared with this very ledger.
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(setup.path("online.json")).unwrap()).unwrap();
    config["ledger"] = ledger.to_str().unwrap().into();
    std::fs::write(setup.path("shared.json"), serde_json::to_vec(&config).unwrap()).unwrap();
    std::fs::copy(setup.path("online-identity.json"), setup.path("shared-identity.json")).unwrap();
    setup.world().advance(60);
    let cmd = PrepareCmd {
        files: setup.files("shared"),
        ..setup.prepare_cmd("deposit-2", "deposit-2", deposit(5))
    };
    prepare(&cmd, setup.clock()).await.unwrap();
    let seen = setup.ledger_json("offline");
    assert_eq!(seen["latest"]["primary_nonce"], 2, "{seen}");

    let error = setup.refused("deposit-2").await;
    assert!(error.contains("the daily key's nonce went from 0 to 2"), "{error}");
    assert!(error.contains("--adopt-chain-state"), "{error}");
    // Neither does a second look, nor the refusal itself.
    let error = setup.refused("deposit-2").await;
    assert!(error.contains("the daily key's nonce went from 0 to 2"), "{error}");
    setup.sign_adopting("deposit-2").await.unwrap();
    let recorded = setup.ledger_json("offline");
    assert_eq!(recorded["adoptions"][0]["gaps"][0]["nonces"]["unsigned"], 1, "{recorded}");
    assert_eq!(recorded["adoptions"].as_array().unwrap().len(), 1);
}

/// A signing run with a vault that lacks the key of the order is not asked about that
/// key, and fails at the key. It has seen the newer state all the same; the run with the
/// right vault is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signing_run_without_the_key_answers_nothing_for_it() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let (words, keys) = setup.make_keys("keys-2").await;
    let outcome = setup.run("migrate-1", migrate(&keys, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    // A second vault for this machine, with the rescue key only.
    let vault = format!(
        "file://{}?master_key={}",
        setup.path("rescue-only-vault.json").display(),
        "cd".repeat(32)
    );
    {
        let restored = Restored::read(&setup.path("offline-identity.json"), &words).unwrap();
        assert_eq!(restored.matched, RestoredAs::Current);
        let store = SecretVaultBuilder::from_url(&vault).await.unwrap();
        restored.store(&store, Some(OnlyKey::Rescue)).await.unwrap();
    }
    // Another machine uses the daily key with a copy of this ledger.
    let ledger = setup.path("offline-ledger.json");
    std::fs::copy(&ledger, setup.path("copy.json")).unwrap();
    let outcome = setup.run("deposit-2", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    std::fs::copy(setup.path("copy.json"), &ledger).unwrap();

    setup.world().advance(60);
    setup.prepare("deposit-3", deposit(5)).await.unwrap();
    let cmd = setup.sign_cmd("deposit-3", "deposit-3.signed");
    let error = sign(&cmd, setup.clock(), &vault, |_| Ok(())).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("does not hold the wallet's current daily key"), "{error}");
    let seen = setup.ledger_json("offline");
    assert_eq!(seen["latest"]["primary_nonce"], 2, "{seen}");
    assert!(seen.get("adoptions").is_none(), "{seen}");

    let error = setup.refused("deposit-3").await;
    assert!(error.contains("the daily key's nonce went from 0 to 2"), "{error}");
    setup.sign_adopting("deposit-3").await.unwrap();
    // The decision was made with both keys at hand, and says so for each.
    let recorded = setup.ledger_json("offline");
    let roles = recorded["adoptions"][0]["roles"].as_array().unwrap().clone();
    assert_eq!(roles.len(), 2, "{recorded}");
    assert_eq!(roles[0]["before"]["nonce"], 0, "{recorded}");
    assert_eq!(roles[0]["after"]["nonce"], 2, "{recorded}");
    assert_eq!(roles[1]["before"], roles[1]["after"], "{recorded}");
    assert_result(&setup.submit("deposit-3").await, OrderResult::Confirmed, "received 5.0");
}

/// The ledger of the machine that prepares and submits has seen every state and signed
/// nothing. Put in the place of the signing machine's ledger, it answers only as far as
/// the requests in it show.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_online_ledger_does_not_answer_for_the_wallet_on_the_signing_machine() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let online = setup.path("online-ledger.json");
    let offline = setup.path("offline-ledger.json");
    std::fs::copy(&online, setup.path("online-before.json")).unwrap();
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");

    // As it was before a request that it never saw.
    std::fs::copy(setup.path("online-before.json"), &offline).unwrap();
    setup.world().advance(60);
    setup.prepare("deposit-2", deposit(5)).await.unwrap();
    let error = setup.refused("deposit-2").await;
    assert!(error.contains("this ledger has no record from before"), "{error}");
    setup.sign_adopting("deposit-2").await.unwrap();
    let recorded = setup.ledger_json("offline");
    // Every request in it came in a signed file, so it answers for no key at all.
    let gaps = recorded["adoptions"][0]["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1, "{recorded}");
    assert_eq!(gaps[0]["history"]["primary_nonce"], 2, "{recorded}");
    assert_result(&setup.submit("deposit-2").await, OrderResult::Confirmed, "received 5.0");

    // As it is now, with every request of the wallet in it: none was signed with it.
    std::fs::copy(&online, &offline).unwrap();
    setup.world().advance(60);
    setup.prepare("deposit-3", deposit(5)).await.unwrap();
    let error = setup.refused("deposit-3").await;
    assert!(error.contains("this ledger has no record from before"), "{error}");
    assert!(!error.contains("more)"), "{error}");
}

/// A signed file that `submit` takes into the signing machine's ledger explains no use of
/// the wallet, whether the wallet had executed it already or `submit` sent it: `sign`
/// still asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_taken_in_by_submit_explains_nothing_at_sign() {
    // How the file reaches the ledger: sent from here, read after it executed, looked at
    // without sending after it executed. The last runs once more with a ledger file that
    // holds no marks.
    for (case, before_execution, no_broadcast, strip) in [
        ("sent", true, false, false),
        ("read", false, false, false),
        ("looked", false, true, false),
        ("old file", false, true, true),
    ] {
        let setup = Setup::new(Profile::MlDsa87).await;
        setup.deploy().await;
        setup.share_the_signing_ledger();
        // Another machine signs with a copy of this ledger; this one never hears of it.
        let ledger = setup.path("offline-ledger.json");
        std::fs::copy(&ledger, setup.path("copy.json")).unwrap();
        setup.world().advance(60);
        setup.prepare("deposit-1", deposit(5)).await.unwrap();
        setup.sign("deposit-1").await.unwrap();
        std::fs::copy(setup.path("copy.json"), &ledger).unwrap();
        if !before_execution {
            assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received");
        }
        // `submit` with the signing machine's ledger.
        let cmd = SubmitCmd {
            files: setup.files("shared"),
            wait_seconds: 60,
            ..setup.given("deposit-1", Look::Signed, no_broadcast)
        };
        let outcome = setup.submit_as(&cmd).await.unwrap();
        assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
        let taken = setup.ledger_json("offline");
        let record = taken["records"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(record["operation"], "deposit-1", "{case}");
        assert_eq!(record["relayed"], true, "{case}: {record}");
        assert_eq!(record.get("adopted").is_some(), !before_execution, "{case}: {record}");
        if strip {
            setup.edit_ledger("offline", |ledger| {
                ledger.as_object_mut().unwrap().remove("accounted").unwrap();
            });
        }

        setup.world().advance(60);
        setup.prepare("deposit-2", deposit(5)).await.unwrap();
        let error = setup.refused("deposit-2").await;
        assert!(error.contains("--adopt-chain-state"), "{case}: {error}");
        setup.sign_adopting("deposit-2").await.unwrap();
        let recorded = setup.ledger_json("offline");
        let gaps = recorded["adoptions"][0]["gaps"].as_array().unwrap().clone();
        let nonces = gaps.iter().find(|gap| gap.get("nonces").is_some()).unwrap();
        // The request of the first deposit, which this ledger signed, counts; the one
        // that came in the file does not.
        assert_eq!(nonces["nonces"]["from"], 0, "{case}: {recorded}");
        assert_eq!(nonces["nonces"]["to"], 2, "{case}: {recorded}");
        assert_eq!(nonces["nonces"]["unsigned"], 1, "{case}: {recorded}");
        // A file without marks holds no request of the rescue key, and is asked for it too.
        assert_eq!(gaps.len(), if strip { 2 } else { 1 }, "{case}: {recorded}");
        assert_result(&setup.submit("deposit-2").await, OrderResult::Confirmed, "received 5.0");
    }
}

/// The same for a pause that another machine signed: taken in by `submit`, it ends no
/// epoch for this ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_wallet_taken_in_by_submit_explains_nothing_at_sign() {
    for (case, before_execution, no_broadcast) in
        [("sent", true, false), ("read", false, false), ("looked", false, true)]
    {
        let setup = Setup::new(Profile::MlDsa87).await;
        setup.deploy().await;
        setup.share_the_signing_ledger();
        setup.world().advance(60);
        setup.forced("pause-9", &OwnerOrder::Pause, PaymentRole::Rescue).await;
        // The machine that prepares the next order is the one whose identity file saw
        // the pause confirmed.
        let online = if before_execution { "shared" } else { "online" };
        if !before_execution {
            assert_eq!(setup.submit("pause-9").await.result, OrderResult::Confirmed, "{case}");
        }
        let cmd = SubmitCmd {
            files: setup.files("shared"),
            wait_seconds: 60,
            ..setup.given("pause-9", Look::Signed, no_broadcast)
        };
        let outcome = setup.submit_as(&cmd).await.unwrap();
        if before_execution {
            assert_eq!(outcome.result, OrderResult::Confirmed, "{case}: {outcome:?}");
        }
        let taken = setup.ledger_json("offline");
        let record = taken["records"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(record["operation"], "pause-9", "{case}");
        assert_eq!(record["relayed"], true, "{case}: {record}");

        let friend = setup.friend();
        setup.world().advance(60);
        let cmd = PrepareCmd {
            files: setup.files(online),
            rescue: true,
            ..setup.prepare_cmd("pay-1", "pay-1", transfer(&friend, 3))
        };
        prepare(&cmd, setup.clock()).await.unwrap();
        std::fs::copy(
            setup.path(&format!("{online}-identity.json")),
            setup.path("offline-identity.json"),
        )
        .unwrap();
        let error = setup.refused("pay-1").await;
        assert!(error.contains("the wallet went from epoch 0 to epoch 1"), "{case}: {error}");
        setup.sign_adopting("pay-1").await.unwrap();
        let ledger = setup.ledger_json("offline");
        assert_eq!(ledger["adoptions"][0]["gaps"][0]["epochs"]["unsigned"], 1, "{case}: {ledger}");
    }
}

/// A request that this ledger signed, that expired unused, and whose expiry was proven by
/// a look without the signed file, explains nothing: when another machine then uses the
/// same nonce, `sign` asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_proven_expired_by_a_look_explains_no_later_use() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.share_the_signing_ledger();
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    // It is never sent. After its deadline, a look with the request file and the signing
    // machine's ledger proves the expiry.
    setup.world().advance(DEFAULT_VALIDITY_SECONDS);
    let look =
        SubmitCmd { files: setup.files("shared"), ..setup.given("deposit-1", Look::Request, true) };
    let outcome = setup.submit_as(&look).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Expired, "{outcome:?}");
    let ledger = setup.ledger_json("offline");
    assert_eq!(ledger["expired"].as_array().unwrap().len(), 1, "{ledger}");
    let record = ledger["records"].as_array().unwrap().last().unwrap();
    assert_eq!(record["operation"], "deposit-1");
    assert!(record.get("proven_expired").is_none_or(|flag| flag == false), "{record}");
    // Another machine signs for the same nonce with a copy of the ledger, and the wallet
    // executes that request. This ledger never hears of it.
    let at = setup.path("offline-ledger.json");
    std::fs::copy(&at, setup.path("copy.json")).unwrap();
    setup.prepare("deposit-2", deposit(5)).await.unwrap();
    setup.sign("deposit-2").await.unwrap();
    assert_result(&setup.submit("deposit-2").await, OrderResult::Confirmed, "received 5.0");
    std::fs::copy(setup.path("copy.json"), &at).unwrap();

    setup.world().advance(60);
    setup.prepare("deposit-3", deposit(5)).await.unwrap();
    let error = setup.refused("deposit-3").await;
    assert!(error.contains("were not signed with this ledger"), "{error}");
    assert!(error.contains("--adopt-chain-state"), "{error}");
    setup.sign_adopting("deposit-3").await.unwrap();
    let ledger = setup.ledger_json("offline");
    let gap = &ledger["adoptions"][0]["gaps"][0]["nonces"];
    assert_eq!(gap["unsigned"], 1, "{ledger}");
    assert_eq!(gap["to"].as_u64().unwrap() - gap["from"].as_u64().unwrap(), 1, "{ledger}");
    assert_result(&setup.submit("deposit-3").await, OrderResult::Confirmed, "received 5.0");
}

/// The same for a pause: one that this ledger signed and that expired unused does not
/// explain the end of the epoch when another machine's pause ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_wallet_proven_expired_by_a_look_explains_no_later_use() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.share_the_signing_ledger();
    setup.world().advance(60);
    setup.prepare("pause-1", OrderArgs::Pause).await.unwrap();
    setup.sign("pause-1").await.unwrap();
    setup.world().advance(DEFAULT_VALIDITY_SECONDS);
    let look =
        SubmitCmd { files: setup.files("shared"), ..setup.given("pause-1", Look::Request, true) };
    let outcome = setup.submit_as(&look).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Expired, "{outcome:?}");
    let ledger = setup.ledger_json("offline");
    assert_eq!(ledger["expired"].as_array().unwrap().len(), 1, "{ledger}");
    // A pause that the rescue key signed outside this ledger ends the epoch.
    setup.forced("pause-9", &OwnerOrder::Pause, PaymentRole::Rescue).await;
    assert_eq!(setup.submit("pause-9").await.result, OrderResult::Confirmed);

    let friend = setup.friend();
    setup.world().advance(60);
    let cmd =
        PrepareCmd { rescue: true, ..setup.prepare_cmd("pay-1", "pay-1", transfer(&friend, 3)) };
    prepare(&cmd, setup.clock()).await.unwrap();
    std::fs::copy(setup.path("online-identity.json"), setup.path("offline-identity.json")).unwrap();
    let error = setup.refused("pay-1").await;
    assert!(error.contains("the wallet went from epoch 0 to epoch 1"), "{error}");
    assert!(error.contains("--adopt-chain-state"), "{error}");
    setup.sign_adopting("pay-1").await.unwrap();
    let ledger = setup.ledger_json("offline");
    assert_eq!(ledger["adoptions"][0]["gaps"][0]["epochs"]["unsigned"], 1, "{ledger}");
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 3.0");
}

/// A look at the outcome answers for nothing and keeps the wallet's state only where it
/// may write: with the signed file. Without it the ledger stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_moves_no_mark_and_keeps_a_state_only_with_the_signed_file() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    // Somebody else sends it; the online machine has not seen the wallet since.
    setup.deliver_signed("pay-1");

    // Looked at with the signing machine's own ledger, which holds the marks.
    setup.share_the_signing_ledger();
    let marks = setup.ledger_json("offline")["accounted"].clone();
    assert!(marks["daily"].is_object() && marks["rescue"].is_object(), "{marks}");
    for look in [Look::Request, Look::Signed] {
        let cmd = SubmitCmd { files: setup.files("shared"), ..setup.given("pay-1", look, true) };
        let outcome = setup.submit_as(&cmd).await.unwrap();
        assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
        let ledger = setup.ledger_json("offline");
        assert_eq!(ledger["accounted"], marks, "{look:?}");
        assert!(ledger.get("adoptions").is_none(), "{look:?}");
    }

    // With the online machine's ledger: the look without the signed file writes nothing,
    // the look with it keeps the state the wallet has now.
    let before = setup.ledger_json("online");
    let states = |ledger: &serde_json::Value| {
        ledger.get("states").and_then(|list| list.as_array()).map_or(0, Vec::len)
    };
    let outcome = setup.observe("pay-1", Look::Request).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    assert_eq!(setup.ledger_json("online"), before);
    let outcome = setup.observe("pay-1", Look::Signed).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
    let after = setup.ledger_json("online");
    assert_eq!(states(&after), states(&before) + 1, "{after}");
    assert!(after.get("accounted").is_none() && after.get("adoptions").is_none(), "{after}");
}

/// A frozen account and an account that is gone are named by a look as by every other
/// command. Neither reads as a request that is still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_at_a_frozen_or_deleted_wallet_is_refused_and_never_open() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    let (kept, sent) = (setup.kept(), setup.sent());
    setup.freeze_wallet();
    for look in [Look::Request, Look::Signed] {
        let cmd = setup.given("deposit-1", look, true);
        let error = format!("{:#}", setup.submit_as(&cmd).await.unwrap_err());
        assert!(error.contains("is frozen") && error.contains("restore-state"), "{error}");
    }
    setup.delete();
    for look in [Look::Request, Look::Signed] {
        let cmd = setup.given("deposit-1", look, true);
        let error = format!("{:#}", setup.submit_as(&cmd).await.unwrap_err());
        assert!(error.contains("does not exist on the chain"), "{error}");
    }
    assert_eq!((setup.kept(), setup.sent()), (kept, sent));
}

/// A look that stops after it stored the proof of an expiry gives the same answer when
/// it is run again, from either file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expiry_seen_without_the_signature_reads_the_same_after_a_stop() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    setup.world().advance(DEFAULT_VALIDITY_SECONDS);
    let cmd = setup.given("pay-1", Look::Request, true);
    stopped("submit-expiry-noted", setup.submit_as(&cmd)).await;
    assert_eq!(setup.expiries().len(), 1);
    let kept = setup.kept();
    let again = setup.observe("pay-1", Look::Request).await;
    assert_result(&again, OrderResult::Expired, "prepare it again");
    assert_eq!(setup.kept(), kept);
    let signed = setup.observe("pay-1", Look::Signed).await;
    assert_eq!(signed.result, again.result);
    assert_eq!(signed.detail, again.detail);
    assert_eq!(setup.expiries().len(), 1);
}

/// A look sends nothing, so it passes none of the places where sending can stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_reaches_no_stop_of_sending() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x7b).await;
    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    let sending = [
        "submit-observed",
        "submit-candidate",
        "submit-recorded",
        "submit-before-kept",
        "submit-sent",
    ];
    for point in sending {
        for look in [Look::Request, Look::Signed] {
            crash::arm(point);
            let outcome = setup.observe("migrate-1", look).await;
            assert_eq!(outcome.result, OrderResult::Open, "{point} {look:?}");
            assert!(crash::armed(), "{point} was reached by a look");
            crash::reset();
        }
    }
}

/// Every place where a command can stop between its first write and its last. The tests
/// below stop a command there and run it again.
const PREPARE_STOPS: &[&str] = &["prepare-observed", "prepare-noted", "prepare-placed"];
const SIGN_STOPS: &[&str] = &["sign-observed", "sign-signed", "sign-recorded", "sign-written"];
const SUBMIT_STOPS: &[&str] = &[
    "submit-observed",
    "submit-recorded",
    "submit-sent",
    "submit-adopted",
    "submit-judged",
    "submit-settled",
];
/// Stops that only an operation on the wallet itself reaches.
const CONTROL_STOPS: &[&str] = &["sign-candidate", "submit-candidate", "submit-before-kept"];
const OTHER_STOPS: &[&str] = &["sign-ledger-opened", "submit-expired", "submit-expiry-noted"];

#[test]
fn every_stop_in_the_commands_has_a_test() {
    let source = include_str!("wallet_owner_cmd.rs");
    let mut named: Vec<&str> =
        source.split("crash::at(\"").skip(1).map(|rest| rest.split('"').next().unwrap()).collect();
    named.sort_unstable();
    let mut tested = [PREPARE_STOPS, SIGN_STOPS, SUBMIT_STOPS, CONTROL_STOPS, OTHER_STOPS].concat();
    tested.sort_unstable();
    assert_eq!(named, tested);
}

/// Run a command that stops at `point`, as a crash there would stop it.
async fn stopped<T: std::fmt::Debug>(
    point: &'static str,
    command: impl Future<Output = anyhow::Result<T>>,
) {
    crash::arm(point);
    let error = command.await.expect_err("the command did not stop");
    assert!(crash::is(&error), "{point}: {error:#}");
    assert!(!crash::armed(), "{point} was not reached");
}

/// One order with a stop at `point`, and every command run again after it stopped. One
/// request is signed for it, its message goes out once, and no record of it is lost.
async fn rerun_after_a_stop(
    setup: &Setup,
    point: &'static str,
    operation: &str,
    order: OrderArgs,
) -> Outcome {
    setup.world().advance(60);
    let cmd = setup.prepare_cmd(operation, operation, order);
    let signed = format!("{operation}.signed");
    let records = setup.records("offline");
    if point.starts_with("prepare-") {
        stopped(point, prepare(&cmd, setup.clock())).await;
        // Once the directory is in place it is the request, and no second one is made.
        let again = prepare(&cmd, setup.clock()).await;
        assert_eq!(again.is_err(), point == "prepare-placed", "{point}");
    } else {
        prepare(&cmd, setup.clock()).await.unwrap();
    }
    assert!(setup.path(operation).join(REQUEST_FILE).exists(), "{point}");

    if point.starts_with("sign-") {
        stopped(point, setup.sign(operation)).await;
        let written = setup.path(&signed).exists();
        let recorded = setup.records("offline") - records;
        match point {
            // No signature left the machine, and nothing says that one did.
            "sign-observed" | "sign-candidate" | "sign-signed" => {
                assert_eq!((written, recorded), (false, 0), "{point}");
            }
            // The record is there before the file is.
            "sign-recorded" => assert_eq!((written, recorded), (false, 1), "{point}"),
            "sign-written" => assert_eq!((written, recorded), (true, 1), "{point}"),
            other => panic!("{other} is no stop of sign"),
        }
        // A file that is there is the signed order, and is not written again.
        assert_eq!(setup.sign(operation).await.is_err(), written, "{point}");
    } else {
        setup.sign(operation).await.unwrap();
    }
    // One record for the request, and the file holds exactly the recorded signature.
    assert_eq!(setup.records("offline"), records + 1, "{point}");
    let file: SignedFile = read_json(&setup.path(&signed)).unwrap();
    let ledger = std::fs::read_to_string(setup.path("offline-ledger.json")).unwrap();
    assert!(ledger.contains(&file.message_boc), "{point}");

    let sent = setup.world().broadcasts.len();
    if point.starts_with("submit-") {
        stopped(point, setup.submit_for(operation, 60)).await;
    }
    let outcome = setup.submit(operation).await;
    // The message went out once, whichever run sent it, and a further run sends nothing
    // and reads the same result.
    assert_eq!(setup.world().broadcasts.len(), sent + 1, "{point}");
    let again = setup.submit(operation).await;
    assert_eq!(again.result, outcome.result, "{point}");
    assert_eq!(again.detail, outcome.detail, "{point}");
    assert_eq!(setup.world().broadcasts.len(), sent + 1, "{point}");
    outcome
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_is_made_once_wherever_a_command_stops() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let stops = PREPARE_STOPS.iter().chain(SIGN_STOPS).chain(SUBMIT_STOPS);
    for (index, point) in stops.copied().enumerate() {
        let before = setup.stored();
        let pool = setup.world().balance(&setup.pool);
        let name = format!("deposit-{index}");
        let outcome = rerun_after_a_stop(&setup, point, &name, deposit(5)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
        let after = setup.stored();
        assert_eq!(after.primary_nonce, before.primary_nonce + 1, "{point}");
        assert_eq!(after.rescue_nonce, before.rescue_nonce, "{point}");
        let paid = setup.world().balance(&setup.pool) - pool;
        assert!(paid > u128::from(4 * TOS) && paid <= u128::from(5 * TOS), "{point}: {paid}");
    }
    assert!(setup.ledger_json("offline").get("adoptions").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keys_are_installed_once_wherever_a_command_stops() {
    let stops = CONTROL_STOPS.iter().chain(&["sign-recorded", "submit-sent", "submit-judged"]);
    for (index, point) in stops.copied().enumerate() {
        let setup = Setup::new(Profile::MlDsa65).await;
        setup.deploy().await;
        let before = setup.stored();
        let keys = setup.new_keys("keys-2", 0x80 + index as u8).await;
        let outcome = rerun_after_a_stop(&setup, point, "migrate-1", migrate(&keys, 1)).await;
        assert_result(&outcome, OrderResult::Confirmed, "the wallet holds the new keys");
        assert_eq!(setup.stored().epoch, before.epoch + 1, "{point}");
        assert_authority(&setup.identity("online"), "current", &keys, 1);
        // The new daily key signs: neither machine lost the keys it had made.
        let outcome = setup.run("deposit-1", deposit(5)).await;
        assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
        assert_authority(&setup.identity("offline"), "current", &keys, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_observation_does_not_judge_by_a_state_behind_the_ledger() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("pay-1", transfer(&friend, 5)).await.unwrap();
    setup.sign("pay-1").await.unwrap();
    // The newest block before the payment executes, as the verifier proves it.
    let earlier = std::fs::read(setup.path("world.json")).unwrap();
    assert_result(&setup.submit("pay-1").await, OrderResult::Confirmed, "received 5.0");
    // The ledger sees the wallet with the nonce used, when the next business is prepared.
    setup.world().advance(60);
    setup.prepare("pay-2", transfer(&friend, 6)).await.unwrap();
    for look in [Look::Request, Look::Signed] {
        assert_eq!(setup.observe("pay-1", look).await.result, OrderResult::Confirmed);
    }

    // The source of the proofs falls back to the earlier block: a verified state in which
    // the request is unused and its deadline ahead. Neither look calls the request open.
    std::fs::write(setup.path("world.json"), &earlier).unwrap();
    let (kept, sent) = (setup.kept(), setup.sent());
    for look in [Look::Request, Look::Signed] {
        let cmd = setup.given("pay-1", look, true);
        let error = format!("{:#}", setup.submit_as(&cmd).await.expect_err("it gave a result"));
        assert!(error.contains("older than one this ledger has seen"), "{look:?}: {error}");
        assert_eq!((setup.kept(), setup.sent()), (kept.clone(), sent), "{look:?}");
        keep_sample("refused-state-behind-the-ledger.stderr", &error);
    }
    // With the newest block again, both read the result.
    setup.world().publish();
    for look in [Look::Request, Look::Signed] {
        assert_eq!(setup.observe("pay-1", look).await.result, OrderResult::Confirmed);
    }
}

/// A wallet to pay: its birth identity, the address that follows from it, and its public
/// identity file.
struct Payee {
    birth: wallet_self_pay::Birth,
    recipient: RecipientBirth,
    address: MsgAddressInt,
    file: PathBuf,
}

/// The fields a result line has only for a payment that is settled by its credit.
const CREDIT_FIELDS: [&str; 5] = [
    "settlement",
    "sent_nanotos",
    "storage_charged_nanotos",
    "recipient_executed",
    "recipient_status",
];

fn pay_identity(file: &Path, nanotos: u64) -> OrderArgs {
    OrderArgs::Transfer { to: None, to_identity: Some(file.to_owned()), amount_nanotos: nanotos }
}

/// A number of a result line.
fn nanotos(outcome: &Outcome, field: &str) -> u128 {
    line(outcome)[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {outcome:?}"))
        .parse()
        .unwrap()
}

impl Setup {
    /// Another wallet of this network, with its public identity file in the format that
    /// `wallet create` writes. Nobody holds its keys; it only receives.
    fn payee(&self, name: &str, profile: Profile, seed: u8) -> Payee {
        let birth = wallet_self_pay::Birth {
            profile,
            global_id: GLOBAL_ID,
            namespace: NAMESPACE,
            wallet_id: u32::from(seed),
            primary_key: vec![seed; profile.primary_key_bytes()],
            rescue_key: [seed; 32],
        };
        let recipient = RecipientBirth::of(&birth);
        let address = recipient.address().unwrap();
        let file = self.path(name);
        let identity = serde_json::json!({
            "schema": format!("tos-quantum-self-pay-identity-v{}", profile.state_version()),
            "name": name,
            "address": address.to_string(),
            "global_id": GLOBAL_ID,
            "namespace": hex::encode(NAMESPACE),
            "wallet_id": birth.wallet_id,
            "primary_key": recipient.primary_key,
            "rescue_key": recipient.rescue_key,
        });
        std::fs::write(&file, serde_json::to_vec_pretty(&identity).unwrap()).unwrap();
        Payee { birth, recipient, address, file }
    }

    fn edit_file(&self, file: &Path, change: impl FnOnce(&mut serde_json::Value)) {
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        change(&mut value);
        std::fs::write(file, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }

    fn request_file(&self, operation: &str) -> serde_json::Value {
        let text = std::fs::read(self.path(operation).join(REQUEST_FILE)).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    fn status(&self, address: &MsgAddressInt) -> AccountStatus {
        let world = self.world();
        world.chain.get_account(address).map_or(AccountStatus::AccStateNonexist, Account::status)
    }

    /// Put an account in the place of the one that a first payment created, as no
    /// transaction of this test could, and make it the proven state.
    fn replace(&self, address: &MsgAddressInt, account: impl FnOnce(&Account, u32) -> Account) {
        let mut world = self.world();
        let old = world.chain.get_account(address).unwrap().clone();
        let new = account(&old, world.chain.now());
        world.chain.set_account(address.clone(), new);
        world.advance(60);
    }

    /// An uninitialized account without money that owes storage fees.
    fn owe(&self, address: &MsgAddressInt, debt: u64) {
        self.world().fund(address, TOS);
        self.replace(address, |old, _| {
            let mut account = old.clone();
            account.set_balance(CurrencyCollection::with_coins(0));
            account.set_due_payment(Some(debt.into()));
            account
        });
    }

    fn freeze(&self, address: &MsgAddressInt) {
        self.replace(address, |old, now| {
            let balance = old.balance().cloned().unwrap_or_default();
            Account::frozen(address.clone(), balance, 0, now, None, [0x77; 32].into())
        });
    }

    /// `sign --new-ledger --recipient-identity` on a machine without a ledger, refused:
    /// the refusal comes before a ledger is started, and the stop after opening one is
    /// not reached.
    async fn refused_before_the_ledger(&self, operation: &str, reference: &Path) -> String {
        let ledger = self.path("offline-ledger.json");
        std::fs::rename(&ledger, self.path("aside.json")).unwrap();
        let cmd = SignCmd {
            new_ledger: true,
            recipient_identity: Some(reference.to_owned()),
            ..self.sign_cmd(operation, &format!("{operation}.signed"))
        };
        crash::arm("sign-ledger-opened");
        let refusal = sign(&cmd, self.clock(), &self.vault_url, |_| Ok(())).await;
        let reached = !crash::armed();
        crash::reset();
        let refusal = format!("{:#}", refusal.expect_err("it was signed"));
        assert!(!reached, "the ledger was opened before the refusal: {refusal}");
        assert!(!ledger.exists(), "{refusal}");
        std::fs::rename(self.path("aside.json"), &ledger).unwrap();
        refusal
    }

    async fn sign_with(&self, operation: &str, reference: Option<&Path>) -> anyhow::Result<()> {
        let cmd = SignCmd {
            recipient_identity: reference.map(Path::to_owned),
            ..self.sign_cmd(operation, &format!("{operation}.signed"))
        };
        sign(&cmd, self.clock(), &self.vault_url, |_| Ok(())).await
    }

    /// What `sign` puts on the screen for a prepared transfer: the order as it was
    /// rebuilt, and the lines about the recipient.
    async fn shown(&self, operation: &str, reference: Option<&Path>) -> anyhow::Result<String> {
        let trusted = Trusted::load(&self.files("offline"), self.clock()).unwrap();
        let request: RequestFile = read_json(&self.path(operation).join(REQUEST_FILE)).unwrap();
        let at = ReadPolicy::Historical((&request.checkpoint).into());
        let wallet = trusted
            .offline(self.path(operation).join(WALLET_PROOF))
            .unwrap()
            .read_funded_account_with_config(&self.wallet, &CONFIG_PARAMS_WITH_POLICY, &at)
            .await
            .unwrap();
        let deadline = request.terms.deadline;
        let evaluated =
            trusted.evaluate(operation, &request.order, false, deadline, &wallet, None)?;
        let cmd = SignCmd {
            recipient_identity: reference.map(Path::to_owned),
            ..self.sign_cmd(operation, "unused.signed")
        };
        let now = seconds(&self.clock()).unwrap();
        let screen = screen(&trusted, operation, &evaluated, &wallet, "hash", now);
        Ok(format!("{screen}{}", recipient_lines(&cmd, &request, &evaluated)?))
    }

    /// Prepare and sign a payment to an identity, with the trusted file on the signing
    /// machine, and send it.
    async fn pay(&self, operation: &str, payee: &Payee, nanotos: u64) -> Outcome {
        self.world().advance(60);
        self.prepare(operation, pay_identity(&payee.file, nanotos)).await.unwrap();
        self.sign_with(operation, Some(&payee.file)).await.unwrap();
        self.submit(operation).await
    }
}

/// The result line of a payment that is settled by its credit has exactly these fields
/// besides the ones every line has.
#[track_caller]
fn assert_credit_only(outcome: &Outcome, status: &str, executed: bool) {
    let line = line(outcome);
    assert_eq!(line["settlement"], "credit-only", "{line}");
    assert_eq!(line["order"], "transfer", "{line}");
    assert_eq!(line["recipient_status"], status, "{line}");
    assert_eq!(line["recipient_executed"], executed, "{line}");
    for field in
        ["requested_nanotos", "sent_nanotos", "credited_nanotos", "storage_charged_nanotos"]
    {
        assert!(line[field].as_str().is_some_and(|text| text.parse::<u128>().is_ok()), "{line}");
    }
    assert!(line.get("pool_paid_nanotos").is_none() && line.get("arrived_nanotos").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_without_an_account_is_paid_by_its_identity_and_settled_by_its_credit() {
    a_wallet_without_an_account_is_paid_with(Profile::MlDsa87, Profile::MlDsa65).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_without_an_account_is_paid_by_its_identity_and_settled_by_its_credit_mldsa65() {
    a_wallet_without_an_account_is_paid_with(Profile::MlDsa65, Profile::MlDsa87).await;
}

async fn a_wallet_without_an_account_is_paid_with(payer: Profile, theirs: Profile) {
    let setup = Setup::new(payer).await;
    // The recipient's file is one that the enrollment itself wrote, for a wallet of the
    // other version on this network, with keys in a vault of its own.
    let file = setup.path("their-identity.json");
    let vault = format!(
        "file://{}?master_key={}",
        setup.path("their-vault.json").display(),
        "ef".repeat(32)
    );
    let network = (GLOBAL_ID, NAMESPACE);
    enroll_fixture(&vault, &file, theirs, network, Vec::new()).await.unwrap();
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let address: MsgAddressInt = written["address"].as_str().unwrap().parse().unwrap();
    assert_ne!(address, setup.wallet);
    assert_eq!(setup.status(&address), AccountStatus::AccStateNonexist);

    setup.world().advance(60);
    setup.prepare("first", pay_identity(&file, 5 * TOS)).await.unwrap();
    // The request carries the six items of the birth identity and no address.
    let request = setup.request_file("first");
    let carried = &request["order"]["transfer_to_identity"];
    assert_eq!(carried["amount_nanotos"], 5 * TOS);
    let mut items: Vec<_> = carried["recipient"].as_object().unwrap().keys().cloned().collect();
    items.sort();
    assert_eq!(
        items,
        ["global_id", "namespace", "primary_key", "rescue_key", "version", "wallet_id"]
    );
    assert_eq!(carried["recipient"]["version"], theirs.state_version());
    assert_eq!(carried["recipient"]["primary_key"], written["primary_key"]);
    assert!(!request.to_string().contains(&address.to_string()), "a typed address travels");
    assert_eq!(request["recipient_reported"], "not_active");

    // The screen: the computed address, the birth keys, and what the owner must know.
    let daily = hex::decode(written["primary_key"].as_str().unwrap()).unwrap();
    let text = setup.shown("first", None).await.unwrap();
    for shown in [
        "transfer to a wallet named by its birth identity (workchain 0)".to_owned(),
        format!("           recipient  {address}"),
        format!("recipient birth daily key (SHA-256)  {}", key_fingerprint(&daily)),
        format!("recipient birth rescue key  {}", written["rescue_key"].as_str().unwrap()),
        "these are the keys the address was created from; after a key change the wallet obeys \
         other keys"
            .to_owned(),
        "not bounceable: this payment will not come back".to_owned(),
        format!("to {address}, mode 3, not bounceable"),
        "the online machine reports the recipient as not active yet (not verified on this \
         machine)"
            .to_owned(),
        "no trusted recipient file was given: compare the address with a reference you \
         obtained yourself"
            .to_owned(),
    ] {
        assert!(text.contains(&shown), "{shown} is missing in {text}");
    }
    assert!(!text.contains("recipient matches the trusted file"), "{text}");
    if payer == Profile::MlDsa87 {
        keep_sample("screen-to-identity-without-reference.txt", &text);
    }
    // With the recipient's file on the signing machine the comparison is made for the owner.
    let reference = setup.path("trusted-recipient.json");
    std::fs::copy(&file, &reference).unwrap();
    let text = setup.shown("first", Some(&reference)).await.unwrap();
    let matched = format!("recipient matches the trusted file {}", shown_path(&reference));
    assert!(text.contains(&matched), "{text}");
    assert!(!text.contains("no trusted recipient file"), "{text}");
    if payer == Profile::MlDsa87 {
        keep_sample("screen-to-identity-with-reference.txt", &text);
    }

    setup.sign_with("first", Some(&reference)).await.unwrap();
    let outcome = setup.submit("first").await;
    assert_result(&outcome, OrderResult::Confirmed, "not active yet and executed nothing");
    assert_credit_only(&outcome, "uninit", false);
    let paid = u128::from(5 * TOS);
    assert_eq!(nanotos(&outcome, "requested_nanotos"), paid);
    assert_eq!(nanotos(&outcome, "sent_nanotos"), paid);
    assert_eq!(nanotos(&outcome, "credited_nanotos"), paid);
    assert_eq!(nanotos(&outcome, "storage_charged_nanotos"), 0);
    assert_eq!(setup.world().balance(&address), paid);
    assert_eq!(setup.status(&address), AccountStatus::AccStateUninit);
    // The message really was not bounceable, and nothing came back.
    let message = signed_message(&setup, "first.signed");
    assert!(message.ext_in_header().is_some());
    if payer == Profile::MlDsa87 {
        keep_line("credit-only-confirmed-no-account", &outcome);
    }
    // Both kinds of look read the same result, with the same fields.
    let seen = look_both_ways(&setup, "first").await;
    let mut sent = line(&outcome);
    let mut looked = line(&seen);
    for line in [&mut sent, &mut looked] {
        line.as_object_mut().unwrap().remove("message_hash");
    }
    assert_eq!(sent, looked);

    // The same wallet again: now it has an account that is not initialized.
    setup.world().advance(86_400);
    setup.prepare("second", pay_identity(&file, 2 * TOS)).await.unwrap();
    assert_eq!(setup.request_file("second")["recipient_reported"], "not_active");
    setup.sign_with("second", Some(&reference)).await.unwrap();
    let outcome = setup.submit("second").await;
    assert_result(&outcome, OrderResult::Confirmed, "was credited 2.000000000 TOS");
    assert_credit_only(&outcome, "uninit", false);
    // A day of storage for an account without code, taken from the balance.
    let storage = nanotos(&outcome, "storage_charged_nanotos");
    assert!(storage > 0 && storage < u128::from(TOS / 1_000), "{outcome:?}");
    assert_eq!(setup.world().balance(&address), paid + u128::from(2 * TOS) - storage);
    if payer == Profile::MlDsa87 {
        keep_line("credit-only-confirmed-uninitialized", &outcome);
    }
    look_both_ways(&setup, "second").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_storage_debt_is_reported_apart_from_the_credit() {
    let setup = Setup::new(Profile::MlDsa87).await;
    let limit = {
        let world = setup.world();
        world.chain.config_params().gas_prices(false).unwrap().delete_due_limit
    };
    assert!(limit >= 4, "{limit}");

    // A debt that the payment covers: the credit is whole, the debt is taken from it in
    // the storage phase of the same transaction, and the recipient keeps the rest.
    let payee = setup.payee("owing.json", Profile::MlDsa65, 0x51);
    let debt = limit / 2;
    setup.owe(&payee.address, debt);
    let amount = debt * 4;
    let outcome = setup.pay("covered", &payee, amount).await;
    assert_result(&outcome, OrderResult::Confirmed, "storage charges took");
    assert_credit_only(&outcome, "uninit", false);
    assert_eq!(nanotos(&outcome, "sent_nanotos"), u128::from(amount));
    assert_eq!(nanotos(&outcome, "credited_nanotos"), u128::from(amount));
    let storage = nanotos(&outcome, "storage_charged_nanotos");
    // The debt, and the fee for the minutes since the account last paid.
    let fee = storage.checked_sub(u128::from(debt)).expect("the debt was collected");
    assert!(fee < u128::from(TOS / 1_000), "{outcome:?}");
    assert_eq!(setup.world().balance(&payee.address), u128::from(amount) - storage);
    keep_line("credit-only-confirmed-storage-debt", &outcome);
    look_both_ways(&setup, "covered").await;

    // A payment that a proven debt would consume is not prepared: it must exceed the
    // debt by 1 TOS. The refusal names the debt and the least amount.
    let payee = setup.payee("deep.json", Profile::MlDsa65, 0x52);
    setup.owe(&payee.address, debt);
    let least = debt + TOS;
    for amount in [1, debt / 2, debt, least - 1] {
        let error = setup.not_prepared("consumed", pay_identity(&payee.file, amount), false).await;
        let text = format!(
            "the recipient owes {debt} nanotos of storage; a payment of {amount} nanotos would \
             be consumed by that debt and the account could be deleted. Send at least {least} \
             nanotos"
        );
        assert!(error.contains(&text), "{error}");
        assert!(!setup.path("consumed").exists());
        if amount == debt / 2 {
            keep_sample("refused-payment-below-storage-debt.stderr", &error);
        }
    }
    let outcome = setup.pay("least", &payee, least).await;
    assert_result(&outcome, OrderResult::Confirmed, "storage charges took");
    assert_credit_only(&outcome, "uninit", false);
    let storage = nanotos(&outcome, "storage_charged_nanotos");
    assert_eq!(setup.world().balance(&payee.address), u128::from(least) - storage);
    assert!(setup.world().balance(&payee.address) > u128::from(TOS - TOS / 1_000));
    // The same holds for an active account that owes storage.
    let active = setup.payee("active-owing.json", Profile::MlDsa65, 0x54);
    setup.world().fund(&active.address, TOS);
    let init = active.birth.build().unwrap();
    setup.replace(&active.address, |_, now| {
        let value = CurrencyCollection::with_coins(0);
        let mut account =
            Account::active(active.address.clone(), value, 0, now, init.clone(), 0).unwrap();
        account.set_due_payment(Some(debt.into()));
        account
    });
    let error = setup.not_prepared("consumed", pay_identity(&active.file, debt), false).await;
    assert!(error.contains(&format!("Send at least {least} nanotos")), "{error}");
    // An account without a debt, and no account at all, take any amount.
    let fresh = setup.payee("fresh.json", Profile::MlDsa65, 0x55);
    setup.world().advance(60);
    setup.prepare("absent-small", pay_identity(&fresh.file, 1)).await.unwrap();
    setup.world().fund(&fresh.address, TOS);
    setup.world().advance(60);
    setup.prepare("uninit-small", pay_identity(&fresh.file, 1)).await.unwrap();

    // A debt that arises after the request was prepared is not seen. When it consumes the
    // payment, the account, not initialized and empty, is deleted in the same transaction.
    // An account that does not exist has no history to start from: nothing is concluded.
    let payee = setup.payee("later.json", Profile::MlDsa65, 0x56);
    setup.world().advance(60);
    setup.prepare("swallowed", pay_identity(&payee.file, debt / 2)).await.unwrap();
    setup.sign_with("swallowed", Some(&payee.file)).await.unwrap();
    setup.owe(&payee.address, debt);
    let outcome = setup.submit("swallowed").await;
    assert_result(&outcome, OrderResult::Unknown, "the recipient has no account now");
    assert_eq!(setup.status(&payee.address), AccountStatus::AccStateNonexist);
    keep_line("credit-only-unknown-all-taken-by-debt", &outcome);

    // The same with a debt above the limit of the network.
    let payee = setup.payee("gone.json", Profile::MlDsa65, 0x53);
    setup.world().advance(60);
    setup.prepare("deleted", pay_identity(&payee.file, limit / 2)).await.unwrap();
    setup.sign_with("deleted", Some(&payee.file)).await.unwrap();
    setup.owe(&payee.address, limit.checked_mul(3).unwrap());
    let outcome = setup.submit("deleted").await;
    assert_result(&outcome, OrderResult::Unknown, "the recipient has no account now");
    assert_eq!(setup.status(&payee.address), AccountStatus::AccStateNonexist);
    for field in CREDIT_FIELDS {
        assert!(line(&outcome).get(field).is_none(), "{field}: {outcome:?}");
    }
    keep_line("credit-only-unknown-account-deleted", &outcome);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_wallet_is_paid_by_its_identity_under_its_birth_keys() {
    an_active_wallet_is_paid_with(Profile::MlDsa87, Profile::MlDsa65).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_wallet_is_paid_by_its_identity_under_its_birth_keys_mldsa65() {
    an_active_wallet_is_paid_with(Profile::MlDsa65, Profile::MlDsa87).await;
}

async fn an_active_wallet_is_paid_with(payer: Profile, theirs: Profile) {
    let setup = Setup::new(payer).await;
    let payee = setup.payee("active.json", theirs, 0x61);
    // The wallet is deployed with the code and data of its birth identity.
    setup.world().fund(&payee.address, TOS);
    let init = payee.birth.build().unwrap();
    setup.replace(&payee.address, |_, now| {
        let value = CurrencyCollection::with_coins(TOS);
        Account::active(payee.address.clone(), value, 0, now, init.clone(), 0).unwrap()
    });
    // Its keys were replaced since: the file names other current keys, a candidate, a
    // pool and a name. None of that is read.
    let later = key_fingerprint(&vec![0x99; theirs.primary_key_bytes()]);
    setup.edit_file(&payee.file, |file| {
        file["name"] = "renamed".into();
        file["pools"] = serde_json::json!([{"name": "x", "initial_operator": "not an address"}]);
        file["current"] = serde_json::json!({
            "primary_key": "99".repeat(theirs.primary_key_bytes()),
            "rescue_key": "98".repeat(32),
            "policy": 2,
        });
        file["candidate"] = serde_json::json!({"anything": [1, 2, 3]});
    });

    setup.world().advance(60);
    setup.prepare("pay", pay_identity(&payee.file, 3 * TOS)).await.unwrap();
    let request = setup.request_file("pay");
    assert_eq!(request["recipient_reported"], "active");
    let carried: RecipientBirth =
        serde_json::from_value(request["order"]["transfer_to_identity"]["recipient"].clone())
            .unwrap();
    assert_eq!(carried, payee.recipient);
    let text = setup.shown("pay", Some(&payee.file)).await.unwrap();
    for shown in [
        format!("           recipient  {}", payee.address),
        format!(
            "recipient birth daily key (SHA-256)  {}",
            key_fingerprint(&payee.birth.primary_key)
        ),
        format!("recipient birth rescue key  {}", hex::encode(payee.birth.rescue_key)),
        "after a key change the wallet obeys other keys".to_owned(),
        "the online machine reports the recipient as active (not verified on this machine)"
            .to_owned(),
        "not bounceable: this payment will not come back".to_owned(),
    ] {
        assert!(text.contains(&shown), "{shown} is missing in {text}");
    }
    // Neither the current keys of the file nor its other sections reach the screen.
    for hidden in [later.as_str(), &"98".repeat(32), "renamed", "not active yet"] {
        assert!(!text.contains(hidden), "{hidden} is shown in {text}");
    }
    if payer == Profile::MlDsa87 {
        keep_sample("screen-to-identity-active-recipient.txt", &text);
    }

    setup.sign_with("pay", Some(&payee.file)).await.unwrap();
    let before = setup.world().balance(&payee.address);
    let outcome = setup.submit("pay").await;
    assert_result(&outcome, OrderResult::Confirmed, "the recipient is active");
    let executed = line(&outcome)["recipient_executed"].as_bool().unwrap();
    assert_credit_only(&outcome, "active", executed);
    assert_eq!(nanotos(&outcome, "credited_nanotos"), u128::from(3 * TOS));
    let gained = setup.world().balance(&payee.address) - before;
    // The credit, less storage and the gas of the wallet's own code.
    assert!(gained <= u128::from(3 * TOS) && gained > u128::from(3 * TOS - TOS / 10), "{gained}");
    if payer == Profile::MlDsa87 {
        keep_line("credit-only-confirmed-active", &outcome);
    }
    look_both_ways(&setup, "pay").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_recipient_is_refused_and_one_frozen_later_is_a_failed_payment() {
    let setup = Setup::new(Profile::MlDsa87).await;
    let payee = setup.payee("frozen.json", Profile::MlDsa65, 0x71);
    setup.world().fund(&payee.address, TOS);
    setup.world().advance(60);
    // Prepared while the account is only uninitialized.
    setup.prepare("early", pay_identity(&payee.file, 4 * TOS)).await.unwrap();
    setup.sign_with("early", Some(&payee.file)).await.unwrap();

    setup.freeze(&payee.address);
    assert_eq!(setup.status(&payee.address), AccountStatus::AccStateFrozen);
    let error = setup.not_prepared("late", pay_identity(&payee.file, 4 * TOS), false).await;
    assert!(error.contains("the recipient's account is frozen"), "{error}");
    assert!(!setup.path("late").exists());
    keep_sample("refused-recipient-frozen.stderr", &error);

    // The signed payment still executes: the money is credited to an account nobody can
    // use as it is, and does not come back.
    let wallet = setup.world().balance(&setup.wallet);
    let outcome = setup.submit("early").await;
    assert_result(&outcome, OrderResult::Failed, "the recipient's account is frozen");
    assert!(outcome.detail.contains("does not come back"), "{outcome:?}");
    assert_credit_only(&outcome, "frozen", false);
    assert_eq!(nanotos(&outcome, "sent_nanotos"), u128::from(4 * TOS));
    assert_eq!(nanotos(&outcome, "credited_nanotos"), u128::from(4 * TOS));
    assert!(wallet - setup.world().balance(&setup.wallet) > u128::from(4 * TOS));
    assert_eq!(setup.status(&payee.address), AccountStatus::AccStateFrozen);
    keep_line("credit-only-failed-frozen", &outcome);
    let seen = look_both_ways(&setup, "early").await;
    assert_eq!(seen.result, OrderResult::Failed);
    assert_credit_only(&seen, "frozen", false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_receipt_or_a_grown_balance_confirms_nothing() {
    let setup = Setup::new(Profile::MlDsa87).await;
    // The recipient's history cannot be read: unknown, and later the same file is read
    // again and not sent again.
    let payee = setup.payee("hidden.json", Profile::MlDsa65, 0x81);
    setup.world().advance(60);
    setup.prepare("hidden", pay_identity(&payee.file, 5 * TOS)).await.unwrap();
    setup.sign_with("hidden", Some(&payee.file)).await.unwrap();
    setup.world().hidden.insert(payee.address.to_string());
    let outcome = setup.submit_for("hidden", 2).await.unwrap();
    assert_result(&outcome, OrderResult::Unknown, "the transaction of the recipient is not found");
    for field in CREDIT_FIELDS.iter().chain(&AMOUNT_FIELDS) {
        assert!(line(&outcome).get(field).is_none(), "{field}: {outcome:?}");
    }
    keep_line("credit-only-unknown-receipt-missing", &outcome);
    look_both_ways(&setup, "hidden").await;
    setup.world().hidden.clear();
    let sent = setup.sent();
    let outcome = setup.submit("hidden").await;
    assert_result(&outcome, OrderResult::Confirmed, "was credited 5.000000000 TOS");
    assert_eq!(setup.sent(), sent);

    // The wallet's message never arrives, and somebody else pays the recipient the very
    // same amount. The balance grew and nothing came back: that is no receipt.
    let payee = setup.payee("lost.json", Profile::MlDsa65, 0x82);
    setup.world().advance(60);
    setup.prepare("lost", pay_identity(&payee.file, 5 * TOS)).await.unwrap();
    setup.sign_with("lost", Some(&payee.file)).await.unwrap();
    setup.world().unreachable.insert(payee.address.to_string());
    let outcome = setup.submit_for("lost", 2).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
    setup.world().unreachable.clear();
    setup.world().fund(&payee.address, 5 * TOS);
    setup.world().advance(60);
    assert_eq!(setup.world().balance(&payee.address), u128::from(5 * TOS));
    for look in [Look::Signed, Look::Request] {
        let outcome = setup.observe("lost", look).await;
        assert_result(&outcome, OrderResult::Unknown, "the transaction of the recipient is not");
        assert!(line(&outcome).get("settlement").is_none(), "{outcome:?}");
    }
    let outcome = setup.submit_for("lost", 2).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
    keep_line("credit-only-unknown-balance-grew-without-receipt", &outcome);

    // The wallet used the request and sent nothing: that much is proven, and is a failure.
    let payee = setup.payee("poor.json", Profile::MlDsa65, 0x83);
    setup.world().advance(60);
    setup.prepare("poor", pay_identity(&payee.file, 900 * TOS)).await.unwrap();
    setup.sign_with("poor", Some(&payee.file)).await.unwrap();
    {
        let mut world = setup.world();
        let mut poor = world.chain.get_account(&setup.wallet).unwrap().clone();
        poor.set_balance(CurrencyCollection::with_coins(5 * TOS));
        world.chain.set_account(setup.wallet.clone(), poor);
    }
    let outcome = setup.submit("poor").await;
    assert_result(&outcome, OrderResult::Failed, "skipped the transfer");
    assert!(line(&outcome).get("settlement").is_none(), "{outcome:?}");
    assert_eq!(setup.status(&payee.address), AccountStatus::AccStateNonexist);
    keep_line("credit-only-failed-not-sent", &outcome);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signing_machine_pays_only_the_wallet_it_computed_and_compared() {
    the_signing_machine_pays_only_the_wallet_it_computed_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signing_machine_pays_only_the_wallet_it_computed_and_compared_mldsa65() {
    the_signing_machine_pays_only_the_wallet_it_computed_with(Profile::MlDsa65).await;
}

async fn the_signing_machine_pays_only_the_wallet_it_computed_with(payer: Profile) {
    let setup = Setup::new(payer).await;
    let theirs = if payer == Profile::MlDsa87 { Profile::MlDsa65 } else { Profile::MlDsa87 };
    let meant = setup.payee("meant.json", theirs, 0x21);
    let other = setup.payee("other.json", theirs, 0x22);
    assert_ne!(meant.address, other.address);

    // 1. A request that is edited on its way: the signing machine rebuilds the request
    // from the order it reads, so another recipient is another request.
    setup.world().advance(60);
    setup.prepare("pay", pay_identity(&meant.file, 5 * TOS)).await.unwrap();
    let path = setup.path("pay").join(REQUEST_FILE);
    let original = std::fs::read(&path).unwrap();
    let whole = serde_json::to_value(&other.recipient).unwrap();
    let field = |name: &'static str| {
        let value = whole[name].clone();
        move |r: &mut serde_json::Value| {
            r["order"]["transfer_to_identity"]["recipient"][name] = value;
        }
    };
    let cases: Vec<(&str, Box<dyn FnOnce(&mut serde_json::Value)>, &str)> = vec![
        (
            "the whole identity",
            Box::new({
                let whole = whole.clone();
                move |r| r["order"]["transfer_to_identity"]["recipient"] = whole
            }),
            "not the one this order produces",
        ),
        ("wallet id", Box::new(field("wallet_id")), "not the one this order produces"),
        ("daily key", Box::new(field("primary_key")), "not the one this order produces"),
        ("rescue key", Box::new(field("rescue_key")), "not the one this order produces"),
        (
            "version",
            Box::new(|r| {
                r["order"]["transfer_to_identity"]["recipient"]["version"] = 1.into();
            }),
            "of the sizes of its wallet version",
        ),
        (
            "network",
            Box::new(|r| {
                r["order"]["transfer_to_identity"]["recipient"]["global_id"] = 43.into();
            }),
            "another network",
        ),
        (
            "amount",
            Box::new(|r| {
                r["order"]["transfer_to_identity"]["amount_nanotos"] = (6 * TOS).into();
            }),
            "not the one this order produces",
        ),
        (
            "a typed address beside the identity",
            Box::new({
                let address = other.address.to_string();
                move |r| r["order"]["transfer_to_identity"]["recipient"]["address"] = address.into()
            }),
            "cannot read",
        ),
        (
            "a typed address instead",
            Box::new({
                let address = other.address.to_string();
                move |r| {
                    r["order"] = serde_json::json!({
                        "transfer": {"recipient": address, "amount_nanotos": 5 * TOS}
                    });
                }
            }),
            "not the one this order produces",
        ),
        (
            "no report of the recipient",
            Box::new(|r| {
                r.as_object_mut().unwrap().remove("recipient_reported");
            }),
            "does not say what the online machine saw",
        ),
        (
            "an unknown report",
            Box::new(|r| r["recipient_reported"] = "frozen".into()),
            "cannot read",
        ),
    ];
    for (name, edit, reason) in cases {
        setup.edit_request("pay", edit);
        let error = setup.refused("pay").await;
        assert!(error.contains(reason), "{name}: {error}");
        std::fs::write(&path, &original).unwrap();
    }
    // The report of the online machine is not signed. Changing it changes one line of
    // the screen, which says that this machine did not verify it.
    setup.edit_request("pay", |r| r["recipient_reported"] = "active".into());
    let text = setup.shown("pay", None).await.unwrap();
    assert!(text.contains("as active (not verified on this machine)"), "{text}");
    std::fs::write(&path, &original).unwrap();

    // 2. The online machine prepared the request with another wallet's whole identity
    // file. Everything is consistent: the address belongs to that identity. With the
    // trusted file the signing machine refuses.
    setup.world().advance(60);
    setup.prepare("swapped", pay_identity(&other.file, 5 * TOS)).await.unwrap();
    let before = setup.records("offline");
    let error = setup.sign_with("swapped", Some(&meant.file)).await.expect_err("it was signed");
    let error = format!("{error:#}");
    assert!(
        error.contains("the request pays another wallet than the trusted recipient file names"),
        "{error}"
    );
    assert!(!setup.path("swapped.signed").exists());
    assert_eq!(setup.records("offline"), before);
    keep_sample("refused-another-wallet-than-the-trusted-file.stderr", &error);
    // The refusal comes before the ledger is opened: with `--new-ledger` it leaves no
    // empty ledger behind.
    let refusal = setup.refused_before_the_ledger("swapped", &meant.file).await;
    assert!(refusal.contains("pays another wallet than the trusted recipient"), "{refusal}");
    // Without the trusted file the screen shows the other address, and says what to do.
    let text = setup.shown("swapped", None).await.unwrap();
    assert!(text.contains(&format!("           recipient  {}", other.address)), "{text}");
    assert!(!text.contains(&meant.address.to_string()), "{text}");
    assert!(
        text.contains(
            "no trusted recipient file was given: compare the address with a reference you \
             obtained yourself"
        ),
        "{text}"
    );
    if payer == Profile::MlDsa87 {
        keep_sample("screen-to-identity-swapped-without-reference.txt", &text);
    }
    // A trusted file that differs in one birth item names another wallet as well.
    let near = setup.path("near.json");
    std::fs::copy(&meant.file, &near).unwrap();
    let moved = RecipientBirth { wallet_id: 0x23, ..meant.recipient.clone() };
    let moved_address = moved.address().unwrap().to_string();
    setup.edit_file(&near, |file| {
        file["wallet_id"] = 0x23.into();
        file["address"] = moved_address.into();
    });
    setup.prepare("exact", pay_identity(&meant.file, 5 * TOS)).await.unwrap();
    let error = setup.sign_with("exact", Some(&near)).await.expect_err("it was signed");
    assert!(format!("{error:#}").contains("another wallet than the trusted"), "{error:#}");
    // A trusted file that contradicts itself is not a reference.
    setup.edit_file(&near, |file| file["wallet_id"] = 0x24.into());
    let error = setup.sign_with("exact", Some(&near)).await.expect_err("it was signed");
    assert!(
        format!("{error:#}").contains("does not give the address its birth identity produces"),
        "{error:#}"
    );
    assert!(!setup.path("exact.signed").exists());
    // The right file signs, and a signature that exists is given again only against it.
    setup.sign_with("exact", Some(&meant.file)).await.unwrap();
    std::fs::remove_file(setup.path("exact.signed")).unwrap();
    let error = setup.sign_with("exact", Some(&other.file)).await.expect_err("it was written");
    assert!(format!("{error:#}").contains("another wallet than the trusted"), "{error:#}");
    assert!(!setup.path("exact.signed").exists());

    // 3. The trusted file belongs to a payment to an identity only.
    let friend = setup.friend();
    setup.world().advance(60);
    setup.prepare("typed", transfer(&friend, 1)).await.unwrap();
    let error = setup.sign_with("typed", Some(&meant.file)).await.expect_err("it was signed");
    assert!(
        format!("{error:#}").contains("--recipient-identity belongs to a transfer made with"),
        "{error:#}"
    );
    assert!(!setup.path("typed.signed").exists());
    keep_sample("refused-recipient-identity-for-a-typed-transfer.stderr", &format!("{error:#}"));
    let refusal = setup.refused_before_the_ledger("typed", &meant.file).await;
    assert!(refusal.contains("--recipient-identity belongs to a transfer made with"), "{refusal}");
    setup.edit_request("typed", |r| r["recipient_reported"] = "active".into());
    let error = setup.refused("typed").await;
    assert!(error.contains("it is not a payment to an identity"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_file_is_read_for_its_birth_identity_only() {
    let setup = Setup::new(Profile::MlDsa87).await;
    let payee = setup.payee("payee.json", Profile::MlDsa65, 0x31);
    let good = std::fs::read(&payee.file).unwrap();
    let refused = async |name: &str, file: &Path| {
        let error = setup.not_prepared(name, pay_identity(file, TOS), false).await;
        assert!(!setup.path(name).exists(), "{name}");
        error
    };

    // An address that the birth identity does not produce: a typed address is not taken.
    let other = setup.payee("other.json", Profile::MlDsa65, 0x32);
    setup.edit_file(&payee.file, |file| file["address"] = other.address.to_string().into());
    let error = refused("wrong-address", &payee.file).await;
    assert!(
        error.contains("the identity file does not give the address its birth identity produces"),
        "{error}"
    );
    keep_sample("refused-identity-file-address.stderr", &error);
    std::fs::write(&payee.file, &good).unwrap();
    for (name, edit) in [
        ("wallet-id", (|file| file["wallet_id"] = 9.into()) as fn(&mut serde_json::Value)),
        ("rescue-key", |file| file["rescue_key"] = "aa".repeat(32).into()),
        ("format", |file| file["schema"] = "tos-quantum-self-pay-identity-v2".into()),
    ] {
        setup.edit_file(&payee.file, edit);
        let error = refused(name, &payee.file).await;
        assert!(
            error.contains("does not give the address") || error.contains("is not the identity"),
            "{name}: {error}"
        );
        std::fs::write(&payee.file, &good).unwrap();
    }
    // One spelling, known fields only, a known format.
    for (name, edit, reason) in [
        (
            "uppercase",
            (|file| file["rescue_key"] = "3A".repeat(32).into()) as fn(&mut serde_json::Value),
            "is not the identity file of a wallet",
        ),
        ("unknown-field", |file| file["memo"] = "x".into(), "cannot read"),
        ("unknown-format", |file| file["schema"] = "tos-wallet".into(), "unsupported"),
    ] {
        setup.edit_file(&payee.file, edit);
        let error = refused(name, &payee.file).await;
        assert!(error.contains(reason), "{name}: {error}");
        std::fs::write(&payee.file, &good).unwrap();
    }

    // A wallet of another network, as the enrollment wrote its file. The address is the
    // one its identity produces there; it is not a wallet of this network.
    for (name, network) in
        [("other-id", (GLOBAL_ID + 1, NAMESPACE)), ("other-namespace", (GLOBAL_ID, [0x43; 32]))]
    {
        let file = setup.path(&format!("{name}.json"));
        let vault = format!(
            "file://{}?master_key={}",
            setup.path(&format!("{name}-vault.json")).display(),
            "ef".repeat(32)
        );
        enroll_fixture(&vault, &file, Profile::MlDsa65, network, Vec::new()).await.unwrap();
        let error = refused(name, &file).await;
        assert!(error.contains("the identity file belongs to another network"), "{name}: {error}");
        keep_sample("refused-identity-file-other-network.stderr", &error);
    }

    // The wallet's own identity file, and its own address typed.
    let error = refused("self", &setup.path("identity.json")).await;
    assert!(error.contains("the wallet cannot pay itself"), "{error}");
    let error = setup.not_prepared("self-typed", transfer(&setup.wallet, 1), false).await;
    assert!(error.contains("the wallet cannot pay itself"), "{error}");
    keep_sample("refused-self-payment.stderr", &error);

    // The two ways to name a recipient exclude each other.
    let both = OrderArgs::Transfer {
        to: Some(payee.address.to_string()),
        to_identity: Some(payee.file.clone()),
        amount_nanotos: TOS,
    };
    assert!(setup.not_prepared("both", both, false).await.contains("not both"));
    let neither = OrderArgs::Transfer { to: None, to_identity: None, amount_nanotos: TOS };
    assert!(setup.not_prepared("neither", neither, false).await.contains("name the recipient"));
    // A typed address of a wallet that is not active yet is not paid, although its
    // identity file would be.
    let error = setup.not_prepared("typed", transfer(&payee.address, 1), false).await;
    assert!(
        error.contains(
            "the recipient is not proven to be an active account; a wallet that is not active \
             yet is paid by --to-identity"
        ),
        "{error}"
    );
    setup.world().advance(60);
    setup.prepare("by-identity", pay_identity(&payee.file, TOS)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_typed_recipient_is_an_active_account_of_workchain_0_or_the_masterchain() {
    a_typed_recipient_is_an_active_account_with(Profile::MlDsa87).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_typed_recipient_is_an_active_account_of_workchain_0_or_the_masterchain_mldsa65() {
    a_typed_recipient_is_an_active_account_with(Profile::MlDsa65).await;
}

async fn a_typed_recipient_is_an_active_account_with(payer: Profile) {
    let setup = Setup::new(payer).await;
    let inactive = "the recipient is not proven to be an active account; a wallet that is not \
                    active yet is paid by --to-identity";
    // A masterchain account that takes payments: the code of the friend, at an address
    // of the masterchain.
    let master = account(-1, [0x3c; 32]);
    let error = setup.not_prepared("absent", transfer(&master, 2), false).await;
    assert!(error.contains(inactive), "{error}");
    keep_sample("refused-typed-recipient-not-active.stderr", &error);
    setup.world().fund(&master, TOS);
    assert_eq!(setup.status(&master), AccountStatus::AccStateUninit);
    setup.world().advance(60);
    let error = setup.not_prepared("uninit", transfer(&master, 2), false).await;
    assert!(error.contains(inactive), "{error}");
    let friend = setup.friend();
    let init = setup.world().chain.get_account(&friend).unwrap().state_init().unwrap().clone();
    setup.replace(&master, |_, now| {
        let value = CurrencyCollection::with_coins(TOS);
        Account::active(master.clone(), value, 0, now, init.clone(), 0).unwrap()
    });

    setup.world().advance(60);
    setup.prepare("master", transfer(&master, 2)).await.unwrap();
    assert!(setup.request_file("master").get("recipient_reported").is_none());
    let text = setup.shown("master", None).await.unwrap();
    for shown in [
        "transfer to the masterchain (workchain -1)".to_owned(),
        format!("           recipient  {master}"),
        format!("to {master}, mode 3, bounceable"),
    ] {
        assert!(text.contains(&shown), "{shown} is missing in {text}");
    }
    for absent in ["recipient birth", "not verified on this machine", "trusted recipient file"] {
        assert!(!text.contains(absent), "{absent} is shown in {text}");
    }
    setup.sign("master").await.unwrap();
    let before = setup.world().balance(&master);
    let outcome = setup.submit("master").await;
    assert_result(&outcome, OrderResult::Confirmed, "received 2.000000000 TOS");
    assert!(setup.world().balance(&master) > before + u128::from(2 * TOS - TOS / 10));
    // An ordinary transfer keeps the result line it had.
    for field in CREDIT_FIELDS {
        assert!(line(&outcome).get(field).is_none(), "{field}: {outcome:?}");
    }
    assert_eq!(nanotos(&outcome, "credited_nanotos"), u128::from(2 * TOS));
    if payer == Profile::MlDsa87 {
        keep_line("confirmed-transfer-masterchain", &outcome);
    }
    look_both_ways(&setup, "master").await;

    // Workchain 0 as before: an active account is paid, an uninitialized one is not.
    let outcome = setup.run("friend", transfer(&friend, 1)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 1.000000000 TOS");
    assert!(setup.shown("friend", None).await.unwrap().contains("transfer in workchain 0"));
    let idle = account(0, [0x3d; 32]);
    setup.world().fund(&idle, TOS);
    let error = setup.not_prepared("idle", transfer(&idle, 1), false).await;
    assert!(error.contains(inactive), "{error}");
    // No other workchain, and no second spelling.
    for text in [
        format!("1:{}", "3c".repeat(32)),
        format!("-1:{}", "3C".repeat(32)),
        format!("-1:{}", "00".repeat(32)),
    ] {
        let order = OrderArgs::Transfer { to: Some(text), to_identity: None, amount_nanotos: TOS };
        let error = setup.not_prepared("spelling", order, false).await;
        assert!(error.contains("the recipient"), "{error}");
        assert!(!setup.path("spelling").exists());
    }
}

#[test]
fn the_recipient_options_parse_as_documented() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        owner: OwnerCmd,
    }
    let hex = "0b".repeat(32);
    let head = "owner prepare --quantum-identity i --owner-config c --operation o --output d";
    let parse = |tail: &str| {
        Cli::try_parse_from(format!("{head} transfer {tail}").split_whitespace())
            .map(|cli| cli.owner)
    };
    for tail in [
        format!("--to 0:{hex} --amount-nanotos 5"),
        format!("--to -1:{hex} --amount-nanotos 5"),
        "--to-identity their.json --amount-nanotos 5".to_owned(),
    ] {
        assert!(parse(&tail).is_ok(), "{tail}");
    }
    for tail in [
        "--amount-nanotos 5".to_owned(),
        format!("--to 0:{hex} --to-identity their.json --amount-nanotos 5"),
        "--to-identity their.json".to_owned(),
        "--to-identity their.json --amount-nanotos 0".to_owned(),
    ] {
        assert!(parse(&tail).is_err(), "{tail}");
    }
    let sign = "owner sign --quantum-identity i --owner-config c --request d --output s";
    for tail in ["", " --recipient-identity their.json"] {
        let line = format!("{sign}{tail}");
        assert!(Cli::try_parse_from(line.split_whitespace()).is_ok(), "{line}");
    }
    let line = format!("{sign} --recipient-identity");
    assert!(Cli::try_parse_from(line.split_whitespace()).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_request_reads_the_same_after_a_stop() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let keys = setup.new_keys("keys-2", 0x7a).await;
    let before = setup.stored();
    setup.world().advance(60);
    setup.world().lose_broadcasts = true;
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    let outcome = setup.submit_for("migrate-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Unknown, "{outcome:?}");
    assert_authority(&setup.identity("online"), "candidate", &keys, 1);
    setup.world().advance(2 * DEFAULT_VALIDITY_SECONDS);
    // The proof of expiry is in the ledger; the candidate is still in the identity file.
    stopped("submit-expired", setup.submit_for("migrate-1", 1)).await;
    assert_authority(&setup.identity("online"), "candidate", &keys, 1);
    let outcome = setup.submit_for("migrate-1", 1).await.unwrap();
    assert_eq!(outcome.result, OrderResult::Expired, "{outcome:?}");
    let online = setup.identity("online");
    assert!(online.get("current").is_none() && online.get("candidate").is_none(), "{online}");
    let after = setup.stored();
    assert_eq!((after.epoch, after.rescue_nonce), (before.epoch, before.rescue_nonce));
    setup.world().lose_broadcasts = false;
    let outcome = setup.run("deposit-1", deposit(5)).await;
    assert_result(&outcome, OrderResult::Confirmed, "received 5.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ledger_that_was_started_and_not_used_is_no_trap() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    std::fs::rename(setup.path("offline-ledger.json"), setup.path("lost.json")).unwrap();
    let cmd = SignCmd { new_ledger: true, ..setup.sign_cmd("deposit-1", "deposit-1.signed") };
    stopped("sign-ledger-opened", sign(&cmd, setup.clock(), &setup.vault_url, |_| Ok(()))).await;
    assert_eq!(setup.records("offline"), 0);
    // Without the option, the empty ledger does not pass for the wallet's history.
    let error = setup.refused("deposit-1").await;
    assert!(error.contains("this ledger has no record from before"), "{error}");
    // The same command again starts from the chain's state and records the answer.
    sign(&cmd, setup.clock(), &setup.vault_url, |_| Ok(())).await.unwrap();
    assert_eq!(setup.ledger_json("offline")["adoptions"][0]["new_ledger"], true);
    assert_result(&setup.submit("deposit-1").await, OrderResult::Confirmed, "received 5.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_wallet_warns_about_an_open_daily_request_and_is_not_refused() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    setup.world().advance(60);
    setup.prepare("deposit-1", deposit(5)).await.unwrap();
    setup.sign("deposit-1").await.unwrap();
    let ledger = Trusted::load(&setup.files("offline"), setup.clock()).unwrap().ledger(false);
    let ledger = ledger.unwrap();
    let warnings = open_request_warnings(&ledger, &OwnerOrder::Pause);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("deposit-1") && warnings[0].contains("not known"));
    // An order that leaves the keys alone has nothing to warn about.
    let order = OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: 1 };
    assert!(open_request_warnings(&ledger, &order).is_empty());
    drop(ledger);
    // The pause is signed and executes all the same.
    assert_eq!(setup.run("pause-1", OrderArgs::Pause).await.result, OrderResult::Confirmed);
}

/// A throw-away identity for `check-identity`: nobody holds its keys. The file is in a
/// directory of its own that nothing can be written to.
struct Checked {
    birth: wallet_self_pay::Birth,
    address: String,
    file: PathBuf,
    dir: tempfile::TempDir,
}

impl Checked {
    fn new(profile: Profile, seed: u8) -> Self {
        let birth = wallet_self_pay::Birth {
            profile,
            global_id: GLOBAL_ID,
            namespace: NAMESPACE,
            wallet_id: u32::from(seed),
            primary_key: vec![seed; profile.primary_key_bytes()],
            rescue_key: [seed.wrapping_add(1); 32],
        };
        let address = RecipientBirth::of(&birth).address().unwrap().to_string();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("identity.json");
        let checked = Self { birth, address, file, dir };
        checked.write(|_| ());
        checked
    }

    /// The identity file as it was made, with one change.
    fn write(&self, change: impl FnOnce(&mut serde_json::Value)) {
        let mut identity = serde_json::json!({
            "schema":
                format!("tos-quantum-self-pay-identity-v{}", self.birth.profile.state_version()),
            "name": "throw-away",
            "address": self.address,
            "global_id": GLOBAL_ID,
            "namespace": hex::encode(NAMESPACE),
            "wallet_id": self.birth.wallet_id,
            "primary_key": hex::encode(&self.birth.primary_key),
            "rescue_key": hex::encode(self.birth.rescue_key),
            "pools": [{ "name": "main", "initial_operator": account(-1, OPERATOR).to_string() }],
        });
        change(&mut identity);
        self.write_bytes(&serde_json::to_vec_pretty(&identity).unwrap());
    }

    fn write_bytes(&self, bytes: &[u8]) {
        self.lock(false);
        std::fs::write(&self.file, bytes).unwrap();
        self.lock(true);
    }

    /// With the lock on, neither the file nor its directory takes a write.
    fn lock(&self, on: bool) {
        #[cfg(not(unix))]
        if self.file.exists() {
            let mut permissions = self.file.metadata().unwrap().permissions();
            permissions.set_readonly(on);
            std::fs::set_permissions(&self.file, permissions).unwrap();
        }
        #[cfg(unix)]
        self.set_modes(if on { (0o400, 0o500) } else { (0o600, 0o700) });
    }

    #[cfg(unix)]
    fn set_modes(&self, (file, directory): (u32, u32)) {
        if self.file.exists() {
            std::fs::set_permissions(&self.file, std::fs::Permissions::from_mode(file)).unwrap();
        }
        std::fs::set_permissions(self.dir.path(), std::fs::Permissions::from_mode(directory))
            .unwrap();
    }

    fn check(&self) -> anyhow::Result<IdentityReport> {
        check_identity(&CheckIdentityCmd { quantum_identity: self.file.clone() })
    }

    /// The refusal as the process reports it: its exit status and its one line.
    fn refusal(&self) -> (u8, String) {
        let error = self.check().expect_err("the identity file passed").context("command failed");
        let text = format!("{error:#}");
        assert!(!text.contains('\n'), "{text}");
        (crate::exit_code(&error), text)
    }

    /// The refusal of a file whose address does not follow: the address its content gives.
    fn not_derived(&self, stated: &str) -> String {
        let (status, text) = self.refusal();
        assert_eq!(status, ADDRESS_NOT_DERIVED_EXIT, "{text}");
        let (said, derived) = text
            .strip_prefix("command failed: the identity file states the address \"")
            .and_then(|rest| rest.split_once("\" but its wallet id, network and birth keys give "))
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(said, stated, "{text}");
        derived.to_owned()
    }
}

const CHECK_FIELDS: [&str; 18] = [
    "report",
    "result",
    "schema",
    "wallet_version",
    "algorithm",
    "rescue_algorithm",
    "global_id",
    "namespace",
    "workchain",
    "wallet_id",
    "derived_address",
    "stated_address",
    "primary_key_sha256",
    "rescue_key_sha256",
    "initial_authority",
    "current_authority",
    "candidate",
    "pools",
];

#[test]
fn an_identity_whose_address_follows_from_its_keys_passes() {
    for (profile, algorithm) in [
        (Profile::MlDsa44, "ML-DSA-44"),
        (Profile::MlDsa87, "ML-DSA-87"),
        (Profile::MlDsa65, "ML-DSA-65"),
    ] {
        let checked = Checked::new(profile, 0x31);
        let before = std::fs::read(&checked.file).unwrap();
        let report = checked.check().unwrap();
        let line = serde_json::to_string(&report).unwrap();
        assert!(!line.contains('\n'), "{line}");
        if profile == Profile::MlDsa87 {
            keep_sample("check-identity.json", &line);
        }
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        // The fields and their order are what a program reads.
        let names: Vec<&str> = CHECK_FIELDS
            .into_iter()
            .filter(|name| line.contains(&format!("\"{name}\":")))
            .collect();
        assert_eq!(names, CHECK_FIELDS, "{line}");
        assert_eq!(value.as_object().unwrap().len(), CHECK_FIELDS.len(), "{line}");
        let places: Vec<usize> = CHECK_FIELDS
            .into_iter()
            .map(|name| line.find(&format!("\"{name}\":")).unwrap())
            .collect();
        assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{line}");
        let primary = key_fingerprint(&checked.birth.primary_key);
        let rescue = key_fingerprint(&checked.birth.rescue_key);
        let pool = NominatorWrapperImpl::calculate_address(
            -1,
            &checked.address.parse::<MsgAddressInt>().unwrap(),
            &account(-1, OPERATOR),
        )
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "report": "tos-owner-identity-check-v1",
                "result": "ok",
                "schema": format!("tos-quantum-self-pay-identity-v{}", profile.state_version()),
                "wallet_version": profile.state_version(),
                "algorithm": algorithm,
                "rescue_algorithm": "SLH-DSA-SHA2-128s",
                "global_id": GLOBAL_ID,
                "namespace": hex::encode(NAMESPACE),
                "workchain": 0,
                "wallet_id": 0x31,
                "derived_address": checked.address,
                "stated_address": checked.address,
                "primary_key_sha256": primary,
                "rescue_key_sha256": rescue,
                "initial_authority": true,
                "current_authority": {
                    "primary_key_sha256": primary,
                    "rescue_key_sha256": rescue,
                    "policy": 1,
                },
                "candidate": false,
                "pools": [{
                    "name": "main",
                    "initial_operator": account(-1, OPERATOR).to_string(),
                    "address": pool.to_string(),
                }],
            })
        );
        // The line holds fingerprints and no key.
        assert!(!line.contains(&hex::encode(&checked.birth.primary_key)), "{line}");
        assert!(!line.contains(&hex::encode(checked.birth.rescue_key)), "{line}");
        // Nothing was written: the file is the same, and it is alone in its directory.
        assert_eq!(std::fs::read(&checked.file).unwrap(), before);
        let entries: Vec<_> =
            std::fs::read_dir(checked.dir.path()).unwrap().map(|entry| entry.unwrap()).collect();
        assert_eq!(entries.len(), 1);
        // It is the address that the signing path computes from the same file.
        let trusted = Checked::trusted_by_the_signing_path(&checked);
        assert_eq!(trusted, checked.address);
        checked.lock(false);
    }
}

impl Checked {
    /// The address `Trusted::load` gives for this file, with a configuration of its network.
    fn trusted_by_the_signing_path(&self) -> String {
        let scratch = tempfile::tempdir().unwrap();
        let config = scratch.path().join("owner.json");
        let value = serde_json::json!({
            "schema": CONFIG_SCHEMA,
            "global_id": GLOBAL_ID,
            "namespace": hex::encode(NAMESPACE),
            "ledger": scratch.path().join("ledger.json"),
            "proof": { "executable": "/nonexistent", "anchor_file": "/nonexistent",
                       "timeout_seconds": 60 },
        });
        std::fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
        let files = TrustedFiles { quantum_identity: self.file.clone(), owner_config: config };
        Trusted::load(&files, system_clock()).unwrap().wallet.address().to_string()
    }
}

#[test]
fn a_file_without_pools_or_with_a_changed_authority_is_reported_as_it_is() {
    let checked = Checked::new(Profile::MlDsa87, 0x32);
    let other = Checked::new(Profile::MlDsa87, 0x33);
    checked.write(|identity| {
        identity.as_object_mut().unwrap().remove("pools");
        identity["current"] = serde_json::json!({
            "primary_key": hex::encode(&other.birth.primary_key),
            "rescue_key": hex::encode(other.birth.rescue_key),
            "policy": 2,
        });
        identity["candidate"] = serde_json::json!({
            "operation": "migrate-1",
            "request_hash": "ab".repeat(32),
            "epoch": 1,
            "authority": {
                "primary_key": hex::encode(&checked.birth.primary_key),
                "rescue_key": hex::encode(checked.birth.rescue_key),
                "policy": 1,
            },
        });
    });
    let report = checked.check().unwrap();
    // The address and the birth fingerprints stay those of the first keys.
    assert_eq!(report.derived_address, checked.address);
    assert_eq!(report.primary_key_sha256, key_fingerprint(&checked.birth.primary_key));
    assert_eq!(report.rescue_key_sha256, key_fingerprint(&checked.birth.rescue_key));
    assert!(!report.initial_authority && report.candidate && report.pools.is_empty());
    assert_eq!(
        report.current_authority,
        AuthorityReport {
            primary_key_sha256: key_fingerprint(&other.birth.primary_key),
            rescue_key_sha256: key_fingerprint(&other.birth.rescue_key),
            policy: 2,
        }
    );
    // Authorities and pools are checked as the orders check them.
    for (change, reason) in [
        (
            Box::new(|identity: &mut serde_json::Value| identity["current"]["policy"] = 3.into())
                as Box<dyn Fn(&mut serde_json::Value)>,
            "the current authority of the identity file is not valid",
        ),
        (
            Box::new(|identity| identity["current"]["rescue_key"] = "00".repeat(32).into()),
            "the current authority of the identity file is not valid",
        ),
        (
            Box::new(|identity| {
                identity["pools"] = serde_json::json!([
                    { "name": "main", "initial_operator": format!("-1:{}", "0a".repeat(32)) },
                    { "name": "main", "initial_operator": format!("-1:{}", "0b".repeat(32)) },
                ]);
            }),
            "names the pool main twice",
        ),
        (
            Box::new(|identity| {
                identity["pools"] = serde_json::json!([
                    { "name": "main", "initial_operator": format!("0:{}", "0a".repeat(32)) },
                ]);
            }),
            "the initial operator must be written as -1:",
        ),
    ] {
        checked.write(|identity| {
            identity["current"] = serde_json::json!({
                "primary_key": hex::encode(&other.birth.primary_key),
                "rescue_key": hex::encode(other.birth.rescue_key),
                "policy": 2,
            });
            change(identity);
        });
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains(reason), "{status} {text}");
    }
    checked.lock(false);
    other.lock(false);
}

#[test]
fn an_address_that_does_not_follow_from_the_identity_is_refused_with_both_addresses() {
    for profile in [Profile::MlDsa44, Profile::MlDsa87, Profile::MlDsa65] {
        let checked = Checked::new(profile, 0x41);
        let other = Checked::new(profile, 0x42);
        // Another address over the same keys: the keys still give their own.
        checked.write(|identity| identity["address"] = other.address.clone().into());
        assert_eq!(checked.not_derived(&other.address), checked.address);
        // Each item of the birth identity enters the address: with any one of them
        // changed, the content gives a new address, and the stated one is refused.
        let mut seen = HashSet::from([checked.address.clone()]);
        let mut flipped = checked.birth.primary_key.clone();
        flipped[0] ^= 1;
        let mut last = checked.birth.primary_key.clone();
        *last.last_mut().unwrap() ^= 0x80;
        let mut rescue = checked.birth.rescue_key;
        rescue[31] ^= 1;
        let changes: [(&str, serde_json::Value); 7] = [
            ("primary_key", hex::encode(&flipped).into()),
            ("primary_key", hex::encode(&last).into()),
            ("primary_key", hex::encode(&other.birth.primary_key).into()),
            ("rescue_key", hex::encode(rescue).into()),
            ("wallet_id", 0x43.into()),
            ("global_id", (GLOBAL_ID + 1).into()),
            ("namespace", "43".repeat(32).into()),
        ];
        for (field, value) in changes {
            checked.write(|identity| identity[field] = value.clone());
            let derived = checked.not_derived(&checked.address);
            assert!(seen.insert(derived.clone()), "{field} {value}: {derived}");
            // With the address its content gives, the changed file is an identity again.
            checked.write(|identity| {
                identity[field] = value.clone();
                identity["address"] = derived.clone().into();
            });
            assert_eq!(checked.check().unwrap().derived_address, derived, "{field}");
        }
        // What does not enter the address: the name, the pools, and the later authorities.
        checked.write(|identity| {
            identity["name"] = "another name".into();
            identity["pools"] = serde_json::json!([]);
            identity["current"] = serde_json::json!({
                "primary_key": hex::encode(&other.birth.primary_key),
                "rescue_key": hex::encode(other.birth.rescue_key),
                "policy": 1,
            });
        });
        assert_eq!(checked.check().unwrap().derived_address, checked.address);
        // An address has one spelling.
        for stated in [
            checked.address.to_uppercase(),
            checked.address.replacen("0:", "-1:", 1),
            checked.address.replacen("0:", "", 1),
            format!("{} ", checked.address),
            String::new(),
        ] {
            checked.write(|identity| identity["address"] = stated.clone().into());
            assert_eq!(checked.not_derived(&stated), checked.address);
        }
        checked.lock(false);
        other.lock(false);
    }
}

#[test]
fn keys_in_the_place_of_each_other_or_of_another_size_are_refused_by_name() {
    let checked = Checked::new(Profile::MlDsa87, 0x51);
    let primary = hex::encode(&checked.birth.primary_key);
    let rescue = hex::encode(checked.birth.rescue_key);
    let both = |first: &str, second: &str| {
        let (first, second) = (first.to_owned(), second.to_owned());
        move |identity: &mut serde_json::Value| {
            identity["primary_key"] = first.into();
            identity["rescue_key"] = second.into();
        }
    };
    let cases: [(Box<dyn FnOnce(&mut serde_json::Value)>, &str); 12] = [
        // The two keys have different sizes, so neither stands in the place of the other.
        (Box::new(both(&rescue, &primary)), "rescue key must be 32 bytes in hex"),
        (Box::new(both(&rescue, &rescue)), "invalid PRIMARY key for the Quantum self-pay profile"),
        (Box::new(both(&primary, &primary)), "rescue key must be 32 bytes in hex"),
        (
            Box::new(both(&primary[2..], &rescue)),
            "invalid PRIMARY key for the Quantum self-pay profile",
        ),
        (
            Box::new(both(&format!("{primary}00"), &rescue)),
            "invalid PRIMARY key for the Quantum self-pay profile",
        ),
        (Box::new(both("", &rescue)), "invalid PRIMARY key for the Quantum self-pay profile"),
        (Box::new(both(&primary[1..], &rescue)), "invalid PRIMARY key hex"),
        (Box::new(both(&primary.replacen('5', "g", 1), &rescue)), "invalid PRIMARY key hex"),
        (Box::new(both(&primary, &rescue[2..])), "rescue key must be 32 bytes in hex"),
        (Box::new(both(&primary, &format!("{rescue}00"))), "rescue key must be 32 bytes in hex"),
        (Box::new(both(&primary, &"00".repeat(32))), "empty SLH-DSA recovery key"),
        // The keys of another algorithm under this format.
        (
            Box::new(both(&"51".repeat(Profile::MlDsa65.primary_key_bytes()), &rescue)),
            "invalid PRIMARY key for the Quantum self-pay profile",
        ),
    ];
    for (change, reason) in cases {
        checked.write(change);
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains(reason), "{reason}: {status} {text}");
        assert!(text.contains("identity.json\" is refused"), "{text}");
    }
    // A format names its algorithm; there is no other way to name one.
    for (schema, reason) in [
        ("tos-quantum-self-pay-identity-v3", "invalid PRIMARY key for the Quantum self-pay"),
        ("tos-quantum-self-pay-identity-v4", "unsupported Quantum identity format"),
        ("tos-owner-successor-v1", "unsupported Quantum identity format"),
        ("", "unsupported Quantum identity format"),
    ] {
        checked.write(|identity| identity["schema"] = schema.into());
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains(reason), "{schema}: {status} {text}");
    }
    for (field, value, reason) in [
        ("namespace", "42".repeat(31), "AUTH namespace must be 32 bytes in hex"),
        ("namespace", "00".repeat(32), "an explicit AUTH namespace is required"),
    ] {
        checked.write(|identity| identity[field] = value.clone().into());
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains(reason), "{field}: {status} {text}");
    }
    checked.lock(false);
}

#[test]
fn a_file_that_is_no_identity_is_refused_with_its_own_reason() {
    let checked = Checked::new(Profile::MlDsa87, 0x61);
    let whole = std::fs::read(&checked.file).unwrap();
    let mut long = whole.clone();
    long.resize(32 << 10, b' ');
    checked.write_bytes(&long);
    assert_eq!(checked.check().unwrap().derived_address, checked.address);
    long.push(b' ');
    let half = &whole[..whole.len() / 2];
    let mut without_key: serde_json::Value = serde_json::from_slice(&whole).unwrap();
    without_key.as_object_mut().unwrap().remove("rescue_key");
    let mut with_more: serde_json::Value = serde_json::from_slice(&whole).unwrap();
    with_more["secret"] = "secret words".into();
    let mut wrong_type: serde_json::Value = serde_json::from_slice(&whole).unwrap();
    wrong_type["wallet_id"] = "secret words".into();
    let cases: [(&[u8], &str); 9] = [
        (b"", "Quantum identity file is empty"),
        (b"\n", "it ends before the identity does"),
        (half, "it ends before the identity does"),
        (&whole[..whole.len() - 2], "it ends before the identity does"),
        (&long, "Quantum identity file exceeds 32768 bytes"),
        (b"secret words", "it is not JSON"),
        (&serde_json::to_vec(&without_key).unwrap(), "it does not have the fields of an identity"),
        (&serde_json::to_vec(&with_more).unwrap(), "it does not have the fields of an identity"),
        (&serde_json::to_vec(&wrong_type).unwrap(), "it does not have the fields of an identity"),
    ];
    let mut reasons = HashSet::new();
    for (bytes, reason) in cases {
        checked.write_bytes(bytes);
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains(reason), "{reason}: {status} {text}");
        // No refusal repeats what the file holds.
        assert!(!text.contains("secret"), "{text}");
        reasons.insert(reason);
    }
    assert_eq!(reasons.len(), 5);
    // A stated address of any length and content stays one short line.
    let stated = format!("0:\u{1b}[2J{}", "f".repeat(4000));
    checked.write(|identity| identity["address"] = stated.clone().into());
    let (status, text) = checked.refusal();
    assert_eq!(status, ADDRESS_NOT_DERIVED_EXIT, "{text}");
    assert!(text.len() < 400 && !text.contains('\u{1b}') && text.contains("ffff...\""), "{text}");
    assert!(text.ends_with(&checked.address), "{text}");
    // A file that is not there.
    checked.lock(false);
    std::fs::remove_file(&checked.file).unwrap();
    let (status, text) = checked.refusal();
    let missing = std::io::Error::from_raw_os_error(2).to_string();
    assert!(status == 1 && text.contains(&format!("is refused: {missing}")), "{status} {text}");
}

#[test]
fn hex_in_capitals_reads_as_the_same_bytes_and_is_printed_in_small_letters() {
    for profile in [Profile::MlDsa44, Profile::MlDsa87, Profile::MlDsa65] {
        // Keys and a network whose bytes have letters in their hex form.
        let checked = Checked::new(profile, 0xab);
        let namespace = "ab".repeat(32);
        let birth = wallet_self_pay::Birth {
            profile,
            global_id: GLOBAL_ID,
            namespace: [0xab; 32],
            wallet_id: checked.birth.wallet_id,
            primary_key: checked.birth.primary_key.clone(),
            rescue_key: checked.birth.rescue_key,
        };
        let address = RecipientBirth::of(&birth).address().unwrap().to_string();
        let mixed = |text: &str| {
            let mut upper = false;
            text.chars()
                .map(|digit| {
                    upper ^= digit.is_ascii_alphabetic();
                    if upper { digit.to_ascii_uppercase() } else { digit }
                })
                .collect::<String>()
        };
        let same = |text: &str| text.to_owned();
        let mut lines = HashSet::new();
        for spell in [&same as &dyn Fn(&str) -> String, &str::to_uppercase, &mixed] {
            let mut spelled = Vec::new();
            checked.write(|identity| {
                identity["namespace"] = namespace.clone().into();
                identity["address"] = address.clone().into();
                for field in ["primary_key", "rescue_key", "namespace"] {
                    let text = spell(identity[field].as_str().unwrap());
                    spelled.push(text.clone());
                    identity[field] = text.into();
                }
            });
            // The same keys and network, so the same address and the same line: what is
            // printed comes from the bytes, never from the spelling in the file.
            let report = checked.check().unwrap();
            assert_eq!(report.derived_address, address);
            assert_eq!(report.namespace, namespace);
            let line = serde_json::to_string(&report).unwrap();
            let lower = line
                .replace("ML-DSA", "")
                .replace("SLH-DSA-SHA2", "")
                .bytes()
                .all(|byte| !byte.is_ascii_uppercase());
            assert!(lower, "{line}");
            lines.insert(line);
            lines.extend(spelled);
        }
        // One line for three spellings of each of the three fields.
        assert_eq!(lines.len(), 1 + 3 * 3);
        // The stated address has one spelling, and so has every key of a later authority.
        checked.write(|identity| identity["address"] = checked.address.to_uppercase().into());
        assert_eq!(checked.not_derived(&checked.address.to_uppercase()), checked.address);
        checked.write(|identity| {
            identity["current"] = serde_json::json!({
                "primary_key": hex::encode_upper(&checked.birth.primary_key),
                "rescue_key": hex::encode(checked.birth.rescue_key),
                "policy": 1,
            });
        });
        let (status, text) = checked.refusal();
        assert!(status == 1 && text.contains("must be written in lowercase hex"), "{text}");
        checked.lock(false);
    }
}

#[test]
fn a_wrong_address_has_its_own_status_only_when_nothing_else_is_wrong() {
    let checked = Checked::new(Profile::MlDsa87, 0x91);
    let other = Checked::new(Profile::MlDsa87, 0x92);
    let valid_authority = serde_json::json!({
        "primary_key": hex::encode(&other.birth.primary_key),
        "rescue_key": hex::encode(other.birth.rescue_key),
        "policy": 2,
    });
    let candidate = |operation: &str, hash: String, authority: &serde_json::Value| {
        serde_json::json!({
            "operation": operation, "request_hash": hash, "epoch": 1, "authority": authority,
        })
    };
    let mut bad_authority = valid_authority.clone();
    bad_authority["policy"] = 3.into();
    type Change = Box<dyn Fn(&mut serde_json::Value)>;
    let set = |field: &'static str, value: serde_json::Value| -> Change {
        Box::new(move |identity| identity[field] = value.clone())
    };
    let operator = |text: String| serde_json::json!([{ "name": "main", "initial_operator": text }]);
    let defects: [(Change, &str); 9] = [
        (
            set("pools", operator(format!("0:{}", "0a".repeat(32)))),
            "the initial operator must be written as -1:",
        ),
        (set("pools", operator(format!("-1:{}", "00".repeat(32)))), "is the zero account"),
        (
            set("pools", serde_json::json!([{ "name": "a b", "initial_operator": "x" }])),
            "the pool name must have",
        ),
        (
            set(
                "pools",
                serde_json::json!([
                    { "name": "main", "initial_operator": format!("-1:{}", "0a".repeat(32)) },
                    { "name": "main", "initial_operator": format!("-1:{}", "0b".repeat(32)) },
                ]),
            ),
            "names the pool main twice",
        ),
        (set("current", bad_authority.clone()), "the current authority of the identity file"),
        (
            set("candidate", candidate("migrate-1", "ab".repeat(32), &bad_authority)),
            "the candidate authority of the identity file",
        ),
        (
            set("candidate", candidate("migrate 1", "ab".repeat(32), &valid_authority)),
            "the candidate's operation id must have",
        ),
        (
            set("candidate", candidate("migrate-1", "AB".repeat(32), &valid_authority)),
            "the candidate's request hash must be 64 lowercase hex digits",
        ),
        (set("rescue_key", "00".repeat(32).into()), "empty SLH-DSA recovery key"),
    ];
    for (defect, reason) in &defects {
        // The same refusal with the true address and with a wrong one.
        for address in [&checked.address, &other.address] {
            checked.write(|identity| {
                identity["address"] = address.clone().into();
                defect(identity);
            });
            let (status, text) = checked.refusal();
            assert!(status == 1 && text.contains(reason), "{reason}: {status} {text}");
        }
    }
    // With valid pools, a valid current authority and a valid candidate, the wrong address
    // alone is what is left, and with the true address such a file passes.
    let full = |identity: &mut serde_json::Value| {
        identity["current"] = valid_authority.clone();
        identity["candidate"] = candidate("migrate-1", "ab".repeat(32), &valid_authority);
    };
    checked.write(|identity| {
        identity["address"] = other.address.clone().into();
        full(identity);
    });
    assert_eq!(checked.not_derived(&other.address), checked.address);
    checked.write(full);
    let report = checked.check().unwrap();
    assert!(report.candidate && !report.initial_authority && report.pools.len() == 1);
    // The orders refuse a wrong address first, as they always did, whatever else is wrong.
    let scratch = tempfile::tempdir().unwrap();
    let config = scratch.path().join("owner.json");
    let value = serde_json::json!({
        "schema": CONFIG_SCHEMA,
        "global_id": GLOBAL_ID + 1,
        "namespace": hex::encode(NAMESPACE),
        "ledger": scratch.path().join("ledger.json"),
        "proof": { "executable": "/nonexistent", "anchor_file": "/nonexistent",
                   "timeout_seconds": 60 },
    });
    std::fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
    let files = TrustedFiles { quantum_identity: checked.file.clone(), owner_config: config };
    let load = || Trusted::load(&files, system_clock()).map(|_| ()).unwrap_err().to_string();
    assert_eq!(load(), "the identity file and the owner configuration name different networks");
    checked.write(|identity| {
        identity["address"] = other.address.clone().into();
        (defects[0].0)(identity);
    });
    assert_eq!(load(), "Quantum identity address mismatch");
    checked.lock(false);
    other.lock(false);
}

/// A reader that has gone away.
struct Closed;

impl Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

/// A reader that takes everything and fails only when the line is flushed.
struct Full(Vec<u8>);

impl Write for Full {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::StorageFull.into())
    }
}

#[test]
fn a_result_line_that_cannot_be_written_is_an_ordinary_failure() {
    let mut written = Vec::new();
    write_line(&mut written, "{\"result\":\"ok\"}").unwrap();
    assert_eq!(written, b"{\"result\":\"ok\"}\n");
    let error = write_line(Closed, "line").unwrap_err().context("command failed");
    let text = format!("{error:#}");
    assert!(text.starts_with("command failed: cannot write the result line: "), "{text}");
    assert_eq!(crate::exit_code(&error), 1);
    let mut full = Full(Vec::new());
    let error = write_line(&mut full, "line").unwrap_err();
    assert!(format!("{error:#}").starts_with("cannot write the result line: "), "{error:#}");
    assert_eq!(full.0, b"line\n");
}

#[cfg(unix)]
#[test]
fn the_check_reads_a_regular_file_only_and_never_waits_for_one() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("identity.json");
    let status = std::process::Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(status.success());
    let checked = Checked::new(Profile::MlDsa87, 0x81);
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&checked.file, &link).unwrap();
    let to_pipe = dir.path().join("link-to-pipe.json");
    std::os::unix::fs::symlink(&pipe, &to_pipe).unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let mut answer = |path: PathBuf| {
        let send = send.clone();
        std::thread::spawn(move || {
            send.send(check_identity(&CheckIdentityCmd { quantum_identity: path }))
        });
        receive.recv_timeout(Duration::from_secs(20)).expect("the check is blocked")
    };
    for path in [pipe, to_pipe, dir.path().to_owned(), PathBuf::from("/dev/zero")] {
        let error = answer(path).unwrap_err().context("command failed");
        let text = format!("{error:#}");
        assert!(text.contains("is refused: Quantum identity file is not a regular file"), "{text}");
        assert_eq!(crate::exit_code(&error), 1);
    }
    // A link to a regular file is that file.
    assert_eq!(answer(link).unwrap().derived_address, checked.address);
    checked.lock(false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_check_of_an_identity_asks_for_no_vault_configuration_or_ledger() {
    let checked = Checked::new(Profile::MlDsa65, 0x71);
    let action =
        || OwnerAction::CheckIdentity(CheckIdentityCmd { quantum_identity: checked.file.clone() });
    // No vault, a vault on the network, and a vault address that is none: all the same
    // to a command that reads one public file. The configuration file does not exist.
    for url in [None, Some("hashicorp://127.0.0.1:1?api_token=secret"), Some("secret")] {
        let url = url.map(|url| Zeroizing::new(url.to_owned()));
        OwnerCmd { action: action() }.run_with("/nonexistent", url).await.unwrap();
    }
    assert!(OwnerCmd { action: action() }.reads_public_files_only());
    // A refusal comes the same way, with its status.
    checked.write(|identity| identity["wallet_id"] = 0x72.into());
    let error = OwnerCmd { action: action() }.run_with("/nonexistent", None).await.unwrap_err();
    assert_eq!(crate::exit_code(&error.context("command failed")), ADDRESS_NOT_DERIVED_EXIT);
    assert_eq!(crate::exit_code(&anyhow::anyhow!("another failure")), 1);
    checked.lock(false);
}

use contracts::wallet_self_pay::Birth;
use secrets_vault::{memory::protected_memory::ProtectedMemory, types::secret_id::SecretId};

const PASSPHRASE: &str = "a passphrase for the test";

/// The same text with another last hex digit.
fn other_digit(text: &str) -> String {
    let mut text = text.to_owned();
    let last = if text.ends_with('0') { "1" } else { "0" };
    text.replace_range(text.len() - 1.., last);
    text
}

/// A passphrase as a person would type it, the same at every prompt.
fn typed(passphrase: &str) -> impl Fn(&str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let passphrase = passphrase.as_bytes().to_vec();
    move |_| Ok(Zeroizing::new(passphrase.clone()))
}

fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The two offline machines of one owner, each a directory with a vault of its own: the
/// one that made the keys, and the signing machine, which has the public identity file
/// and nothing else.
struct Handover {
    _dir: tempfile::TempDir,
    /// The directory of both machines, as the commands resolve it: a message names a
    /// file by its resolved path, whatever links lead to the temporary directory.
    root: PathBuf,
    made: String,
    signing: String,
    address: String,
    birth: Birth,
    _guard: Option<MutexGuard<'static, ()>>,
}

impl Handover {
    async fn new(profile: Profile) -> Self {
        let guard = process_test_guard();
        Self { _guard: Some(guard), ..Self::beside(profile, NAMESPACE).await }
    }

    /// The machines of another wallet, in a test that has its machines from `new`.
    async fn beside(profile: Profile, namespace: [u8; 32]) -> Self {
        let dir = private_directory();
        // The resolved form of a Windows path has a '?', which ends the path of a vault URL.
        let root =
            if cfg!(windows) { dir.path().to_owned() } else { dir.path().canonicalize().unwrap() };
        for machine in ["made", "signing"] {
            std::fs::create_dir(root.join(machine)).unwrap();
        }
        let url = |machine: &str, key: &str| {
            let vault = root.join(machine).join("vault.json");
            format!("file://{}?master_key={}", vault.display(), key.repeat(32))
        };
        let (made, signing) = (url("made", "ab"), url("signing", "cd"));
        let identity = root.join("made/identity.json");
        enroll_fixture(&made, &identity, profile, (GLOBAL_ID, namespace), Vec::new())
            .await
            .unwrap();
        std::fs::copy(&identity, root.join("signing/identity.json")).unwrap();
        let identity = read_identity(&identity).unwrap();
        let birth = identity.birth().unwrap();
        Self { _dir: dir, root, made, signing, address: identity.address, birth, _guard: None }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn role(&self) -> Role {
        primary_role(self.birth.profile)
    }

    fn daily_id(&self) -> SecretId {
        role_id(&self.address, self.role())
    }

    fn rescue_id(&self) -> SecretId {
        role_id(&self.address, Role::Rescue)
    }

    fn export_cmd(&self, output: &str, remove_from_vault: bool) -> ExportDailyKeyCmd {
        ExportDailyKeyCmd {
            quantum_identity: self.path("made/identity.json"),
            successor: None,
            output: self.path(output),
            remove_from_vault,
        }
    }

    fn import_cmd(&self, file: &str) -> ImportDailyKeyCmd {
        ImportDailyKeyCmd {
            quantum_identity: self.path("signing/identity.json"),
            transfer_file: self.path(file),
            successor: None,
        }
    }

    async fn export(&self, output: &str, remove_from_vault: bool) -> daily_key::Exported {
        let cmd = self.export_cmd(output, remove_from_vault);
        export_daily_key(&cmd, &self.made, typed(PASSPHRASE)).await.unwrap()
    }

    async fn import(&self, file: &str) -> anyhow::Result<daily_key::Imported> {
        import_daily_key(&self.import_cmd(file), &self.signing, typed(PASSPHRASE)).await
    }

    /// The refusal of an import, after which the signing machine has no vault and no
    /// other new file.
    async fn refused(&self, file: &str, passphrase: &str) -> String {
        let cmd = self.import_cmd(file);
        let error = import_daily_key(&cmd, &self.signing, typed(passphrase)).await.unwrap_err();
        assert_eq!(names_in(&self.path("signing")), ["identity.json"], "{error:#}");
        format!("{error:#}")
    }

    /// The names of the records in a vault.
    async fn records(url: &str) -> Vec<String> {
        let vault = SecretVaultBuilder::from_url(url).await.unwrap();
        let mut names: Vec<String> = vault
            .list_metadata()
            .await
            .unwrap()
            .iter()
            .map(|record| record.secret_id.as_ref().unwrap().to_string())
            .collect();
        names.sort();
        names
    }

    fn file(&self, name: &str) -> daily_key::TransferFile {
        read_json(&self.path(name)).unwrap()
    }

    fn write(&self, name: &str, file: &daily_key::TransferFile) {
        std::fs::write(self.path(name), serde_json::to_vec_pretty(file).unwrap()).unwrap();
    }

    /// The seed of the daily key, as the machine that made the keys holds it.
    async fn seed(&self) -> ProtectedMemory {
        let vault = SecretVaultBuilder::from_url(&self.made).await.unwrap();
        let key = &self.birth.primary_key;
        vault::export_daily_seed(&vault, &self.daily_id(), self.role(), key).await.unwrap()
    }

    /// A transfer file that was sealed as this description says, with the true passphrase.
    async fn sealed_as(&self, name: &str, change: impl FnOnce(&mut daily_key::TransferFile)) {
        let mut description = self.file("true.key");
        change(&mut description);
        let role = [Role::Primary, Role::Primary65, Role::Primary87]
            .into_iter()
            .find(|role| vault::role_tag(*role) == description.role)
            .unwrap();
        let seed = self.seed().await;
        let file = daily_key::seal(description, role, &seed, PASSPHRASE.as_bytes()).await.unwrap();
        self.write(name, &file);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daily_key_goes_to_the_signing_machine_in_a_sealed_file() {
    use fips204::traits::{SerDes, Verifier};
    for profile in [Profile::MlDsa44, Profile::MlDsa65, Profile::MlDsa87] {
        let pair = Handover::new(profile).await;
        let (daily, rescue) = (pair.daily_id().to_string(), pair.rescue_id().to_string());
        let both = {
            let mut both = vec![daily.clone(), rescue.clone()];
            both.sort();
            both
        };
        assert_eq!(Handover::records(&pair.made).await, both);

        // Without the option the key stays where it was, and the command says so.
        let exported = pair.export("made/daily.key", false).await;
        assert_eq!(exported.named, daily_key::NamedAs::Current);
        assert_eq!(exported.fingerprint, key_fingerprint(&pair.birth.primary_key));
        assert!(!exported.removed);
        let lines = export_lines(&exported);
        assert_eq!(lines.last().map(String::as_str), Some(daily_key::KEY_REMAINS));
        assert_eq!(Handover::records(&pair.made).await, both);
        assert_private(&pair.path("made/daily.key"));
        let file = pair.file("made/daily.key");
        assert_eq!(file.schema, daily_key::TRANSFER_SCHEMA);
        assert_eq!(file.wallet, pair.address);
        assert_eq!((file.global_id, file.wallet_id), (GLOBAL_ID, pair.birth.wallet_id));
        assert_eq!(file.namespace, hex::encode(NAMESPACE));
        assert_eq!(file.role, vault::role_tag(pair.role()));
        assert_eq!(file.generation, "first");
        assert_eq!(file.public_key, hex::encode(&pair.birth.primary_key));
        // An existing file is never replaced.
        let again = pair.export_cmd("made/daily.key", false);
        let error = export_daily_key(&again, &pair.made, typed(PASSPHRASE)).await.unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error:#}");
        assert_eq!(pair.file("made/daily.key"), file);

        // The signing machine has the public identity file and the transfer file.
        std::fs::rename(pair.path("made/daily.key"), pair.path("daily.key")).unwrap();
        let imported = pair.import("daily.key").await.unwrap();
        assert_eq!(imported.named, daily_key::NamedAs::Current);
        assert_eq!(imported.fingerprint, exported.fingerprint);
        assert!(!imported.already);
        assert!(import_lines(&imported).iter().any(|line| line.contains("is stored")));
        assert_eq!(Handover::records(&pair.signing).await, [daily.clone()]);

        // The stored key signs for the daily public key of the identity file.
        let key = pair.birth.primary_key.clone();
        let digest = [0x33; 32];
        // The first algorithm also signs under a context that the other implementation
        // below knows; the later two sign payments only.
        let purpose = if profile == Profile::MlDsa44 { Purpose::Auth } else { Purpose::SelfPay };
        let signature = {
            let vault = SecretVaultBuilder::from_url(&pair.signing).await.unwrap();
            let mut signer =
                vault::load_bound(&vault, &pair.daily_id(), pair.role(), &key).await.unwrap();
            signer.sign_bound(pair.role(), &key, purpose, &digest).unwrap()
        };
        assert_eq!(signature.len(), pair.role().signature_bytes());
        if profile == Profile::MlDsa44 {
            // An implementation of the algorithm that shares no code with the signer.
            let public =
                fips204::ml_dsa_44::PublicKey::try_from_bytes(key.clone().try_into().unwrap())
                    .unwrap();
            let signature: [u8; 2420] = signature.try_into().unwrap();
            assert!(public.verify(&digest, &signature, b"TOS-AUTH-V2-ML-DSA-44-v1"));
            assert!(!public.verify(&[0x34; 32], &signature, b"TOS-AUTH-V2-ML-DSA-44-v1"));
        }

        // The same file again changes nothing.
        let imported = pair.import("daily.key").await.unwrap();
        assert!(imported.already);
        assert!(import_lines(&imported).iter().any(|line| line.contains("nothing was changed")));
        assert_eq!(Handover::records(&pair.signing).await, [daily]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_with_removal_leaves_the_rescue_key_alone() {
    let pair = Handover::new(Profile::MlDsa87).await;
    let before = names_in(&pair.path("made"));
    // No passphrase, a short one, and two that differ: nothing is written or removed.
    for (first, second, reason) in [
        ("short", "short", "at least 12 bytes"),
        (PASSPHRASE, "a passphrase for the tesT", "the two passphrases differ"),
    ] {
        let turn = std::sync::atomic::AtomicUsize::new(0);
        let ask = |_: &str| -> anyhow::Result<Zeroizing<Vec<u8>>> {
            let typed = if turn.fetch_add(1, Ordering::SeqCst) == 0 { first } else { second };
            Ok(Zeroizing::new(typed.as_bytes().to_vec()))
        };
        let cmd = pair.export_cmd("made/daily.key", true);
        let error = export_daily_key(&cmd, &pair.made, ask).await.unwrap_err().to_string();
        assert!(error.contains(reason) && error.contains("nothing was written"), "{error}");
        assert_eq!(names_in(&pair.path("made")), before);
    }
    let cmd = pair.export_cmd("made/daily.key", true);
    let no_terminal = |_: &str| -> anyhow::Result<Zeroizing<Vec<u8>>> { bail!("no terminal") };
    assert!(export_daily_key(&cmd, &pair.made, no_terminal).await.is_err());
    assert_eq!(names_in(&pair.path("made")), before);
    assert_eq!(Handover::records(&pair.made).await.len(), 2);

    let stored_before = std::fs::read_to_string(pair.path("made/vault.json")).unwrap();
    let exported = pair.export("made/daily.key", true).await;
    assert!(exported.removed);
    let last = export_lines(&exported).pop().unwrap();
    assert!(last.contains("was taken out of this machine's vault"), "{last}");
    assert_eq!(Handover::records(&pair.made).await, [pair.rescue_id().to_string()]);
    // The vault file holds no record of the daily key any more.
    let stored = std::fs::read_to_string(pair.path("made/vault.json")).unwrap();
    assert!(stored_before.contains(vault::role_tag(Role::Primary87)));
    assert!(!stored.contains(vault::role_tag(Role::Primary87)), "the record is still there");
    // The key is gone from here: a second export finds none, and writes nothing.
    let cmd = pair.export_cmd("made/second.key", false);
    let error = export_daily_key(&cmd, &pair.made, typed(PASSPHRASE)).await.unwrap_err();
    assert!(error.to_string().contains("does not hold the daily key to export"), "{error:#}");
    assert!(!pair.path("made/second.key").exists());

    // The file that was written before the removal is the key.
    std::fs::rename(pair.path("made/daily.key"), pair.path("daily.key")).unwrap();
    pair.import("daily.key").await.unwrap();
    assert_eq!(Handover::records(&pair.signing).await, [pair.daily_id().to_string()]);
}

/// A vault file of a test that fails where the test says.
mod failing_vault {
    use secrets_vault::{
        crypto::{factory::AutoCryptoFactory, key_material::KeyMaterial, master_key::MasterKey},
        events::null_handler::NullEventHandler,
        memory::protected_memory::ProtectedMemory,
        storage::{file_json::FileJsonStorage, storage_trait::Storage},
        types::{
            metadata::Metadata, secret::Secret, secret_id::SecretId, secret_spec::SecretSpec,
            store_mode::StoreMode,
        },
        vault::SecretVault,
    };
    use std::{path::Path, sync::Arc};

    #[derive(Clone, Copy, Debug)]
    pub(super) enum Failure {
        /// The removal of a record is refused, and the record stays.
        Delete,
        /// The removal of a record reports success and removes nothing.
        DeleteDoesNothing,
        /// The record is removed, and the removal reports an error all the same.
        DeleteThenError,
        /// The record is removed, and the flush after it fails.
        Flush,
    }

    struct FailingStorage {
        inner: FileJsonStorage,
        failure: Failure,
    }

    #[async_trait::async_trait]
    impl Storage for FailingStorage {
        async fn flush(&self) -> anyhow::Result<()> {
            self.inner.flush().await?;
            anyhow::ensure!(!matches!(self.failure, Failure::Flush), "injected flush failure");
            Ok(())
        }
        async fn generate_secret(
            &self,
            spec: &SecretSpec,
            id: &SecretId,
        ) -> anyhow::Result<Secret> {
            self.inner.generate_secret(spec, id).await
        }
        async fn store(&self, secret: &Secret, mode: StoreMode) -> anyhow::Result<()> {
            self.inner.store(secret, mode).await
        }
        async fn store_vec(
            &self,
            records: Vec<(ProtectedMemory, Metadata, StoreMode)>,
        ) -> anyhow::Result<()> {
            self.inner.store_vec(records).await
        }
        async fn load(&self, id: &SecretId) -> anyhow::Result<Secret> {
            self.inner.load(id).await
        }
        async fn load_metadata(&self, id: &SecretId) -> anyhow::Result<Option<Metadata>> {
            self.inner.load_metadata(id).await
        }
        async fn list_metadata(&self) -> anyhow::Result<Vec<Metadata>> {
            self.inner.list_metadata().await
        }
        async fn delete(&self, id: &SecretId) -> anyhow::Result<()> {
            match self.failure {
                Failure::Delete => anyhow::bail!("injected delete failure"),
                Failure::DeleteDoesNothing => Ok(()),
                Failure::DeleteThenError => {
                    self.inner.delete(id).await?;
                    anyhow::bail!("injected failure after the removal")
                }
                Failure::Flush => self.inner.delete(id).await,
            }
        }
        fn format_version(&self) -> anyhow::Result<u32> {
            self.inner.format_version()
        }
    }

    /// The vault in `file` under `master_key`, failing as `failure` says.
    pub(super) async fn open(
        file: &Path,
        master_key: [u8; 32],
        failure: Failure,
    ) -> anyhow::Result<Arc<SecretVault>> {
        let key = ProtectedMemory::from_slice(&master_key).await?;
        let master =
            MasterKey::from_key_material(KeyMaterial::new_symmetric_key(key).await?).await?;
        let inner =
            FileJsonStorage::new(master, file, Box::new(AutoCryptoFactory {}), false).await?;
        let storage = FailingStorage { inner, failure };
        Ok(Arc::new(SecretVault::new(Arc::new(storage), Arc::new(NullEventHandler {}))))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_file_that_does_not_read_back_takes_no_key_out_of_the_vault() {
    let pair = Handover::new(Profile::MlDsa87).await;
    let both = Handover::records(&pair.made).await;
    assert_eq!(both.len(), 2);
    // What happens to the file between its writing and its reading back.
    type Damage = Box<dyn FnOnce(&Path)>;
    let damages: Vec<(&str, Damage)> = vec![
        ("cut short", Box::new(|path| std::fs::write(path, b"{\"schema\": \"tos-ow").unwrap())),
        (
            "another sealed part",
            Box::new(|path| {
                let mut file: daily_key::TransferFile = read_json(path).unwrap();
                file.sealed = other_digit(&file.sealed);
                std::fs::write(path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
            }),
        ),
        (
            "another described key",
            Box::new(|path| {
                let mut file: daily_key::TransferFile = read_json(path).unwrap();
                file.generation = "later".to_owned();
                std::fs::write(path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
            }),
        ),
        ("gone", Box::new(|path| std::fs::remove_file(path).unwrap())),
    ];
    for (at, (case, damage)) in damages.into_iter().enumerate() {
        let name = format!("made/daily-{at}.key");
        let cmd = pair.export_cmd(&name, true);
        let vault = daily_key::existing_vault(&pair.made);
        let error = daily_key::export_from(&cmd, &pair.made, vault, typed(PASSPHRASE), damage)
            .await
            .unwrap_err();
        let error = format!("{error:#}");
        let told = format!(
            "the transfer file {} was written and could not be checked. Destroy it; the vault \
             is unchanged",
            shown_path(&pair.path(&name))
        );
        assert!(error.starts_with(&told), "{case}: {error}");
        // The vault holds both keys as before, and the daily key still signs.
        assert_eq!(Handover::records(&pair.made).await, both, "{case}");
        pair.seed().await;
    }
    // The same call without damage takes the key out.
    let cmd = pair.export_cmd("made/daily.key", true);
    let vault = daily_key::existing_vault(&pair.made);
    let exported =
        daily_key::export_from(&cmd, &pair.made, vault, typed(PASSPHRASE), |_| ()).await.unwrap();
    assert!(exported.removed);
    assert_eq!(Handover::records(&pair.made).await, [pair.rescue_id().to_string()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_fails_leaves_a_good_transfer_file_and_says_what_the_vault_holds() {
    use failing_vault::Failure;
    let pair = Handover::new(Profile::MlDsa87).await;
    let both = Handover::records(&pair.made).await;
    let rescue = pair.rescue_id().to_string();
    assert!(both.len() == 2 && both.contains(&rescue));
    let not_taken_out = "is written and checked, but the daily key was not taken out of this vault";
    let not_confirmed = "is written and checked, but the removal of the daily key from this \
                         vault was not confirmed. Read the vault with `key ls`";
    let cases = [
        (Failure::Delete, not_taken_out, both.clone()),
        (Failure::DeleteDoesNothing, not_taken_out, both.clone()),
        // The last one: the record is gone, and the command could not know.
        (Failure::Flush, not_confirmed, vec![rescue.clone()]),
    ];
    for (at, (failure, told, left)) in cases.into_iter().enumerate() {
        let name = format!("daily-{at}.key");
        let cmd = pair.export_cmd(&name, true);
        let vault_file = pair.path("made/vault.json");
        let vault = failing_vault::open(&vault_file, [0xab; 32], failure);
        let error = daily_key::export_from(&cmd, &pair.made, vault, typed(PASSPHRASE), |_| ())
            .await
            .unwrap_err();
        let error = format!("{error:#}");
        let told = format!("the transfer file {} {told}", shown_path(&pair.path(&name)));
        assert!(error.starts_with(&told), "{failure:?}: {error}");
        assert_eq!(Handover::records(&pair.made).await, left, "{failure:?}");
        // The file is the key: the signing machine takes it, the first time and again.
        let imported = pair.import(&name).await.unwrap();
        assert_eq!(imported.fingerprint, key_fingerprint(&pair.birth.primary_key));
        assert_eq!(imported.already, at > 0, "{failure:?}");
        assert_eq!(Handover::records(&pair.signing).await, [pair.daily_id().to_string()]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_reports_an_error_after_it_happened_does_not_say_the_key_stayed() {
    let pair = Handover::new(Profile::MlDsa87).await;
    let rescue = pair.rescue_id().to_string();
    let cmd = pair.export_cmd("daily.key", true);
    let vault_file = pair.path("made/vault.json");
    let vault =
        failing_vault::open(&vault_file, [0xab; 32], failing_vault::Failure::DeleteThenError);
    let error = daily_key::export_from(&cmd, &pair.made, vault, typed(PASSPHRASE), |_| ())
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    let told = format!(
        "the transfer file {} is written and checked, but the removal of the daily key from \
         this vault was not confirmed. Read the vault with `key ls`",
        shown_path(&pair.path("daily.key"))
    );
    assert!(error.starts_with(&told), "{error}");
    assert!(!error.contains("was not taken out"), "{error}");
    // The record is gone, as the message allows for, and the file is the key.
    assert_eq!(Handover::records(&pair.made).await, [rescue]);
    let imported = pair.import("daily.key").await.unwrap();
    assert_eq!(imported.fingerprint, key_fingerprint(&pair.birth.primary_key));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_passphrase_or_a_changed_file_stores_nothing() {
    let pair = Handover::new(Profile::MlDsa87).await;
    pair.export("true.key", false).await;
    let file = pair.file("true.key");

    let error = pair.refused("true.key", "another passphrase!").await;
    assert_eq!(error, daily_key::NOT_OPENED);
    let error = pair.refused("true.key", "").await;
    assert_eq!(error, daily_key::NOT_OPENED);

    // Every field that describes the key is sealed with it.
    type Change = Box<dyn Fn(&mut daily_key::TransferFile)>;
    let sealed_fields: Vec<(&str, Change)> = vec![
        ("wallet", Box::new(|file| file.wallet = other_digit(&file.wallet))),
        ("global_id", Box::new(|file| file.global_id += 1)),
        ("namespace", Box::new(|file| file.namespace = other_digit(&file.namespace))),
        ("wallet_id", Box::new(|file| file.wallet_id += 1)),
        ("generation", Box::new(|file| file.generation = "later".to_owned())),
        ("public_key", Box::new(|file| file.public_key = other_digit(&file.public_key))),
    ];
    for (field, change) in &sealed_fields {
        let mut changed = file.clone();
        change(&mut changed);
        assert_ne!(changed.binding(), file.binding(), "{field}");
        pair.write("changed.key", &changed);
        let error = pair.refused("changed.key", PASSPHRASE).await;
        assert_eq!(error, daily_key::FIELDS_CHANGED, "{field}");
    }
    // The role and the form of the file are refused before a passphrase is asked for.
    let never_asked = |_: &str| -> anyhow::Result<Zeroizing<Vec<u8>>> { panic!("asked") };
    let other_roles = [
        (vault::role_tag(Role::Rescue), "names the rescue key"),
        (vault::role_tag(Role::Primary), "public key of the transfer file has a wrong length"),
        ("ed25519", "unknown key role"),
    ];
    for (role, reason) in other_roles {
        let mut changed = file.clone();
        changed.role = role.to_owned();
        assert_ne!(changed.binding(), file.binding(), "{role}");
        pair.write("changed.key", &changed);
        let cmd = pair.import_cmd("changed.key");
        let error = import_daily_key(&cmd, &pair.signing, never_asked).await.unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
        assert!(error.to_string().contains("nothing was written"), "{error:#}");
    }
    type Form = (&'static str, Box<dyn Fn(&mut daily_key::TransferFile)>, &'static str);
    let forms: Vec<Form> = vec![
        ("schema", Box::new(|file| file.schema.push('2')), "unsupported format"),
        ("kdf", Box::new(|file| file.kdf = "argon2id-v19-m8-t1-p1".to_owned()), "key derivation"),
        ("generation", Box::new(|file| file.generation = "second".to_owned()), "key generation"),
        ("salt", Box::new(|file| file.salt.truncate(30)), "salt"),
        ("sealed", Box::new(|file| file.sealed.truncate(182)), "wrong length"),
        ("sealed", Box::new(|file| file.sealed.push_str("00")), "wrong length"),
        ("sealed", Box::new(|file| file.sealed.replace_range(..1, "x")), "malformed"),
    ];
    for (field, change, reason) in &forms {
        let mut changed = file.clone();
        change(&mut changed);
        pair.write("changed.key", &changed);
        let cmd = pair.import_cmd("changed.key");
        let error = import_daily_key(&cmd, &pair.signing, never_asked).await.unwrap_err();
        assert!(error.to_string().contains(reason), "{field}: {error:#}");
    }
    // Another salt gives another key, and no byte of the sealed part may differ: the
    // nonce, the hash of the fields, the seed, and the tag.
    let mut changed = file.clone();
    changed.salt = other_digit(&file.salt);
    pair.write("changed.key", &changed);
    assert_eq!(pair.refused("changed.key", PASSPHRASE).await, daily_key::NOT_OPENED);
    for at in [0, 23, 24, 87, 88, 151, 152, 183] {
        let mut changed = file.clone();
        let digit = if &file.sealed[at..=at] == "0" { "1" } else { "0" };
        changed.sealed.replace_range(at..=at, digit);
        pair.write("changed.key", &changed);
        let error = pair.refused("changed.key", PASSPHRASE).await;
        assert_eq!(error, daily_key::NOT_OPENED, "sealed digit {at}");
    }
    // A file that was cut short, an empty one, one with a field too many, and none.
    let text = std::fs::read(pair.path("true.key")).unwrap();
    let mut more: serde_json::Value = serde_json::from_slice(&text).unwrap();
    more["words"] = "secret".into();
    for bytes in [text[..text.len() / 2].to_vec(), Vec::new(), serde_json::to_vec(&more).unwrap()] {
        std::fs::write(pair.path("changed.key"), bytes).unwrap();
        let cmd = pair.import_cmd("changed.key");
        let error = import_daily_key(&cmd, &pair.signing, never_asked).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("unexpected content at line") && !error.contains("secret"));
    }
    let cmd = pair.import_cmd("absent.key");
    assert!(import_daily_key(&cmd, &pair.signing, never_asked).await.is_err());
    assert_eq!(names_in(&pair.path("signing")), ["identity.json"]);

    // After all of that the true file still stores the key.
    pair.import("true.key").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_of_another_wallet_network_or_authority_is_not_taken() {
    let pair = Handover::new(Profile::MlDsa87).await;
    pair.export("true.key", false).await;
    // Files that open with the passphrase and describe something else than the identity
    // file of this machine.
    pair.sealed_as("network.key", |file| file.global_id += 1).await;
    let error = pair.refused("network.key", PASSPHRASE).await;
    assert!(error.contains("for another network than the identity file"), "{error}");
    pair.sealed_as("network.key", |file| file.namespace = other_digit(&file.namespace)).await;
    let error = pair.refused("network.key", PASSPHRASE).await;
    assert!(error.contains("for another network than the identity file"), "{error}");
    pair.sealed_as("wallet.key", |file| file.wallet = other_digit(&file.wallet)).await;
    let error = pair.refused("wallet.key", PASSPHRASE).await;
    assert!(error.contains("for another wallet than the identity file"), "{error}");
    pair.sealed_as("wallet.key", |file| file.wallet_id += 1).await;
    let error = pair.refused("wallet.key", PASSPHRASE).await;
    assert!(error.contains("for another wallet than the identity file"), "{error}");
    pair.sealed_as("generation.key", |file| file.generation = "later".to_owned()).await;
    let error = pair.refused("generation.key", PASSPHRASE).await;
    assert!(error.contains("another key generation"), "{error}");
    pair.sealed_as("key.key", |file| file.public_key = other_digit(&file.public_key)).await;
    let error = pair.refused("key.key", PASSPHRASE).await;
    assert!(error.contains("another daily key than the identity file names"), "{error}");
    // A whole wallet of another network, exported by its own machine.
    let elsewhere = Handover::beside(Profile::MlDsa87, [0x43; 32]).await;
    elsewhere.export("foreign.key", false).await;
    std::fs::copy(elsewhere.path("foreign.key"), pair.path("foreign.key")).unwrap();
    let error = pair.refused("foreign.key", PASSPHRASE).await;
    assert!(error.contains("for another network than the identity file"), "{error}");
    // A wallet of the same network with a daily key of another algorithm, and a file
    // that names this wallet with such a key.
    let older = Handover::beside(Profile::MlDsa44, NAMESPACE).await;
    older.export("older.key", false).await;
    std::fs::copy(older.path("older.key"), pair.path("older.key")).unwrap();
    let error = pair.refused("older.key", PASSPHRASE).await;
    assert!(error.contains("for another wallet than the identity file"), "{error}");
    let older_key = hex::encode(&older.birth.primary_key);
    pair.sealed_as("algorithm.key", |file| {
        file.role = vault::role_tag(Role::Primary).to_owned();
        file.public_key = older_key;
    })
    .await;
    let error = pair.refused("algorithm.key", PASSPHRASE).await;
    assert!(error.contains("a key of another algorithm than this wallet's daily key"), "{error}");

    // New keys of this wallet, in the vault of the machine that made the first ones.
    let made = pair.path("made/identity.json");
    let new_keys = pair.path("new-keys.json");
    let new = successor_fixture(&pair.made, &made, &new_keys, [0x61; 32]).await.unwrap();
    let new_daily = hex::decode(&new.primary_key).unwrap();
    let new_id = key_id(&pair.address, pair.role(), &new_daily, &pair.birth.primary_key);
    let cmd = ExportDailyKeyCmd {
        successor: Some(new_keys.clone()),
        ..pair.export_cmd("new.key", false)
    };
    let exported = export_daily_key(&cmd, &pair.made, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(exported.named, daily_key::NamedAs::Successor);
    assert_eq!(exported.fingerprint, key_fingerprint(&new_daily));
    assert!(export_lines(&exported).iter().any(|line| line.contains("no proof has shown")));
    assert_eq!(pair.file("new.key").generation, "later");
    // The identity file of the signing machine does not name that key.
    let error = pair.refused("new.key", PASSPHRASE).await;
    assert!(error.contains("another daily key than the identity file names"), "{error}");
    // An identity file that names the new keys as the current ones takes the new daily
    // key, and not the first one.
    let identity = pair.path("signing/identity.json");
    let first: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&identity).unwrap()).unwrap();
    let authority = serde_json::json!({
        "primary_key": new.primary_key, "rescue_key": new.rescue_key, "policy": 1,
    });
    let mut migrated = first.clone();
    migrated["current"] = authority.clone();
    std::fs::write(&identity, serde_json::to_vec(&migrated).unwrap()).unwrap();
    let error = pair.refused("true.key", PASSPHRASE).await;
    assert!(error.contains("does not obey the first key any more"), "{error}");
    let imported = pair.import("new.key").await.unwrap();
    assert_eq!(imported.named, daily_key::NamedAs::Current);
    assert_eq!(Handover::records(&pair.signing).await, [new_id.to_string()]);

    // A change that is only recorded, on a machine of its own.
    std::fs::create_dir(pair.path("third")).unwrap();
    let mut recorded = first.clone();
    recorded["candidate"] = serde_json::json!({
        "operation": "migrate-1", "request_hash": "00".repeat(32), "epoch": 1,
        "authority": authority,
    });
    std::fs::write(pair.path("third/identity.json"), serde_json::to_vec(&recorded).unwrap())
        .unwrap();
    let third = format!(
        "file://{}?master_key={}",
        pair.path("third/vault.json").display(),
        "ef".repeat(32)
    );
    let cmd = ImportDailyKeyCmd {
        quantum_identity: pair.path("third/identity.json"),
        ..pair.import_cmd("new.key")
    };
    let imported = import_daily_key(&cmd, &third, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(imported.named, daily_key::NamedAs::Candidate);
    // While the first key is the current one it is taken there as well, beside the new.
    let cmd = ImportDailyKeyCmd { transfer_file: pair.path("true.key"), ..cmd };
    let imported = import_daily_key(&cmd, &third, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(imported.named, daily_key::NamedAs::Current);
    let mut both = vec![new_id.to_string(), pair.daily_id().to_string()];
    both.sort();
    assert_eq!(Handover::records(&third).await, both);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_existing_record_is_never_replaced_and_a_rescue_key_never_moves() {
    let pair = Handover::new(Profile::MlDsa87).await;
    pair.export("true.key", false).await;

    // A vault that holds the wallet's rescue key takes no daily key: here, the vault of
    // the machine that made the keys.
    let cmd = pair.import_cmd("true.key");
    let before = Handover::records(&pair.made).await;
    let error = import_daily_key(&cmd, &pair.made, typed(PASSPHRASE)).await.unwrap_err();
    assert!(error.to_string().contains("holds a rescue key of this wallet"), "{error:#}");
    assert_eq!(Handover::records(&pair.made).await, before);

    // The record name of the daily key is taken by the seed of another key.
    let key = pair.birth.primary_key.clone();
    let mut other_seed = [0x29; 32];
    let other_key = wallet_pq_signer::Signer::import_and_wipe(pair.role(), &mut [0x29; 32])
        .unwrap()
        .public_key()
        .to_vec();
    {
        let store = SecretVaultBuilder::from_url(&pair.signing).await.unwrap();
        let id = pair.daily_id();
        vault::import_daily_seed_and_wipe(&store, &id, pair.role(), &mut other_seed, &other_key)
            .await
            .unwrap();
    }
    let error = pair.import("true.key").await.unwrap_err().to_string();
    assert!(error.contains("another record under the name of this daily key"), "{error}");
    assert!(error.contains("It is not replaced"), "{error}");
    {
        let store = SecretVaultBuilder::from_url(&pair.signing).await.unwrap();
        let id = pair.daily_id();
        vault::load_bound(&store, &id, pair.role(), &other_key).await.unwrap();
        assert!(vault::load_bound(&store, &id, pair.role(), &key).await.is_err());
    }
    assert_eq!(Handover::records(&pair.signing).await, [pair.daily_id().to_string()]);

    // No path writes the rescue key into a transfer file.
    let seed = pair.seed().await;
    let description = pair.file("true.key");
    let sealed = daily_key::seal(description.clone(), Role::Rescue, &seed, b"a passphrase").await;
    assert_eq!(sealed.unwrap_err().to_string(), daily_key::RESCUE_NEVER);
    {
        let store = SecretVaultBuilder::from_url(&pair.made).await.unwrap();
        let rescue = pair.birth.rescue_key;
        let id = pair.rescue_id();
        vault::load_bound(&store, &id, Role::Rescue, &rescue).await.unwrap();
        assert!(vault::export_daily_seed(&store, &id, Role::Rescue, &rescue).await.is_err());
        assert!(vault::export_daily_seed(&store, &id, pair.role(), &key).await.is_err());
    }
    // A seed that is not the seed of the key the file names.
    let wrong = ProtectedMemory::from_slice(&[0x29; 32]).await.unwrap();
    let file =
        daily_key::seal(description, pair.role(), &wrong, PASSPHRASE.as_bytes()).await.unwrap();
    pair.write("wrong.key", &file);
    std::fs::create_dir(pair.path("fourth")).unwrap();
    std::fs::copy(pair.path("made/identity.json"), pair.path("fourth/identity.json")).unwrap();
    let fourth = format!(
        "file://{}?master_key={}",
        pair.path("fourth/vault.json").display(),
        "ef".repeat(32)
    );
    let cmd = ImportDailyKeyCmd {
        quantum_identity: pair.path("fourth/identity.json"),
        ..pair.import_cmd("wrong.key")
    };
    let error = import_daily_key(&cmd, &fourth, typed(PASSPHRASE)).await.unwrap_err();
    assert!(error.to_string().contains("is not the key that the transfer file names"), "{error:#}");
    assert_eq!(names_in(&pair.path("fourth")), ["identity.json"]);

    // The commands have no option that names a role or takes the words.
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        owner: OwnerCmd,
    }
    let export = "owner export-daily-key --quantum-identity i --output o";
    let import = "owner import-daily-key --quantum-identity i --transfer-file f";
    let parses = |text: String| Cli::try_parse_from(text.split_whitespace()).is_ok();
    assert!(parses(export.to_owned()) && parses(import.to_owned()));
    assert!(parses(format!("{export} --successor k --remove-from-vault")));
    assert!(parses(format!("{import} --successor k")));
    for more in ["--only rescue", "--role rescue", "--rescue", "--mnemonic-backup-file w"] {
        assert!(!parses(format!("{export} {more}")), "{more}");
        assert!(!parses(format!("{import} {more}")), "{more}");
    }
    for more in ["--remove-from-vault", "--output o", "--passphrase p", "--passphrase-file p"] {
        assert!(!parses(format!("{import} {more}")), "{more}");
    }
    assert!(!parses(format!("{export} --passphrase p")));
    // Both commands refuse a vault on the network before they read a file.
    for action in [
        OwnerAction::ExportDailyKey(pair.export_cmd("remote.key", true)),
        OwnerAction::ImportDailyKey(pair.import_cmd("true.key")),
    ] {
        let url = Zeroizing::new("hashicorp://127.0.0.1:1?api_token=secret".to_owned());
        let result = OwnerCmd { action }.run_with("/nonexistent", Some(url)).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("a vault in a local file") && !error.contains("secret"), "{error}");
    }
    assert!(!pair.path("remote.key").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_daily_key_is_handed_over_and_leaves_the_vault_after_the_migration_is_signed() {
    let setup = Setup::new(Profile::MlDsa87).await;
    setup.deploy().await;
    let (_, keys) = setup.make_keys("keys-2").await;
    let new: Successor = read_json(&keys).unwrap();
    let new_daily = hex::decode(&new.primary_key).unwrap();
    let new_rescue = hex::decode(&new.rescue_key).unwrap();
    let address = setup.wallet.to_string();
    let trusted = Trusted::load(&setup.files("online"), setup.clock()).unwrap();
    let birth = trusted.wallet.birth();
    let daily_id = key_id(&address, Role::Primary87, &new_daily, &birth.primary_key);
    let rescue_id = key_id(&address, Role::Rescue, &new_rescue, &birth.rescue_key);
    let export = |output: &str, remove_from_vault: bool| ExportDailyKeyCmd {
        quantum_identity: setup.path("offline-identity.json"),
        successor: Some(keys.clone()),
        output: setup.path(output),
        remove_from_vault,
    };
    let held = |id: SecretId| {
        let url = setup.vault_url.clone();
        async move { SecretVaultBuilder::from_url(&url).await.unwrap().exists(&id).await.unwrap() }
    };

    // `sign` proves both new keys from this vault, so the new daily key stays here until
    // the migration is signed.
    let cmd = export("early.key", true);
    let error = export_daily_key(&cmd, &setup.vault_url, typed(PASSPHRASE)).await.unwrap_err();
    assert!(error.to_string().contains("does not name the new daily key yet"), "{error:#}");
    assert!(error.to_string().contains("nothing was written"), "{error:#}");
    assert!(!setup.path("early.key").exists());
    assert!(held(daily_id.clone()).await);
    let cmd = export("new.key", false);
    let exported = export_daily_key(&cmd, &setup.vault_url, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(exported.named, daily_key::NamedAs::Successor);
    assert!(held(daily_id.clone()).await);

    // The signing machine takes it with the public file of the new keys, and with its
    // identity file once that names them.
    let daily = setup.machine("daily", "offline");
    let import = |successor: Option<PathBuf>| ImportDailyKeyCmd {
        quantum_identity: daily.0.quantum_identity.clone(),
        transfer_file: setup.path("new.key"),
        successor,
    };
    let error = import_daily_key(&import(None), &daily.1, typed(PASSPHRASE)).await.unwrap_err();
    assert!(error.to_string().contains("another daily key than the identity file"), "{error:#}");
    assert!(!setup.path("daily-vault.json").exists());
    let imported =
        import_daily_key(&import(Some(keys.clone())), &daily.1, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(imported.named, daily_key::NamedAs::Successor);
    assert_eq!(Handover::records(&daily.1).await, [daily_id.to_string()]);

    setup.world().advance(60);
    setup.prepare("migrate-1", migrate(&keys, 1)).await.unwrap();
    setup.sign("migrate-1").await.unwrap();
    // The change is recorded on the machine that signed it: now the key can leave it.
    let cmd = export("signed.key", true);
    let exported = export_daily_key(&cmd, &setup.vault_url, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(exported.named, daily_key::NamedAs::Candidate);
    assert!(exported.removed);
    assert!(!held(daily_id.clone()).await);
    assert!(held(rescue_id).await && held(role_id(&address, Role::Rescue)).await);
    assert_eq!(setup.submit("migrate-1").await.result, OrderResult::Confirmed);

    // With the identity file that names the new keys, the signing machine signs with the
    // key it was handed, and the machine that made it cannot.
    std::fs::copy(setup.path("online-identity.json"), &daily.0.quantum_identity).unwrap();
    let imported = import_daily_key(&import(None), &daily.1, typed(PASSPHRASE)).await.unwrap();
    assert_eq!(imported.named, daily_key::NamedAs::Current);
    assert!(imported.already);
    setup.world().advance(60);
    setup.prepare("withdraw-1", withdraw(30)).await.unwrap();
    let error = setup.refused("withdraw-1").await;
    assert!(error.contains("does not hold the wallet's current daily key"), "{error}");
    setup.sign_on(&daily, "withdraw-1").await.unwrap();
    let outcome = setup.submit("withdraw-1").await;
    assert_result(&outcome, OrderResult::Confirmed, "the pool paid 30.000000000 TOS");
}

/// The randomness of signatures, replaced on one thread by the bytes 0, 1, 2 and so on.
mod fixed_randomness {
    use std::{
        cell::Cell,
        ffi::{c_double, c_int, c_void},
        sync::Once,
    };

    /// `RAND_METHOD` of OpenSSL.
    #[repr(C)]
    struct Method {
        seed: Option<unsafe extern "C" fn(*const c_void, c_int) -> c_int>,
        bytes: Option<unsafe extern "C" fn(*mut u8, c_int) -> c_int>,
        cleanup: Option<unsafe extern "C" fn()>,
        add: Option<unsafe extern "C" fn(*const c_void, c_int, c_double) -> c_int>,
        pseudorand: Option<unsafe extern "C" fn(*mut u8, c_int) -> c_int>,
        status: Option<unsafe extern "C" fn() -> c_int>,
    }

    unsafe extern "C" {
        fn RAND_set_rand_method(method: *const Method) -> c_int;
        fn RAND_OpenSSL() -> *const Method;
    }

    thread_local! {
        /// How often this thread was given fixed bytes, while it asks for them.
        static CALLS: Cell<Option<usize>> = const { Cell::new(None) };
    }

    unsafe extern "C" fn bytes(output: *mut u8, size: c_int) -> c_int {
        let Some(calls) = CALLS.get() else {
            // SAFETY: the method that OpenSSL uses by itself, with the caller's own buffer.
            return unsafe {
                RAND_OpenSSL()
                    .as_ref()
                    .and_then(|method| method.bytes)
                    .map_or(0, |bytes| bytes(output, size))
            };
        };
        CALLS.set(Some(calls + 1));
        for at in 0..size {
            // SAFETY: the caller's buffer holds `size` bytes.
            unsafe { output.add(at as usize).write(at as u8) };
        }
        1
    }

    unsafe extern "C" fn status() -> c_int {
        1
    }

    static METHOD: Method = Method {
        seed: None,
        bytes: Some(bytes),
        cleanup: None,
        add: None,
        pseudorand: Some(bytes),
        status: Some(status),
    };

    /// Fixed bytes for this thread until it is dropped. Every other thread, and this one
    /// before and after, gets true randomness.
    pub struct Fixed;

    impl Fixed {
        pub fn start() -> Self {
            static INSTALLED: Once = Once::new();
            // SAFETY: the method is static and has the layout that OpenSSL reads.
            INSTALLED.call_once(|| assert_eq!(unsafe { RAND_set_rand_method(&METHOD) }, 1));
            CALLS.set(Some(0));
            Self
        }

        pub fn calls(&self) -> usize {
            CALLS.get().unwrap()
        }
    }

    impl Drop for Fixed {
        fn drop(&mut self) {
            CALLS.set(None);
        }
    }
}

/// From 24 known words, through the commands of a signing machine, to the exact bytes of
/// each signed message. The expected keys and signatures were made by
/// `scripts/offline-wallet-golden.py` with other software, and every system that runs this
/// test reads the same file: a wallet restored on one of them has the private keys it has
/// on any other, and signs the same bytes.
async fn golden_wallet(profile: Profile, algorithm: &str) {
    use wallet_pq_signer::kdf::{DerivationContext, Material, derive_seed_and_wipe};

    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/owner-orders/golden-wallets.json"
    ))
    .unwrap();
    let words = golden["words"].as_str().unwrap();
    let wallets = golden["wallets"].as_array().unwrap();
    let wallet = wallets.iter().find(|wallet| wallet["algorithm"] == algorithm).unwrap();

    // The private seeds.
    let master = tos_native_mnemonic::private_seed(words, "").unwrap();
    assert_eq!(hex::encode(master), golden["master"]);
    let context = DerivationContext {
        network: NAMESPACE,
        global_id: GLOBAL_ID,
        account_index: 7,
        key_generation: 0,
    };
    let daily_material = match profile {
        Profile::MlDsa44 => Material::Primary,
        Profile::MlDsa65 => Material::Primary65,
        Profile::MlDsa87 => Material::Primary87,
    };
    for (material, name) in [(daily_material, "daily_seed"), (Material::Rescue, "rescue_seed")] {
        let mut seed = vec![0; material.seed_bytes()];
        derive_seed_and_wipe(&mut { master }, context, material, &mut seed).unwrap();
        assert_eq!(hex::encode(seed), wallet[name], "{name}");
    }

    // The public keys and the address.
    let setup = Setup::with_master(profile, master).await;
    let identity = setup.identity("offline");
    for (field, expected) in wallet["identity"].as_object().unwrap() {
        if field != "pools" {
            assert_eq!(&identity[field], expected, "{field}");
        }
    }
    setup.deploy().await;

    // A new signing machine that has the words, the public identity file and nothing else.
    let machine = setup.machine("restored", "offline");
    let backup = setup.path("golden.words");
    super::super::wallet_pq_cmd::save_new_backup(&backup, words).unwrap();
    let restored = Restored::read(&machine.0.quantum_identity, &backup).unwrap();
    {
        let vault = SecretVaultBuilder::from_url(&machine.1).await.unwrap();
        restored.store(&vault, None).await.unwrap();
    }
    {
        // The private key as the encrypted file gives it back.
        let vault = SecretVaultBuilder::from_url(&machine.1).await.unwrap();
        let role = primary_role(profile);
        let id = role_id(&restored.address, role);
        let key = hex::decode(identity["primary_key"].as_str().unwrap()).unwrap();
        let mut seed = vault::export_daily_seed(&vault, &id, role, &key).await.unwrap();
        let seed = hex::encode(&*seed.lock_mut().await.unwrap());
        assert_eq!(seed, wallet["daily_seed"]);
    }

    let friend = setup.friend();
    for (operation, order, role, name) in [
        ("pay-1", transfer(&friend, 3), PaymentRole::Primary, "daily"),
        ("pause-1", OrderArgs::Pause, PaymentRole::Rescue, "rescue"),
    ] {
        setup.world().advance(60);
        setup.prepare(operation, order).await.unwrap();
        let fixed = fixed_randomness::Fixed::start();
        setup.sign_on(&machine, operation).await.unwrap();
        assert_eq!(fixed.calls(), 1, "one signature takes randomness once");
        drop(fixed);

        let signed: SignedFile = read_json(&setup.path(&format!("{operation}.signed"))).unwrap();
        let message = STANDARD.decode(&signed.message_boc).unwrap();
        let root = read_single_root_boc(&message).unwrap();
        let parsed = Message::construct_from_cell(root).unwrap();
        let body = parsed.body().unwrap();
        let request = body.reference(0).unwrap();
        assert_eq!(hash_text(&request), wallet[name]["request_hash"], "{operation}");
        // The whole message, built again around the signature that other software made.
        let signature = STANDARD.decode(wallet[name]["signature"].as_str().unwrap()).unwrap();
        let expected = wallet_self_pay::external(
            profile,
            role,
            setup.wallet.clone(),
            request,
            &signature,
            None,
        )
        .unwrap();
        assert_eq!(hex::encode(&message), hex::encode(write_boc(&expected).unwrap()));
        // And the wallet's contract executes it.
        assert_eq!(setup.submit(operation).await.result, OrderResult::Confirmed, "{operation}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn golden_words_give_the_golden_keys_and_signatures_mldsa44() {
    golden_wallet(Profile::MlDsa44, "ML-DSA-44").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn golden_words_give_the_golden_keys_and_signatures_mldsa65() {
    golden_wallet(Profile::MlDsa65, "ML-DSA-65").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn golden_words_give_the_golden_keys_and_signatures_mldsa87() {
    golden_wallet(Profile::MlDsa87, "ML-DSA-87").await;
}
