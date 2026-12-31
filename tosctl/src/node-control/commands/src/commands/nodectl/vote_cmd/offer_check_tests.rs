// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
use super::*;
use base64::Engine;
use chain_block::{BuilderData, IBitstring, write_boc};
use contracts::{config_contract::ProposedParam, validator_registry::registry_address};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NOW: u64 = 1_800_000_000;
const NETWORK: i32 = -239;

fn cell(fill: impl FnOnce(&mut BuilderData)) -> Cell {
    let mut builder = BuilderData::new();
    fill(&mut builder);
    builder.into_cell().unwrap()
}

/// A value of parameter 46.
fn value(tag: u8, id: &[u8]) -> Cell {
    cell(|b| {
        b.append_u8(tag).unwrap().append_raw(id, id.len() * 8).unwrap();
    })
}

fn known() -> Vec<u8> {
    registry_address(0).unwrap().address().get_bytestring(0)
}

fn table(tag: u8, salt: u32) -> Cell {
    cell(|b| {
        b.append_u8(tag).unwrap().append_u32(salt).unwrap().append_u16(0).unwrap();
        b.append_bit_zero().unwrap().append_bit_zero().unwrap();
    })
}

fn proposal() -> ConfigProposal {
    ConfigProposal {
        hash: Default::default(),
        expires: NOW as u32 + 1000,
        is_critical: false,
        param: ProposedParam { id: 46, cell: Some(value(1, &known())), hash: None },
        vset_id: [0; 32],
        voters: Vec::new(),
        weight_remaining: 1,
        rounds_remaining: 2,
        losses: 0,
        wins: 0,
    }
}

/// A network on which every check passes.
fn good() -> Reading {
    Reading {
        now: NOW,
        block_seqno: Some(7),
        block_time: Ok(NOW - 2),
        proposal: Ok(Some(proposal())),
        global_id: Ok(NETWORK),
        current: Ok(None),
        account: Ok(Account {
            state: AccountState::Active,
            balance: LEAST_BALANCE,
            code_hash: Ok(CODE_HASH),
            data: Ok(table(2, 0)),
        }),
    }
}

fn param(read: &mut Reading) -> &mut ProposedParam {
    &mut offer(read).param
}

fn offer(read: &mut Reading) -> &mut ConfigProposal {
    read.proposal.as_mut().unwrap().as_mut().unwrap()
}

fn account(read: &mut Reading) -> &mut Account {
    read.account.as_mut().unwrap()
}

fn content_hash(read: &Reading) -> [u8; 32] {
    let Ok(Some(ConfigProposal { param, .. })) = &read.proposal else { return [9; 32] };
    *proposal_cell(param.id, param.cell.clone(), param.hash).unwrap().repr_hash().as_array()
}

/// The report of [`good`] after a change. The hash asked for is that of the changed content.
fn report(change: impl FnOnce(&mut Reading)) -> Report {
    let mut read = good();
    change(&mut read);
    judge(content_hash(&read), NETWORK, &read).unwrap()
}

/// Requires that exactly these checks fail, and that the first one says why.
#[track_caller]
fn fails(checks: &[&str], why: &str, change: impl FnOnce(&mut Reading)) {
    let report = report(change);
    assert_eq!(report.checks.len(), 13, "a check is missing");
    let failed: Vec<_> = report.checks.iter().filter(|check| !check.ok).collect();
    assert_eq!(failed.iter().map(|check| check.name).collect::<Vec<_>>(), checks);
    assert!(failed[0].detail.contains(why), "{}", failed[0].detail);
    assert!(!report.ok);
    let error = report.result().unwrap_err().to_string();
    assert!(checks.iter().all(|check| error.contains(check)), "{error}");
}

#[test]
fn a_good_proposal_passes() {
    let good = report(|_| ());
    assert!(good.ok && good.checks.iter().all(|check| check.ok), "{:?}", good.checks);
    good.result().unwrap();
    // Bound to the absence of the parameter, and to the value it has.
    assert!(report(|read| param(read).hash = Some([0; 32])).ok);
    assert!(
        report(|read| {
            param(read).hash = Some([4; 32]);
            read.current = Ok(Some([4; 32]));
        })
        .ok
    );
}

#[test]
fn both_forms_of_the_report_are_complete() {
    let report = report(|read| account(read).balance = 1);
    let json: serde_json::Value = serde_json::from_str(&report.render(true).unwrap()).unwrap();
    assert_eq!(json["ok"], false);
    assert_eq!(json["param_id"], 46);
    assert_eq!(json["block_seqno"], 7);
    assert_eq!(json["registry_salt"], 0);
    let address = registry_address(0).unwrap().to_string();
    assert_eq!(json["registry_address"], address);
    let not_checked = json["not_checked"].as_str().unwrap();
    assert!(not_checked.contains("show-registry") && not_checked.contains("never a public one"));
    assert_eq!(json["checks"].as_array().unwrap().len(), report.checks.len());
    let table = report.render(false).unwrap();
    assert!(table.contains(&address) && table.contains("show-registry"));
    for check in &report.checks {
        assert!(table.contains(check.name) && table.contains(&check.detail));
    }
}

#[test]
fn another_content_than_the_hash_fails() {
    let report = judge([9; 32], NETWORK, &good()).unwrap();
    let failed: Vec<_> = report.checks.iter().filter(|check| !check.ok).collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].name, "proposal");
    assert!(failed[0].detail.contains("another hash"));
}

const OF_THE_PROPOSAL: [&str; 7] =
    ["proposal", "not_expired", "parameter", "not_critical", "value", "address", "replaced_value"];

#[test]
fn a_proposal_that_is_absent_or_unreadable_fails() {
    fails(&OF_THE_PROPOSAL, "holds no such proposal", |read| read.proposal = Ok(None));
    fails(&OF_THE_PROPOSAL, "query not supported", |read| {
        read.proposal = Err(anyhow!("query not supported"));
    });
}

#[test]
fn an_expired_proposal_fails() {
    fails(&["not_expired"], "expired", |read| offer(read).expires = NOW as u32);
    // The clock of this machine is behind.
    fails(&["not_expired"], "expired", |read| {
        offer(read).expires = NOW as u32 + 1;
        read.block_time = Ok(NOW + 1);
    });
}

#[test]
fn an_old_or_unknown_block_fails() {
    assert!(report(|read| read.block_time = Ok(NOW - OLDEST_BLOCK)).ok);
    fails(&["block"], "may be behind", |read| read.block_time = Ok(NOW - OLDEST_BLOCK - 1));
    fails(&["block", "not_expired"], "no header", |read| {
        read.block_time = Err(anyhow!("no header"));
    });
}

#[test]
fn another_parameter_is_refused() {
    for id in [45, 47, -46] {
        fails(&["parameter", "value", "address"], "checks only parameter 46", |read| {
            param(read).id = id;
        });
    }
}

#[test]
fn a_critical_proposal_fails() {
    fails(&["not_critical"], "critical", |read| offer(read).is_critical = true);
}

#[test]
fn a_value_of_another_form_fails() {
    let mut long = known();
    long.push(0);
    let with_reference = cell(|b| {
        b.append_u8(1).unwrap().append_raw(&known(), 256).unwrap();
        b.checked_append_reference(Cell::default()).unwrap();
    });
    // The bare address, without the first byte, is what a hand-made value is likely to be.
    let bare = cell(|b| {
        b.append_raw(&known(), 256).unwrap();
    });
    for bad in [value(2, &known()), value(1, &long), value(1, &[1; 31]), with_reference, bare] {
        fails(&["value", "address"], "ConfigParam 46", |read| param(read).cell = Some(bad));
    }
    fails(&["value", "address"], "removes the parameter", |read| param(read).cell = None);
}

#[test]
fn another_address_fails() {
    let other = registry_address(1).unwrap().address().get_bytestring(0);
    fails(&["address"], "not a registry that this release computes", |read| {
        param(read).cell = Some(value(1, &other));
    });
    fails(&["address"], "zero address", |read| param(read).cell = Some(value(1, &[0; 32])));
}

#[test]
fn an_account_that_is_not_the_registry_fails() {
    for state in [AccountState::Uninitialized, AccountState::Frozen] {
        fails(&["account_active"], "deployed first", |read| account(read).state = state);
    }
    fails(&["account_code"], "not that of the validator registry", |read| {
        account(read).code_hash = Ok([1; 32]);
    });
    fails(&["account_code"], "no code", |read| account(read).code_hash = Err(anyhow!("no code")));
    fails(&["account_data"], "salt 1", |read| account(read).data = Ok(table(2, 1)));
    for data in [table(1, 0), Cell::default()] {
        fails(&["account_data"], "", |read| account(read).data = Ok(data));
    }
    fails(&["account_data"], "no data", |read| account(read).data = Err(anyhow!("no data")));
    fails(&["balance"], "less than 50 TOS", |read| account(read).balance = LEAST_BALANCE - 1);
    fails(&["account_active", "account_code", "account_data", "balance"], "timed out", |read| {
        read.account = Err(anyhow!("timed out"));
    });
}

#[test]
fn another_network_fails() {
    fails(&["global_id"], "network 5, not -239", |read| read.global_id = Ok(5));
    fails(&["global_id"], "absent", |read| read.global_id = Err(anyhow!("absent")));
}

#[test]
fn a_proposal_bound_to_another_value_fails() {
    fails(&["replaced_value"], "without any effect", |read| param(read).hash = Some([4; 32]));
    fails(&["replaced_value"], "without any effect", |read| {
        param(read).hash = Some([0; 32]);
        read.current = Ok(Some([4; 32]));
    });
    fails(&["replaced_value"], "timed out", |read| {
        param(read).hash = Some([4; 32]);
        read.current = Err(anyhow!("timed out"));
    });
}

const ROOT_HASH: [u8; 32] = [3; 32];
const FILE_HASH: [u8; 32] = [4; 32];

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn boc(cell: &Cell) -> String {
    b64(&write_boc(cell).unwrap())
}

/// What the endpoint answers to a request, and the requests it has seen.
type Requests = Arc<Mutex<Vec<serde_json::Value>>>;

fn answer(request: &serde_json::Value, file_hash: &[u8]) -> serde_json::Value {
    let block = serde_json::json!({"@type": "tos.blockIdExt", "workchain": -1,
        "shard": i64::MIN.to_string(), "seqno": 7,
        "root_hash": b64(&ROOT_HASH), "file_hash": b64(file_hash)});
    let config = |value: &Cell| {
        serde_json::json!({"config": {"@type": "tvm.cell", "bytes": boc(value)},
        "block_id": block})
    };
    match (request["method"].as_str().unwrap(), request["params"]["config_id"].as_u64()) {
        // The head itself is always the same block.
        ("getMasterchainInfo", _) => {
            let mut last = block.clone();
            last["file_hash"] = b64(&FILE_HASH).into();
            serde_json::json!({"last": last})
        }
        ("getBlockHeader", _) => serde_json::json!({"id": block, "gen_utime": NOW - 2}),
        ("getConfigParam", Some(19)) => config(&cell(|b| {
            b.append_i32(NETWORK).unwrap();
        })),
        ("getConfigParam", Some(46)) => config(&value(1, &[8; 32])),
        ("getAddressInformation", _) => serde_json::json!({"@type": "raw.fullAccountState",
            "balance": "50000000000", "code": boc(&Cell::default()), "data": boc(&table(2, 0)),
            "last_transaction_id": {"@type": "internal.transactionId", "lt": "1",
                "hash": b64(&[0; 32])},
            "block_id": block, "sync_utime": NOW, "state": "active"}),
        other => panic!("unexpected request {other:?}"),
    }
}

/// A JSON-RPC endpoint whose answers, except for the head, name a block with `file_hash`.
async fn endpoint(file_hash: [u8; 32]) -> (DefaultChainProvider, Requests) {
    slow_endpoint(file_hash, Arc::default(), 0).await
}

/// The same; every answer takes `delay` seconds of `clock`.
async fn slow_endpoint(
    file_hash: [u8; 32],
    clock: Arc<AtomicU64>,
    delay: u64,
) -> (DefaultChainProvider, Requests) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (mut input, mut buffer) = (Vec::new(), [0; 4096]);
            let request: serde_json::Value = loop {
                let read = socket.read(&mut buffer).await.unwrap();
                input.extend_from_slice(&buffer[..read]);
                let body = input.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4);
                if let Some(Ok(request)) = body.map(|at| serde_json::from_slice(&input[at..])) {
                    break request;
                }
                assert!(read > 0, "an incomplete request");
            };
            let body = serde_json::json!({"jsonrpc": "2.0", "id": request["id"],
                "result": answer(&request, &file_hash)})
            .to_string();
            seen.lock().unwrap().push(request);
            clock.fetch_add(delay, Ordering::SeqCst);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n",
                body.len()
            );
            socket.write_all((head + &body).as_bytes()).await.unwrap();
        }
    });
    let rpc = ClientJsonRpc::connect_many(vec![(url, None)], None).unwrap();
    (DefaultChainProvider::new(Arc::new(rpc)), requests)
}

#[tokio::test]
async fn everything_is_read_at_one_block() {
    let (chain, requests) = endpoint(FILE_HASH).await;
    let mut asked = None;
    let read = read(
        &chain,
        || NOW,
        |block| {
            asked = Some(block);
            async { Ok(Some(proposal())) }
        },
    )
    .await
    .unwrap();
    let block = asked.unwrap();
    assert_eq!((block.seq_no, block.shard_id.workchain_id()), (7, -1));
    assert_eq!(block.root_hash.as_slice(), &ROOT_HASH);
    assert_eq!(block.file_hash.as_slice(), &FILE_HASH);

    assert_eq!(read.block_seqno, Some(7));
    assert_eq!(read.block_time.unwrap(), NOW - 2);
    assert_eq!(read.global_id.unwrap(), NETWORK);
    assert_eq!(&read.current.unwrap().unwrap(), value(1, &[8; 32]).repr_hash().as_array());
    let account = read.account.unwrap();
    assert!(account.state == AccountState::Active);
    assert_eq!(account.balance, LEAST_BALANCE);
    assert_eq!(&account.code_hash.unwrap(), Cell::default().repr_hash().as_array());
    assert_eq!(account.data.unwrap(), table(2, 0));

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    let registry = registry_address(0).unwrap().to_string();
    for request in requests.iter().filter(|request| request["method"] != "getMasterchainInfo") {
        assert_eq!(request["params"]["seqno"], 7, "{request}");
    }
    assert!(requests.iter().any(|request| request["params"]["address"] == registry));
}

#[tokio::test]
async fn an_answer_from_another_block_is_not_used() {
    let (chain, _) = endpoint([5; 32]).await;
    let read = read(&chain, || NOW, |_| async { Ok(Some(proposal())) }).await.unwrap();
    assert!(read.block_time.is_err() && read.global_id.is_err());
    assert!(read.current.is_err() && read.account.is_err());
}

/// Both limits hold when the last read begins and are over when it ends.
#[tokio::test]
async fn what_runs_out_during_the_reads_fails() {
    let failed = async |delay: u64, expires: u64| {
        let clock = Arc::new(AtomicU64::new(NOW));
        let (chain, requests) = slow_endpoint(FILE_HASH, clock.clone(), delay).await;
        let mut offer = proposal();
        offer.expires = expires as u32;
        let read = read(&chain, || clock.load(Ordering::SeqCst), |_| async { Ok(Some(offer)) });
        let read = read.await.unwrap();
        assert_eq!(requests.lock().unwrap().len(), 5);
        let report = judge(content_hash(&read), NETWORK, &read).unwrap();
        ["block", "not_expired"]
            .map(|name| !report.checks.iter().find(|check| check.name == name).unwrap().ok)
    };
    // The block is from NOW - 2.
    assert_eq!(failed(119, NOW + 596).await, [false, false]);
    assert_eq!(failed(119, NOW + 595).await, [false, true]);
    assert_eq!(failed(120, NOW + 1000).await, [true, false]);
}

#[test]
fn the_network_has_to_be_named() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        check: VoteOfferCheckCmd,
    }
    assert!(Line::try_parse_from(["check", "--hash", "00"]).is_err());
    let line = Line::try_parse_from(["check", "--hash", "00", "--global-id", "-239"]).unwrap();
    assert_eq!(line.check.global_id, NETWORK);
}
