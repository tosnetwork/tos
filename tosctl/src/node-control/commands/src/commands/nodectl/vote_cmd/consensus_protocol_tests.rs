use super::*;
use base64::Engine;
use chain_block::{
    BuilderData, ConfigParam0, ConfigParam9, ConfigParam10, ConfigProposalSetup, ConfigVotingSetup,
    IBitstring, Serializable, SimplexConfig, SimplexConfigEncoding,
};
use clap::{Args, Command, FromArgMatches};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn value(version: u8) -> chain_block::Cell {
    let mut dictionary = chain_block::HashmapE::with_bit_len(8);
    dictionary
        .set(
            chain_block::SliceData::from_raw(vec![255], 8),
            &chain_block::SliceData::load_builder(123u32.write_to_new_cell().unwrap()).unwrap(),
        )
        .unwrap();
    let mc = SimplexConfig {
        protocol_version: version,
        encoding: SimplexConfigEncoding::V2(Some(dictionary)),
        ..Default::default()
    }
    .serialize()
    .unwrap();
    // The input is independent of the codec under test, including its tag.
    let mut shard = BuilderData::new();
    shard.append_u8(0x21).unwrap();
    shard.append_u8(0).unwrap();
    for field in [2400, 4, 1000, 250] {
        shard.append_u32(field).unwrap();
    }
    let mut all = BuilderData::new();
    all.append_u8(0x10).unwrap();
    all.append_bit_one().unwrap();
    all.checked_append_reference(mc).unwrap();
    all.append_bit_one().unwrap();
    all.checked_append_reference(shard.into_cell().unwrap()).unwrap();
    all.into_cell().unwrap()
}

fn slot_value(legacy: bool, slots: u32) -> chain_block::Cell {
    let mut child = BuilderData::new();
    if legacy {
        child.append_u8(0x21).unwrap();
        child.append_u8(0).unwrap();
        for value in [2400, slots, 1000, 250] {
            child.append_u32(value).unwrap();
        }
    } else {
        child.append_u8(0x22).unwrap();
        child.append_u8(4).unwrap();
        child.append_u32(slots).unwrap();
        child.append_bit_zero().unwrap();
    }
    let mut outer = BuilderData::new();
    outer.append_u8(0x10).unwrap();
    outer.append_bit_one().unwrap();
    outer.checked_append_reference(child.into_cell().unwrap()).unwrap();
    outer.append_bit_zero().unwrap();
    outer.into_cell().unwrap()
}

fn command(cell: &chain_block::Cell, flags: &[&str]) -> VoteOfferCreateCmd {
    let boc =
        base64::engine::general_purpose::STANDARD.encode(chain_block::write_boc(cell).unwrap());
    let mut args = vec!["create", "--param", "30", "--value-boc", &boc, "--query-id", "1"];
    args.extend_from_slice(flags);
    let matches = VoteOfferCreateCmd::augment_args(Command::new("create"))
        .try_get_matches_from(args)
        .unwrap();
    VoteOfferCreateCmd::from_arg_matches(&matches).unwrap()
}

fn setup() -> ConfigProposalSetup {
    ConfigProposalSetup {
        min_tot_rounds: 2,
        max_tot_rounds: 6,
        min_wins: 2,
        max_losses: 2,
        min_store_sec: 1_000_000,
        max_store_sec: 10_000_000,
        bit_price: 1,
        cell_price: 500,
    }
}

fn config_response(cell: &chain_block::Cell) -> serde_json::Value {
    serde_json::json!({"@type":"configInfo", "config":{"@type":"tvm.cell",
        "bytes":base64::engine::general_purpose::STANDARD.encode(chain_block::write_boc(cell).unwrap())}})
}

async fn request(socket: &mut tokio::net::TcpStream) -> Option<serde_json::Value> {
    let mut bytes = Vec::new();
    loop {
        let mut buffer = [0; 4096];
        let length = socket.read(&mut buffer).await.ok()?;
        if length == 0 || bytes.len() + length > 65536 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..length]);
        let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&bytes[..end]);
        let length = headers.lines().find_map(|line| {
            line.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse::<usize>().ok()
        })?;
        if bytes.len() >= end + 4 + length {
            return serde_json::from_slice(&bytes[end + 4..end + 4 + length]).ok();
        }
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
    calls: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl Fixture {
    async fn new(current: chain_block::Cell, cmd: &VoteOfferCreateCmd, fail_read: bool) -> Self {
        Self::sequence(vec![current], cmd, fail_read).await
    }

    async fn sequence(
        currents: Vec<chain_block::Cell>,
        cmd: &VoteOfferCreateCmd,
        fail_read: bool,
    ) -> Self {
        Self::optional_sequence(currents.into_iter().map(Some).collect(), cmd, fail_read).await
    }

    async fn optional_sequence(
        currents: Vec<Option<chain_block::Cell>>,
        cmd: &VoteOfferCreateCmd,
        fail_read: bool,
    ) -> Self {
        let current = currents[0].clone();
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let mut mandatory = ConfigParam9::new();
        mandatory.mandatory_params.set(&0, &()).unwrap();
        let mut critical = ConfigParam10::new();
        critical.critical_params.set(&8, &()).unwrap();
        let hash = if cmd.bind_current {
            Some(current.as_ref().map(|cell| *cell.repr_hash().as_slice()).unwrap_or([0; 32]))
        } else {
            None
        };
        let prepared = prepare_proposal(
            ProposalRequest {
                param_id: 30,
                value: cmd.new_value().unwrap(),
                if_hash_equal: hash,
                critical: false,
                ttl_secs: cmd.expires_in,
                query_id: 1,
                margin: cmd.margin_nanotos,
            },
            &ParameterRules { critical: false, mandatory: false, setup: setup() },
        )
        .unwrap();
        let configs = std::collections::BTreeMap::from([
            (0, ConfigParam0 { config_addr: [0x55; 32].into() }.serialize().unwrap()),
            (1, chain_block::ConfigParam1 { elector_addr: [0x56; 32].into() }.serialize().unwrap()),
            (9, mandatory.serialize().unwrap()),
            (10, critical.serialize().unwrap()),
            (11, ConfigVotingSetup::new(&setup(), &setup()).unwrap().serialize().unwrap()),
        ]);
        let server = tokio::spawn(async move {
            let mut current_reads = 0;
            while let Ok((mut socket, _)) = listener.accept().await {
                let Ok(Some(query)) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), request(&mut socket))
                        .await
                else {
                    continue;
                };
                recorded.lock().unwrap().push(query.clone());
                let result = match query["method"].as_str() {
                    Some("getConfigParam") => {
                        let id = query["params"]["config_id"].as_u64().unwrap();
                        let current = &currents[current_reads.min(currents.len() - 1)];
                        if id == 30 && (fail_read || current.is_none()) {
                            let (code, reason) = if fail_read {
                                (-32603, "INTERNAL_ERROR")
                            } else {
                                (-32004, "CONFIG_PARAM_ABSENT")
                            };
                            let body = serde_json::json!({"jsonrpc":"2.0","id":query["id"],
                                "error":{"code":code,"message":"current value unavailable",
                                "data":{"schema_version":1,"reason":reason,"retryable":false}}});
                            let body = body.to_string();
                            let response = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            socket.write_all(response.as_bytes()).await.unwrap();
                            continue;
                        }
                        if id == 30 {
                            let cell = current.as_ref().unwrap();
                            current_reads += 1;
                            config_response(cell)
                        } else {
                            config_response(configs.get(&id).unwrap())
                        }
                    }
                    Some("runGetMethodStd") => {
                        assert_eq!(query["params"]["method"], "proposal_storage_price");
                        serde_json::json!({"gas_used":0,"exit_code":0,"stack":[
                            {"@type":"tvm.stackEntryNumber","number":{"@type":"tvm.numberDecimal","number":prepared.price.to_string()}}
                        ],"last_transaction_id":null,"block_id":null})
                    }
                    _ => panic!("unexpected RPC: {query}"),
                };
                let body = serde_json::json!({"jsonrpc":"2.0","id":query["id"],"result":result})
                    .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("config.json"), serde_json::to_vec(
            &serde_json::json!({"nodes":{},"http":{},"chain_rpc":{"urls":[format!("http://{address}")],"api_key":null}})
        ).unwrap()).unwrap();
        Self { directory, server, calls }
    }

    fn path(&self) -> String {
        self.directory.path().join("config.json").to_str().unwrap().to_owned()
    }
    fn reads(&self, id: u32) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|query| {
                query["method"] == "getConfigParam" && query["params"]["config_id"] == id
            })
            .count()
    }
    fn quotes(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|query| query["method"] == "runGetMethodStd")
            .count()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[tokio::test]
async fn protocol_command_round_trip_with_legacy_shard_and_rollout_flag() {
    let current = value(2);
    let proposed = value(3);
    assert_eq!(
        current.reference(1).unwrap().repr_hash(),
        proposed.reference(1).unwrap().repr_hash()
    );
    for skip in [false, true] {
        for acknowledged in [false, true] {
            let mut flags = Vec::new();
            if skip {
                flags.push("--skip-value-check");
            }
            if acknowledged {
                flags.push("--assume-all-validators-upgraded");
            }
            let cmd = command(&proposed, &flags);
            let fixture = Fixture::new(current.clone(), &cmd, false).await;
            let result = cmd.run(&fixture.path()).await;
            assert_eq!(
                fixture.reads(30),
                1,
                "rollout read must not depend on --bind-current: {result:?}"
            );
            if acknowledged {
                result.unwrap();
                assert_eq!(fixture.quotes(), 1);
            } else {
                let error = format!("{:#}", result.unwrap_err());
                assert!(error.contains("--assume-all-validators-upgraded"), "{error}");
                assert_eq!(fixture.quotes(), 0);
            }
        }
    }
}

#[tokio::test]
async fn protocol_command_lowering_and_binding_preserve_the_old_behavior() {
    for bind in [false, true] {
        let flags = if bind { vec!["--bind-current"] } else { vec![] };
        let cmd = command(&value(2), &flags);
        let fixture = Fixture::new(value(3), &cmd, false).await;
        cmd.run(&fixture.path()).await.unwrap();
        assert_eq!(fixture.reads(30), 1);
        assert_eq!(fixture.quotes(), 1);
    }
}

#[tokio::test]
async fn protocol_command_binding_and_rollout_share_one_changing_read() {
    use chain_block::{Deserializable, SliceData, UInt256};
    for (first, second, third, acknowledged) in
        [(3, 2, 1, false), (2, 3, 0, false), (2, 3, 0, true)]
    {
        let cells = vec![value(first), value(second), value(third)];
        let expected = cells[0].repr_hash();
        let mut flags = vec!["--bind-current"];
        if acknowledged {
            flags.push("--assume-all-validators-upgraded");
        }
        let cmd = command(&value(3), &flags);
        let fixture = Fixture::sequence(cells, &cmd, false).await;
        let mut binding = None;
        let result = cmd
            .run_with_proposal_observer(&fixture.path(), |prepared| {
                let mut proposal =
                    SliceData::load_cell(prepared.body.reference(0).unwrap()).unwrap();
                assert_eq!(proposal.get_next_byte().unwrap(), 0xf3);
                assert_eq!(proposal.get_next_i32().unwrap(), 30);
                assert!(proposal.get_next_bit().unwrap());
                proposal.checked_drain_reference().unwrap();
                assert!(proposal.get_next_bit().unwrap());
                binding = Some(UInt256::construct_from(&mut proposal).unwrap());
            })
            .await;
        if first < 3 && !acknowledged {
            assert!(result.unwrap_err().to_string().contains("--assume-all-validators-upgraded"));
            assert!(binding.is_none());
        } else {
            result.unwrap();
            assert_eq!(
                binding,
                Some(expected),
                "binding differs from the value checked for rollout"
            );
        }
        assert_eq!(fixture.reads(30), 1);
    }
}

#[tokio::test]
async fn protocol_command_first_proposal_binds_confirmed_absence_to_zero() {
    use chain_block::{Deserializable, SliceData, UInt256};
    // A present empty configuration needs its actual hash, not the absence sentinel.
    for current in [None, Some(chain_block::NewConsensusConfigAll::default().serialize().unwrap())]
    {
        let expected = current.as_ref().map(|cell| cell.repr_hash()).unwrap_or_default();
        for acknowledged in [true, false] {
            let mut flags = vec!["--bind-current"];
            if acknowledged {
                flags.push("--assume-all-validators-upgraded");
            }
            let cmd = command(&value(3), &flags);
            let fixture = Fixture::optional_sequence(vec![current.clone()], &cmd, false).await;
            let mut binding = None;
            let result = cmd
                .run_with_proposal_observer(&fixture.path(), |prepared| {
                    let mut proposal =
                        SliceData::load_cell(prepared.body.reference(0).unwrap()).unwrap();
                    assert_eq!(proposal.get_next_byte().unwrap(), 0xf3);
                    assert_eq!(proposal.get_next_i32().unwrap(), 30);
                    assert!(proposal.get_next_bit().unwrap());
                    proposal.checked_drain_reference().unwrap();
                    assert!(proposal.get_next_bit().unwrap());
                    binding = Some(UInt256::construct_from(&mut proposal).unwrap());
                })
                .await;
            assert_eq!(fixture.reads(30), 1);
            if acknowledged {
                result.expect("confirmed absence must allow the first proposal");
                assert_eq!(binding.as_ref(), Some(&expected));
                assert_eq!(fixture.quotes(), 1);
            } else {
                assert!(
                    result.unwrap_err().to_string().contains("--assume-all-validators-upgraded")
                );
                assert!(binding.is_none());
                assert_eq!(fixture.quotes(), 0);
            }
        }
    }
}

#[tokio::test]
async fn protocol_command_refuses_failed_or_undecodable_current_reads() {
    for bind in [false, true] {
        for fail_read in [true, false] {
            let current =
                if fail_read { value(2) } else { BuilderData::new().into_cell().unwrap() };
            let mut flags = vec!["--assume-all-validators-upgraded", "--skip-value-check"];
            if bind {
                flags.push("--bind-current");
            }
            let cmd = command(&value(3), &flags);
            let fixture = Fixture::new(current, &cmd, fail_read).await;
            let error = format!("{:#}", cmd.run(&fixture.path()).await.unwrap_err());
            assert!(error.contains("current ConfigParam 30"), "{error}");
            assert_eq!(fixture.reads(30), 1);
            assert_eq!(fixture.quotes(), 0);
        }
    }
}

async fn refuse_present_unknown_or_partial_current_entries(bind: bool) {
    for shard in [false, true] {
        for damage in ["unknown", "bits", "reference"] {
            let mut child = if damage == "unknown" {
                let mut builder = BuilderData::new();
                builder.append_u8(0x23).unwrap();
                builder
            } else {
                chain_block::SliceData::load_cell(SimplexConfig::default().serialize().unwrap())
                    .unwrap()
                    .as_builder()
                    .unwrap()
            };
            if damage == "bits" {
                child.append_bit_one().unwrap();
            } else if damage == "reference" {
                child.checked_append_reference(chain_block::Cell::default()).unwrap();
            }
            let mut outer = BuilderData::new();
            outer.append_u8(0x10).unwrap();
            outer.append_bit_bool(!shard).unwrap();
            outer.append_bit_bool(shard).unwrap();
            outer.checked_append_reference(child.into_cell().unwrap()).unwrap();
            let current = outer.into_cell().unwrap();
            let mut flags = vec!["--assume-all-validators-upgraded", "--skip-value-check"];
            if bind {
                flags.push("--bind-current");
            }
            let cmd = command(&value(3), &flags);
            let fixture = Fixture::new(current, &cmd, false).await;
            let error = format!(
                "{:#}",
                cmd.run(&fixture.path()).await.expect_err("present malformed entry accepted")
            );
            assert!(error.contains("current ConfigParam 30"), "{bind}/{shard}/{damage}: {error}");
            assert_eq!(fixture.reads(30), 1);
            assert_eq!(fixture.quotes(), 0);
        }
    }
}

#[tokio::test]
async fn protocol_command_refuses_present_unknown_or_partial_current_entries_unbound() {
    refuse_present_unknown_or_partial_current_entries(false).await;
}

#[tokio::test]
async fn protocol_command_refuses_present_unknown_or_partial_current_entries_bound() {
    refuse_present_unknown_or_partial_current_entries(true).await;
}

#[tokio::test]
async fn protocol_command_refuses_zero_slots_for_both_constructors() {
    for legacy in [false, true] {
        for slots in [0, 1] {
            for skip in [false, true] {
                let mut flags = vec!["--assume-all-validators-upgraded"];
                if skip {
                    flags.push("--skip-value-check");
                }
                let cmd = command(&slot_value(legacy, slots), &flags);
                let fixture = Fixture::new(value(2), &cmd, false).await;
                let result = cmd.run(&fixture.path()).await;
                if slots == 0 {
                    let error = format!("{:#}", result.expect_err("zero slots accepted"));
                    assert!(error.contains("slots_per_leader_window"), "{error}");
                    assert_eq!(fixture.quotes(), 0);
                } else {
                    result.unwrap();
                    assert_eq!(fixture.quotes(), 1);
                }
            }
        }
    }
}
