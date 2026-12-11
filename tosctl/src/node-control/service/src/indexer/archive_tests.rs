use super::*;
use crate::indexer::archive_replay::{
    NotArchived, routine_unavailability, seal_checkpoints, stage,
};
use chain_block::{
    AccountStatus, BlkPrevInfo, Block, BlockExtra, BlockInfo, ExtBlkRef, McBlockExtra,
    Serializable, ShardAccountBlocks, ShardIdent, Transaction,
};
use chain_rpc_client::v2::data_models::{BlockTransactionExt, GetBlockTransactionsExtRes};
use rusqlite::Connection;
use std::path::PathBuf;

struct Fixture {
    _dir: tempfile::TempDir,
    archive: PathBuf,
    provider: Arc<ScriptedBlocksProvider>,
    end: BlockFullId,
}

fn append(
    db: &Connection,
    provider: &ScriptedBlocksProvider,
    previous: &mut ExtBlkRef,
    wc: i32,
    head: Option<&ExtBlkRef>,
    idle_shards: i32,
) -> anyhow::Result<BlockFullId> {
    let seqno = previous.seq_no + 1;
    let shard = ShardIdent::with_workchain_id(wc)?;
    let mut info = BlockInfo::default();
    info.set_shard(shard);
    info.set_seq_no(seqno)?;
    info.set_gen_utime(EXACT_TIME_BASE + seqno);
    info.set_prev_stuff(false, &BlkPrevInfo::Block { prev: previous.clone() })?;
    let mut extra = BlockExtra::default();
    let mut txs = Vec::new();
    if let Some(head) = head {
        let mut custom = McBlockExtra::default();
        let shards = custom.shards_mut();
        shards.add_workchain(0, 0, head.root_hash.clone(), head.file_hash.clone())?;
        shards.update_shard(&ShardIdent::with_workchain_id(0)?, |mut descr| {
            descr.seq_no = head.seq_no;
            Ok(descr)
        })?;
        for wc in 1..=idle_shards {
            shards.add_workchain(wc, 0, UInt256::ZERO, UInt256::ZERO)?;
        }
        extra.write_custom(&custom)?;
    } else if seqno % 3 == 0 {
        let mut accounts = ShardAccountBlocks::default();
        let mut tx =
            Transaction::with_address_and_status([0xab; 32].into(), AccountStatus::AccStateActive);
        tx.set_logical_time(u64::from(seqno) * 100);
        tx.set_now(EXACT_TIME_BASE + seqno);
        tx.total_fees_mut().coins = 543_u64.into();
        tx.set_in_msg_cell(chain_block::Message::default().serialize()?);
        accounts.add_transaction(&tx)?;
        extra.write_account_blocks(&accounts)?;
        txs.push(BlockTransactionExt {
            r#type: None,
            data: String::new(),
            account: "AB".repeat(32),
            lt: u64::from(seqno) * 100,
            utime: EXACT_TIME_BASE + seqno,
            fee: "543".to_owned(),
            hash: tx.serialize()?.repr_hash().as_base64(false),
            in_msg_hash: chain_block::Message::default().serialize()?.repr_hash().as_base64(false),
        });
    }
    let block = Block::with_params(0, info, Default::default(), Default::default(), extra)?;
    let data = block.write_to_bytes()?;
    let root_hash = block.serialize()?.repr_hash();
    let file_hash = UInt256::calc_file_hash(&data);
    db.execute(
        "INSERT INTO archive_blocks VALUES (?1,?2)",
        rusqlite::params![file_hash.as_slice(), data],
    )?;
    let id = BlockFullId {
        workchain: wc,
        shard: i64::MIN,
        seqno,
        root_hash: root_hash.as_hex_string(),
        file_hash: file_hash.as_hex_string(),
    };
    provider.set_on(wc, i64::MIN, seqno, &id.root_hash);
    let key = (wc, i64::MIN, seqno);
    provider.by_seqno.lock().unwrap().get_mut(&key).unwrap().id = Some(rpc_block_id(&id)?);
    provider.archive_pages.lock().unwrap().insert(
        key,
        GetBlockTransactionsExtRes {
            r#type: None,
            id: Some(rpc_block_id(&id)?),
            req_count: Some(256),
            incomplete: false,
            transactions: txs,
        },
    );
    *previous = ExtBlkRef { seq_no: seqno, root_hash, file_hash, end_lt: 0 };
    Ok(id)
}

impl Fixture {
    fn new(n: u32) -> anyhow::Result<Self> {
        Self::with_idle_shards(n, 0)
    }
    fn with_idle_shards(n: u32, idle_shards: i32) -> anyhow::Result<Self> {
        let dir = tempfile::tempdir()?;
        let archive = dir.path().join("archive.db");
        let db = Connection::open(&archive)?;
        db.execute_batch("CREATE TABLE archive_blocks(file_hash BLOB PRIMARY KEY,boc BLOB NOT NULL) WITHOUT ROWID; BEGIN")?;
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let mut mc = ExtBlkRef::default();
        let mut base = ExtBlkRef::default();
        let mut end = None;
        for height in 1..=n {
            for _ in 0..2 {
                let shard = append(&db, &provider, &mut base, 0, None, 0)?;
                if shard.seqno > 1 {
                    provider.set_parents(
                        (0, i64::MIN, shard.seqno),
                        vec![(0, i64::MIN, shard.seqno - 1)],
                    );
                }
            }
            end = Some(append(&db, &provider, &mut mc, -1, Some(&base), idle_shards)?);
            provider.set_shards_at(height, &[(0, i64::MIN, base.seq_no)]);
        }
        provider.set_masterchain_info(n, i64::MIN);
        let init = BlockIdExt {
            r#type: "tos.blockIdExt".to_owned(),
            workchain: -1,
            shard: i64::MIN,
            seqno: 0,
            root_hash: vec![0; 32],
            file_hash: vec![0; 32],
        };
        provider.masterchain_info.lock().unwrap().as_mut().unwrap().init = Some(init);
        db.execute_batch("COMMIT")?;
        Ok(Self { _dir: dir, archive, provider, end: end.unwrap() })
    }
    fn index(&self, name: &str) -> anyhow::Result<IndexerStore> {
        IndexerStore::open(&self._dir.path().join(name))
    }
    fn fast(&self) -> ScanLimits {
        ScanLimits::from_config(&IndexerScanConfig {
            archive_db: Some(self.archive.clone()),
            ..Default::default()
        })
    }
}

fn result_rows(
    store: &IndexerStore,
) -> anyhow::Result<(Vec<ExplorerBlockRecord>, Vec<ExplorerTransactionRecord>)> {
    let (mut blocks, _) = store.list_explorer_blocks(0, 10000)?;
    let (mut txs, _) = store.list_explorer_transactions(None, 0, 10000)?;
    for b in &mut blocks {
        b.indexed_at = 0;
    }
    for tx in &mut txs {
        tx.indexed_at = 0;
    }
    Ok((blocks, txs))
}

#[tokio::test]
async fn archive_window_matches_rpc_rows_and_restarts_at_its_published_frontier()
-> anyhow::Result<()> {
    compare_replay(6, Duration::ZERO).await
}

async fn compare_replay(n: u32, delay: Duration) -> anyhow::Result<()> {
    let f = Fixture::new(n)?;
    f.provider.set_delay(delay);
    let slow = f.index("rpc")?;
    let fast = f.index("replay")?;
    let pool_address = format!("0:{}", "ab".repeat(32));
    let snapshots = canonical_scan_tests::FakeChain::new();
    for height in 1..=n {
        let id = f.provider.by_seqno.lock().unwrap()[&(-1, i64::MIN, height)].id.clone().unwrap();
        snapshots.add_master_with_id(id, &[]);
        snapshots.with(|s| {
            s.pools.entry(pool_address.clone()).or_default().insert(
                height,
                canonical_scan_tests::PoolFixture {
                    state: 0,
                    nominators: vec![([0x13; 32], 1000 + u64::from(height), 0)],
                },
            )
        });
    }
    for store in [&fast, &slow] {
        store.upsert(&IndexedRecord {
            address: pool_address.clone(),
            kind: NOMINATOR_POOL_KIND.to_owned(),
            creator: None,
            counterparty: None,
            status: None,
            deadline: None,
            last_seqno: 0,
            updated_at: 0,
            dto_json: "{}".to_owned(),
        })?;
    }
    let provider: Arc<dyn ChainProvider> = f.provider.clone();
    let now = std::time::Instant::now();
    scan_new_blocks(
        &provider,
        snapshots.as_ref(),
        &slow,
        &known_code_hashes_for_test(),
        &ProbeBudget::new(),
        &ScanLimits::production(),
    )
    .await?;
    let old = now.elapsed();
    let calls = f.provider.calls_made();
    let slow_reads = snapshots.with(|s| std::mem::take(&mut s.pinned_reads));
    let now = std::time::Instant::now();
    scan_new_blocks(
        &provider,
        snapshots.as_ref(),
        &fast,
        &known_code_hashes_for_test(),
        &ProbeBudget::new(),
        &f.fast(),
    )
    .await?;
    let new = now.elapsed();
    assert!(!slow_reads.is_empty());
    assert_eq!(slow_reads, snapshots.with(|s| s.pinned_reads.clone()));
    let nominator = format!("0:{}", "13".repeat(32));
    let fast_ledger = fast.nominator_ledger_entries(&nominator)?;
    let slow_ledger = slow.nominator_ledger_entries(&nominator)?;
    assert_eq!(fast_ledger.len(), 1);
    assert_eq!(fast_ledger[0].last_mc_root_hash, slow_ledger[0].last_mc_root_hash);
    assert_eq!(fast_ledger[0].last_amount, slow_ledger[0].last_amount);
    assert_eq!(fast_ledger[0].deposited_total, slow_ledger[0].deposited_total);
    assert_eq!(
        f.provider.calls_made() - calls,
        2,
        "only the initial and final range anchors need old-block page reads"
    );
    assert_eq!(fast.canonical_state()?, slow.canonical_state()?);
    assert_eq!(fast.canonical_shard_frontier()?, slow.canonical_shard_frontier()?);
    let got = result_rows(&fast)?;
    assert_eq!(got.0.len(), 3 * n as usize);
    assert_eq!(got.1.len(), (2 * n / 3) as usize);
    assert_eq!(got.1[0].fee.as_deref(), Some("543"));
    assert_eq!(got, result_rows(&slow)?);
    assert_eq!(fast.address_refresh_queue(1024)?, slow.address_refresh_queue(1024)?);
    let resumed = f.index("replay")?;
    scan_with(&f.provider, &resumed, &f.fast()).await;
    assert_eq!(resumed.canonical_state()?, Some(checkpoint_of(&f.end)));
    eprintln!(
        "archive comparison: {n} master heights, {} shard blocks, {} transactions, RPC {old:?}, archive {new:?}, identity-page calls {calls} vs 2",
        2 * n,
        got.1.len()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "on-disk comparison with 270 ms simulated node reads"]
async fn archive_replay_benchmark() -> anyhow::Result<()> {
    compare_replay(32, Duration::from_millis(270)).await
}

#[tokio::test]
async fn changed_archive_anchor_never_publishes_rows() -> anyhow::Result<()> {
    let f = Fixture::new(4)?;
    let index = f.index("index")?;
    f.provider.swap_before_read((-1, i64::MIN, 4), 2, &"ac".repeat(32));
    let provider: Arc<dyn ChainProvider> = f.provider.clone();
    let err = scan_new_blocks(
        &provider,
        &no_pool_snapshots(),
        &index,
        &known_code_hashes_for_test(),
        &ProbeBudget::new(),
        &f.fast(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("anchor changed before publication"), "{err}");
    assert!(index.canonical_state()?.is_none());
    assert!(index.pending_batch()?.is_none());
    assert_eq!(index.explorer_stats()?.transactions, 0);
    Ok(())
}

#[tokio::test]
async fn sealed_range_recovers_after_node_pruning() -> anyhow::Result<()> {
    let f = Fixture::new(33)?;
    let index = f.index("index")?;
    let seals = f._dir.path().join("checkpoints");
    seal_checkpoints(&f.archive, &seals, 0, f.end.clone())?;
    let limits = ScanLimits { archive_checkpoints: Some(seals), ..f.fast() };
    f.provider.by_seqno.lock().unwrap().retain(|(wc, _, n), _| *wc != -1 || *n == 33);
    scan_with(&f.provider, &index, &limits).await;
    assert_eq!(index.published_mc_seqno()?, 32);
    let reopened = f.index("index")?;
    scan_with(&f.provider, &reopened, &limits).await;
    assert_eq!(reopened.canonical_state()?, Some(checkpoint_of(&f.end)));
    Ok(())
}

#[test]
fn unavailable_shard_rolls_back_all_hidden_heights() -> anyhow::Result<()> {
    let f = Fixture::new(4)?;
    let store = f.index("index")?;
    let path = store.database_path()?.unwrap();
    let other_zerostate = BlockFullId { seqno: 0, ..f.end.clone() };
    let wrong_chain = stage(&f.archive, &path, 0, &f.end, Some(&other_zerostate))
        .err()
        .expect("a seal for a different chain must be rejected");
    assert!(wrong_chain.to_string().contains("different zerostate"), "{wrong_chain}");
    let pending_anchor =
        MasterchainCheckpoint { seqno: 1, root_hash: "aa".repeat(32), file_hash: "bb".repeat(32) };
    store.begin_batch(&pending_anchor)?;
    let previous = store.pending_batch()?;
    let staged = stage(&f.archive, &path, 0, &f.end, None)?;
    assert_eq!(store.published_mc_seqno()?, 0);
    drop(staged);
    let id = f.provider.by_seqno.lock().unwrap()[&(0, i64::MIN, 7)].id.clone().unwrap();
    Connection::open(&f.archive)?
        .execute("DELETE FROM archive_blocks WHERE file_hash=?1", [id.file_hash])?;
    let err = stage(&f.archive, &path, 0, &f.end, None)
        .err()
        .expect("missing intermediate shard must fail");
    assert!(err.is::<NotArchived>(), "{err}");
    assert!(err.to_string().contains("missing archive block at 0:"), "{err}");
    assert_eq!(store.published_mc_seqno()?, 0);
    assert_eq!(store.pending_batch()?, previous);
    Ok(())
}

#[test]
fn seal_validates_retained_native_block_bytes_and_parent_links() -> anyhow::Result<()> {
    const Z11: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../test/pq-native/x02-config34-fixtures/z01-seq11-block.boc"
    ));
    const Z12: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../test/pq-native/x02-config34-fixtures/z01-seq12-block.boc"
    ));
    let dir = tempfile::tempdir()?;
    let archive = dir.path().join("blocks");
    let db = Connection::open(&archive)?;
    db.execute_batch(
        "CREATE TABLE archive_blocks(file_hash BLOB PRIMARY KEY,boc BLOB NOT NULL) WITHOUT ROWID",
    )?;
    for data in [Z11, Z12] {
        db.execute(
            "INSERT INTO archive_blocks VALUES (?1,?2)",
            rusqlite::params![UInt256::calc_file_hash(data).as_slice(), data],
        )?;
    }
    let end = BlockFullId {
        workchain: -1,
        shard: i64::MIN,
        seqno: 12,
        root_hash: read_single_root_boc(Z12)?.repr_hash().as_hex_string(),
        file_hash: UInt256::calc_file_hash(Z12).as_hex_string(),
    };
    let output = dir.path().join("checkpoints");
    seal_checkpoints(&archive, &output, 10, end.clone())?;
    let root: String = Connection::open(&output)?.query_row(
        "SELECT root FROM checkpoints WHERE height=11",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(root, "944f0e7095c7bacb5d4cbed23785baf9c4b30a606ed36e7b916f6865baff7c0c");
    db.execute(
        "UPDATE archive_blocks SET boc=?1 WHERE file_hash=?2",
        rusqlite::params![Z12, UInt256::calc_file_hash(Z11).as_slice()],
    )?;
    let err = seal_checkpoints(&archive, &dir.path().join("bad"), 10, end).unwrap_err();
    assert!(err.to_string().contains("file hash mismatch"), "{err}");
    Ok(())
}

#[tokio::test]
async fn a_dense_pruned_range_shrinks_and_keeps_unchanged_shards_within_budget()
-> anyhow::Result<()> {
    let f = Fixture::with_idle_shards(32, 70)?;
    let index = f.index("index")?;
    let seals = f._dir.path().join("seals");
    seal_checkpoints(&f.archive, &seals, 0, f.end.clone())?;
    f.provider.by_seqno.lock().unwrap().clear();
    let limits = ScanLimits { archive_checkpoints: Some(seals), ..f.fast() };
    scan_with(&f.provider, &index, &limits).await;
    assert_eq!(index.published_mc_seqno()?, 16);
    scan_with(&f.provider, &index, &limits).await;
    assert_eq!(index.published_mc_seqno()?, 32);
    Ok(())
}

#[test]
fn a_window_past_the_imported_tip_is_routine_and_a_bad_body_is_not() -> anyhow::Result<()> {
    let f = Fixture::new(4)?;
    let store = f.index("index")?;
    let path = store.database_path()?.unwrap();
    let anchor = f.provider.by_seqno.lock().unwrap()[&(-1, i64::MIN, f.end.seqno)].id.clone().unwrap();

    // An oversized body is corruption, never a block the importer has yet to reach.
    let db = Connection::open(&f.archive)?;
    db.execute(
        "UPDATE archive_blocks SET boc=zeroblob(?1) WHERE file_hash=?2",
        rusqlite::params![(8usize << 20) + 1, anchor.file_hash.clone()],
    )?;
    let oversized = stage(&f.archive, &path, 0, &f.end, None)
        .err()
        .expect("an oversized body must fail");
    assert!(!oversized.is::<NotArchived>(), "{oversized}");
    assert!(oversized.to_string().contains("oversized or empty archive block"), "{oversized}");
    assert!(!routine_unavailability(&oversized, f.end.seqno));

    // The newest block not imported yet: the window's own anchor is absent.
    db.execute("DELETE FROM archive_blocks WHERE file_hash=?1", [anchor.file_hash])?;
    let pending = stage(&f.archive, &path, 0, &f.end, None)
        .err()
        .expect("a window past the cache must fail");
    assert!(pending.is::<NotArchived>(), "{pending}");
    let tip = f.end.seqno;
    assert!(routine_unavailability(&pending, tip));
    assert!(routine_unavailability(&pending, tip + 128));
    assert!(!routine_unavailability(&pending, tip + 129));

    // A hole deeper in the window warns even when the window ends near the tip:
    // the anchor is 127 blocks from the tip, the missing parent 129.
    let restored = Fixture::new(4)?;
    let deeper = restored.provider.by_seqno.lock().unwrap()[&(-1, i64::MIN, 2)].id.clone().unwrap();
    Connection::open(&restored.archive)?
        .execute("DELETE FROM archive_blocks WHERE file_hash=?1", [deeper.file_hash])?;
    let index = restored.index("hole")?;
    let hole = stage(&restored.archive, &index.database_path()?.unwrap(), 0, &restored.end, None)
        .err()
        .expect("a hole inside the window must fail");
    assert!(hole.is::<NotArchived>(), "{hole}");
    assert!(hole.to_string().contains("missing archive block at -1:"), "{hole}");
    assert!(!routine_unavailability(&hole, restored.end.seqno + 127));
    assert_eq!(store.published_mc_seqno()?, 0);
    Ok(())
}
