//! Replay immutable block bodies under a masterchain anchor selected by the live node.
//! The archive supplies bytes, never the choice of canonical branch.
use contracts::ChainProvider;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use chain_block::{
    Block, Deserializable, HashmapAugType, MsgAddressInt, Transaction, UInt256,
    read_single_root_boc,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::indexer_task::{ScannedBlock, checkpoint_of, validate_parents};
use super::store::{
    AddressTouch, BlockFullId, ExplorerBlockRecord, ExplorerTransactionRecord, IndexerStore,
    ScannedTarget, ShardStep,
};

// A range that exceeds a local bound rolls back and uses the resumable RPC scanner.
const WINDOW: u32 = 32;
const MAX_BODY: usize = 8 << 20;
const MAX_WINDOW_BYTES: usize = 64 << 20;
const MAX_WORK: usize = 4096;
const MAX_TRANSACTIONS: usize = 32768;

fn window_end(published: u32, head: u32, budget: u32) -> Option<u32> {
    let count = head.saturating_sub(published).min(WINDOW).min(budget);
    (count > 0).then(|| published + count)
}

fn native_id(id: &chain_block::BlockIdExt) -> BlockFullId {
    BlockFullId {
        workchain: id.shard().workchain_id(),
        shard: id.shard().shard_prefix_with_tag() as i64,
        seqno: id.seq_no(),
        root_hash: id.root_hash().as_hex_string(),
        file_hash: id.file_hash().as_hex_string(),
    }
}

#[derive(Debug)]
struct RangeLimit;
impl std::fmt::Display for RangeLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("archive range exceeds replay budget")
    }
}
impl std::error::Error for RangeLimit {}

/// The block cache does not hold this block yet. Near the tip this is the
/// normal state: the cache importer polls the node's archive every 30 seconds,
/// so the newest blocks reach it after the live scanner has seen them.
/// `master` is the masterchain height that needed the block: the block itself
/// for a masterchain block, the height being applied for a shard block.
#[derive(Debug)]
pub(super) struct NotArchived {
    workchain: i32,
    shard: i64,
    seqno: u32,
    master: u32,
}
impl std::fmt::Display for NotArchived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "missing archive block at {}:{}:{}", self.workchain, self.shard, self.seqno)
    }
}
impl std::error::Error for NotArchived {}

/// How far behind the live tip a missing block is still expected. At about
/// two masterchain blocks a second, a 30-second import poll leaves the cache
/// some 60 blocks behind; this allows twice that.
const ARCHIVE_TIP_LAG: u32 = 128;

/// A window that fails only because a block near the tip is not imported yet
/// is routine. The distance is that of the missing block, not of the window's
/// end, so a hole deeper in history still warns, as does any other failure.
pub(super) fn routine_unavailability(error: &anyhow::Error, tip: u32) -> bool {
    error
        .downcast_ref::<NotArchived>()
        .is_some_and(|missing| tip.saturating_sub(missing.master) <= ARCHIVE_TIP_LAG)
}

struct Archive {
    db: Connection,
    bytes_left: usize,
    work_left: usize,
}

impl Archive {
    fn open(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        Ok(Self { db, bytes_left: MAX_WINDOW_BYTES, work_left: MAX_WORK })
    }

    fn block(&mut self, id: &BlockFullId, master: u32) -> Result<Block> {
        self.work_left = self.work_left.checked_sub(1).ok_or(RangeLimit)?;
        let limit = MAX_BODY;
        let row: Option<(i64, Option<Vec<u8>>)> = self
            .db
            .prepare_cached(
                "SELECT length(boc), CASE WHEN length(boc) BETWEEN 1 AND ?2 THEN boc END \
             FROM archive_blocks WHERE file_hash=?1",
            )?
            .query_row(rusqlite::params![hex::decode(&id.file_hash)?, limit], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let data = match row {
            None => {
                return Err(NotArchived {
                    workchain: id.workchain,
                    shard: id.shard,
                    seqno: id.seqno,
                    master,
                }
                .into());
            }
            Some((_, Some(data))) => data,
            Some((length, None)) => anyhow::bail!(
                "oversized or empty archive block at {}:{}:{} ({length} bytes)",
                id.workchain,
                id.shard,
                id.seqno
            ),
        };
        self.bytes_left = self.bytes_left.checked_sub(data.len()).ok_or(RangeLimit)?;
        ensure!(
            UInt256::calc_file_hash(&data).as_hex_string() == id.file_hash,
            "archive file hash mismatch"
        );
        let root = read_single_root_boc(data)?;
        ensure!(root.repr_hash().as_hex_string() == id.root_hash, "archive root hash mismatch");
        let block = Block::construct_from_cell(root)?;
        let info = block.read_info()?;
        ensure!(
            info.seq_no() == id.seqno
                && info.shard().workchain_id() == id.workchain
                && info.shard().shard_prefix_with_tag() as i64 == id.shard,
            "archive block coordinate mismatch"
        );
        Ok(block)
    }

    fn apply_height(&mut self, writer: &IndexerStore, id: &BlockFullId) -> Result<()> {
        let anchor = checkpoint_of(id);
        writer.begin_batch(&anchor)?;
        let master = self.block(id, id.seqno)?;
        commit_block(writer, &ScannedTarget::Master, id, &master, id.seqno)?;
        let extra = master.read_extra()?.read_custom()?.context("missing masterchain extra")?;
        let mut heads = Vec::new();
        extra.shards().iterate_shards(|shard, descr| {
            ensure!(heads.len() < MAX_WORK, "archive range exceeds shard limit");
            heads.push(native_id(&chain_block::BlockIdExt::with_params(
                shard,
                descr.seq_no,
                descr.root_hash,
                descr.file_hash,
            )));
            Ok(true)
        })?;
        self.work_left = self.work_left.checked_sub(heads.len()).ok_or(RangeLimit)?;
        writer.seed_batch_heads(id.seqno, &heads)?;
        loop {
            self.work_left = self.work_left.checked_sub(1).ok_or(RangeLimit)?;
            match writer.next_shard_step(id.seqno)? {
                ShardStep::Done => break,
                ShardStep::Resolve(child) => {
                    if !writer.resolve_at_frontier(id.seqno, &child)? {
                        let parents: Vec<_> = self
                            .block(&child, id.seqno)?
                            .read_info()?
                            .read_prev_ids()?
                            .iter()
                            .map(native_id)
                            .collect();
                        validate_parents(&child, &parents)?;
                        writer.record_parents(id.seqno, &child, &parents)?;
                    }
                }
                ShardStep::Scan(child) => {
                    let block = self.block(&child, id.seqno)?;
                    commit_block(
                        writer,
                        &ScannedTarget::Shard(child.clone()),
                        &child,
                        &block,
                        id.seqno,
                    )?;
                }
            }
        }
        writer.publish_batch(id.shard, &anchor)
    }
}

fn commit_block(
    writer: &IndexerStore,
    target: &ScannedTarget,
    id: &BlockFullId,
    block: &Block,
    height: u32,
) -> Result<()> {
    let rows = scan(block, id, height)?;
    writer.commit_scanned_block(height, target, &rows.block, &rows.transactions, &rows.touches)
}

fn scan(block: &Block, id: &BlockFullId, height: u32) -> Result<ScannedBlock> {
    let indexed_at = common::time_format::now();
    let mut transactions = Vec::new();
    let mut touches = Vec::new();
    let mut first_time = None;
    block.read_extra()?.read_account_blocks()?.iterate_objects(|account| {
        let address: MsgAddressInt =
            format!("{}:{}", id.workchain, hex::encode(account.account_id().get_bytestring(0)))
                .parse()?;
        let address = address.to_string();
        let mut count = 0;
        account.transaction_iterate_full(|lt, cell, _| {
            ensure!(
                transactions.len() < MAX_TRANSACTIONS,
                "archive block exceeds transaction limit"
            );
            let transaction = Transaction::construct_from_cell(cell.clone())?;
            ensure!(
                transaction.logical_time() == lt
                    && transaction.account_id() == account.account_id(),
                "archive transaction key mismatch"
            );
            if first_time.is_none() && transaction.now() != 0 {
                first_time = Some(transaction.now());
            }
            transactions.push(ExplorerTransactionRecord {
                hash: cell.repr_hash().as_base64(false),
                account: address.clone(),
                lt,
                workchain: id.workchain,
                shard: id.shard,
                seqno: id.seqno,
                gen_utime: 0,
                fee: Some(transaction.total_fees().coins.to_string()),
                in_msg_hash: transaction.in_msg_cell().map(|c| c.repr_hash().as_base64(false)),
                indexed_at,
            });
            count += 1;
            Ok(true)
        })?;
        if count > 0 {
            touches.push(AddressTouch { address, count, block_seqno: id.seqno, gen_utime: 0 });
        }
        Ok(true)
    })?;
    let gen_utime = first_time.unwrap_or(block.read_info()?.gen_utime());
    for row in &mut transactions {
        row.gen_utime = gen_utime;
    }
    for row in &mut touches {
        row.gen_utime = gen_utime;
    }
    let block = ExplorerBlockRecord {
        workchain: id.workchain,
        shard: id.shard,
        seqno: id.seqno,
        root_hash: id.root_hash.clone(),
        file_hash: id.file_hash.clone(),
        gen_utime,
        tx_count: transactions.len(),
        indexed_at,
        observed_mc_seqno: height,
    };
    Ok(ScannedBlock { block, transactions, touches })
}

/// Reconstruct the window backwards by authenticated parent links. Stage the
/// normal store transitions forwards on a private connection. Only the caller
/// that freshly rechecks the end anchor may commit this writer.
pub(super) fn stage(
    archive_path: &Path,
    index_path: &Path,
    published: u32,
    end: &BlockFullId,
    genesis: Option<&BlockFullId>,
) -> Result<IndexerStore> {
    ensure!(
        end.workchain == -1
            && end.shard == i64::MIN
            && end.seqno > published
            && end.seqno - published <= WINDOW,
        "invalid masterchain archive window"
    );
    let mut archive = Archive::open(archive_path)?;
    let mut window = Vec::new();
    let mut id = end.clone();
    while id.seqno > published {
        let block = archive.block(&id, id.seqno)?;
        let parent = parent_of_master(&id, &block)?;
        window.push(id);
        id = parent;
    }
    if published == 0
        && let Some(genesis) = genesis
    {
        ensure!(genesis == &id, "archive history belongs to a different zerostate");
    }
    let writer = IndexerStore::replay_writer(index_path)?;
    if writer.pending_batch()?.is_some() {
        writer.discard_pending_batch()?;
    }
    let base = writer.canonical_state()?;
    ensure!(
        base == (published > 0).then(|| checkpoint_of(&id)),
        "archive window does not extend published history"
    );
    for master in window.iter().rev() {
        archive.apply_height(&writer, master)?;
    }
    Ok(writer)
}

/// Record canonical checkpoints by following the authenticated parents
/// of an independently trusted block. Each checkpoint can anchor a full window.
/// The output is operator-controlled trust material, separate from the BOC cache.
pub fn seal_checkpoints(
    archive_path: &Path,
    output: &Path,
    floor: u32,
    end: BlockFullId,
) -> Result<()> {
    ensure!(
        end.workchain == -1 && end.shard == i64::MIN && floor < end.seqno,
        "invalid seal interval"
    );
    let mut archive = Archive::open(archive_path)?;
    ensure!(!output.exists(), "checkpoint output already exists");
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut db = Connection::open_with_flags(tmp.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE checkpoints(height INTEGER PRIMARY KEY, root TEXT NOT NULL, file TEXT NOT NULL)")?;
    let mut id = end;
    while id.seqno > floor {
        // Sealing streams one block at a time; its total work is the explicit interval.
        archive.work_left = 1;
        archive.bytes_left = MAX_BODY;
        let block = archive.block(&id, id.seqno)?;
        tx.execute(
            "INSERT INTO checkpoints VALUES (?1, ?2, ?3)",
            rusqlite::params![id.seqno, id.root_hash, id.file_hash],
        )?;
        id = parent_of_master(&id, &block)?;
    }
    tx.commit()?;
    drop(db);
    tmp.persist_noclobber(output)?;
    Ok(())
}

fn parent_of_master(id: &BlockFullId, block: &Block) -> Result<BlockFullId> {
    let parents = block.read_info()?.read_prev_ids()?;
    let [parent] = parents.as_slice() else {
        anyhow::bail!("masterchain archive block must have one parent")
    };
    let parent = native_id(parent);
    ensure!(
        parent.workchain == -1
            && parent.shard == id.shard
            && Some(parent.seqno) == id.seqno.checked_sub(1),
        "discontinuous archive masterchain"
    );
    Ok(parent)
}

fn sealed_anchor(path: &Path, published: u32, end: u32) -> Result<Option<BlockFullId>> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF")?;
    Ok(db
        .query_row(
            "SELECT height,root,file FROM checkpoints WHERE height > ?1 AND height <= ?2
        ORDER BY height DESC LIMIT 1",
            [published, end],
            |row| {
                Ok(BlockFullId {
                    workchain: -1,
                    shard: i64::MIN,
                    seqno: row.get(0)?,
                    root_hash: row.get(1)?,
                    file_hash: row.get(2)?,
                })
            },
        )
        .optional()?)
}

pub(super) async fn try_window(
    provider: &Arc<dyn ChainProvider>,
    archive_db: &Path,
    checkpoints: Option<&Path>,
    index_db: PathBuf,
    published: u32,
    tip: &contracts::chain_provider::MasterchainInfo,
    budget: u32,
) -> Result<Option<u32>> {
    let Some(mut end) = window_end(published, tip.last.seqno, budget) else { return Ok(None) };
    let genesis = if published == 0 {
        tip.init.as_ref().map(super::indexer_task::full_id).transpose()?
    } else {
        None
    };
    loop {
        let sealed = match checkpoints.map(|p| sealed_anchor(p, published, end)).transpose() {
            Ok(anchor) => anchor.flatten(),
            Err(error) => {
                tracing::warn!(target:"indexer", %error, "checkpoint catalog unavailable; using online anchor");
                None
            }
        };
        if sealed.is_none() && end == tip.last.seqno && end - published == 1 {
            return Ok(None);
        }
        let is_sealed = sealed.is_some();
        let anchor = match sealed {
            Some(anchor) => anchor,
            None => match super::indexer_task::masterchain_block_id(provider, tip.last.shard, end)
                .await
            {
                Ok(id) => id,
                Err(error) => {
                    tracing::warn!(target:"indexer", end, %error, "archive anchor unavailable; resuming live scan");
                    return Ok(None);
                }
            },
        };
        let cache = archive_db.to_owned();
        let db = index_db.clone();
        let expected = anchor.clone();
        let zero = genesis.clone();
        let staged = tokio::task::spawn_blocking(move || {
            stage(&cache, &db, published, &expected, zero.as_ref())
        })
        .await?;
        let writer = match staged {
            Ok(writer) => writer,
            Err(error) if error.is::<RangeLimit>() && anchor.seqno - published > 1 => {
                end = published + (anchor.seqno - published) / 2;
                continue;
            }
            Err(error) if routine_unavailability(&error, tip.last.seqno) => {
                tracing::debug!(target:"indexer", end=anchor.seqno, %error, "archive not yet imported near the tip; resuming live scan");
                return Ok(None);
            }
            Err(error) => {
                tracing::warn!(target:"indexer", end=anchor.seqno, %error, "archive range unavailable; resuming live scan");
                return Ok(None);
            }
        };
        // Re-read after staging, immediately before the only public commit.
        // When the live node has pruned the anchor, only an operator seal
        // can authorize it. Bind a fresh index to this node's zerostate.
        let live = tokio::time::timeout(
            Duration::from_secs(5),
            super::indexer_task::masterchain_block_id(provider, tip.last.shard, anchor.seqno),
        )
        .await;
        match live {
            Ok(Ok(current)) => {
                ensure!(current == anchor, "archive anchor changed before publication")
            }
            _ if is_sealed && (published > 0 || genesis.is_some()) => {}
            _ => return Ok(None),
        }
        writer.commit_replay()?;
        tracing::info!(target:"indexer", first=published+1, last=anchor.seqno, sealed=is_sealed, "replayed archive blocks");
        return Ok(Some(anchor.seqno));
    }
}
