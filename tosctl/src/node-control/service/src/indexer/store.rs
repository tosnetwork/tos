/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! SQLite-backed storage for the chain-wide contract indexer.
//!
//! `indexer_meta` stores one `checkpoint:<shard_key>` entry per shard
//! being scanned, so a restart resumes each shard where it left off rather
//! than starting over -- shard block seqnos advance independently of the
//! masterchain's; one `blockhash:<shard_key>` entry alongside it, so a reorg
//! at or before the checkpoint can be detected -- see `indexer_task`'s
//! reorg-rewind logic; and a `schema_version` entry, checked on every open)
//! while the remaining tables store classified contracts, service
//! lifecycle evidence, and explorer block/transaction identities.
//! Every account the indexer encounters gets a row -- including ones that
//! turn out not to be one of the known contract types
//! (`kind = "unclassified"`) -- so a plain wallet that
//! transacts frequently is code-hash-checked once, not on every subsequent
//! sighting.

use std::path::Path;
use std::sync::Mutex;

use anyhow::Context;
use contracts::MasterchainCheckpoint;
use rusqlite::{Connection, OptionalExtension, params};

#[path = "store_canonical.rs"]
mod canonical;
#[path = "store_ledger.rs"]
mod ledger;
pub use canonical::{
    AddressRefresh, AddressTouch, BatchPhase, PendingBatch, ScannedTarget, ShardStep,
    shards_intersect,
};
pub use ledger::{
    LedgerAvailability, LedgerStatus, NominatorLedgerReport, NominatorLedgerState,
    attribution_complete,
};

/// Bumped whenever `init_schema`'s table/column layout changes in a way that
/// isn't purely additive (`CREATE ... IF NOT EXISTS` alone can't detect a
/// changed column set on an existing file).
const CURRENT_SCHEMA_VERSION: i64 = 14;
/// pool.fc state 0: the stake is in the pool rather than with the Elector.
const POOL_STATE_IDLE: i64 = 0;

/// What one depositor put into one pool and what it has paid them.
#[derive(Debug, Clone, PartialEq)]
pub struct NominatorLedgerRecord {
    pub pool_address: String,
    pub nominator_address: String,
    pub deposited_total: u64,
    pub rewarded_total: u64,
    /// Changes no previous observation could account for. Kept separate so a
    /// gap in coverage is visible rather than counted as earnings.
    pub unattributed_total: u64,
    pub last_amount: u64,
    pub last_pending: u64,
    pub first_seen_at: u64,
    pub updated_at: u64,
    /// Observation intervals in which the pool changed more than once, so a
    /// single end-of-interval snapshot could not attribute each change.
    pub coverage_gap_count: u64,
    /// The published masterchain block of the last observation.
    pub last_mc_seqno: Option<u32>,
    pub last_mc_root_hash: Option<String>,
    pub last_mc_file_hash: Option<String>,
}

/// `MIGRATIONS[i]` transforms a database at schema version `i + 1` into
/// version `i + 2` (e.g. `MIGRATIONS[0]` migrates v1 -> v2). Adding an
/// entry here plus bumping [`CURRENT_SCHEMA_VERSION`] is the intended way
/// to evolve the schema, rather than editing `init_schema`'s
/// `CREATE TABLE` in place (which `IF NOT EXISTS` would silently no-op
/// against an existing file).
const MIGRATIONS: &[fn(&Connection) -> rusqlite::Result<()>] = &[
    |conn| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS service_request_lifecycle (
                service_address TEXT NOT NULL,
                request_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                dto_json TEXT NOT NULL,
                PRIMARY KEY(service_address, request_id)
            );
            CREATE INDEX IF NOT EXISTS idx_service_request_status
                ON service_request_lifecycle(service_address, status);",
        )
    },
    // Keep the retired v2 -> v3 slot so later positional migrations retain
    // their original schema-version mapping on existing databases.
    |_conn| Ok(()),
    |conn| {
        conn.execute_batch(EXPLORER_SCHEMA)?;
        // v4 adds historical block/transaction identities and learns the
        // Agent Account code hash. Existing checkpoints predate both, so a
        // one-time genesis replay is required to make the new index complete.
        conn.execute(
            "DELETE FROM indexer_meta WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%'",
            [],
        )?;
        conn.execute("DELETE FROM indexed_contracts WHERE kind = 'unclassified'", [])?;
        Ok(())
    },
    |conn| {
        conn.execute_batch(
            "ALTER TABLE explorer_blocks
                 ADD COLUMN observed_mc_seqno INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE explorer_transactions ADD COLUMN fee TEXT;
             ALTER TABLE explorer_transactions ADD COLUMN in_msg_hash TEXT;
             DELETE FROM explorer_transactions;
             DELETE FROM explorer_blocks;
             DELETE FROM indexed_contracts;
             DELETE FROM service_request_lifecycle;
             DELETE FROM indexer_meta
                 WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%';",
        )
    },
    |conn| conn.execute_batch(NOMINATOR_LEDGER_SCHEMA),
    |conn| conn.execute_batch(DNS_HISTORY_SCHEMA),
    migrate_dns_checkpoint_hashes,
    // v9 adds ordering indexes so the hot explorer list sorts are
    // index-served instead of sorting the whole table per request. The
    // network-wide transaction feed's ORDER BY was changed at the same time
    // from `COALESCE(b.gen_utime, 0) DESC` (an expression over a join, which
    // no index can serve) to `t.seqno DESC` -- an observable ordering change
    // only where shards interleave (blocks at the same seqno in different
    // shards now group by seqno rather than by block time) and for
    // transactions whose block row is missing (previously forced last via
    // gen_utime 0, now ordered by their own seqno). Within any single shard
    // chain the order is unchanged.
    |conn| conn.execute_batch(EXPLORER_ORDER_INDEX_SCHEMA),
    // v10 replays block identities because older indexers scanned only shard
    // heads and skipped their parents. Preserve independently accumulated
    // contract/ledger state: historical account reads are current-state reads
    // and cannot reconstruct prior economic deltas from scratch.
    |conn| {
        conn.execute_batch(
            "DELETE FROM explorer_transactions;
             DELETE FROM explorer_blocks;
             DELETE FROM indexer_meta
               WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%';",
        )
    },
    migrate_to_canonical_publication,
    migrate_address_refresh_key,
    ledger::repair_nominator_ledger_provenance,
    // v14 indexes blocks by the masterchain height that observed them, so the
    // per-height deletes of hidden, rewound and pruned rows are index range
    // scans instead of full-table scans.
    |conn| conn.execute_batch(EXPLORER_OBSERVATION_INDEX_SCHEMA),
];

/// Columns of `indexer_address_refresh`, in declaration order. Every v11
/// layout carries exactly these; only the key differs.
const ADDRESS_REFRESH_COLUMNS: &[&str] = &[
    "address",
    "touch_count",
    "last_block_seqno",
    "last_gen_utime",
    "mc_seqno",
    "mc_root_hash",
    "mc_file_hash",
    "attempts",
];

/// v12 keys the refresh queue by `(address, mc_seqno)`.
///
/// Version 11 shipped with two layouts of `indexer_address_refresh`: first
/// one row per address (`PRIMARY KEY(address)`), later one row per address
/// and published height. Both recorded schema version 11, and
/// `CREATE TABLE IF NOT EXISTS` leaves an existing table as it is, so a
/// database from the first layout kept its single-column key and every
/// publication upserting on the composite key was refused by SQLite.
///
/// A single-column-key table is rebuilt under the composite key with every
/// queued row copied verbatim: the single-column key admits one row per
/// address, so no two rows can collide under the wider key, and each row
/// keeps its checkpoint and attempt count. A table already keyed by the pair
/// only gains the scheduling index if it lacks it. Any other layout is
/// refused rather than guessed at. Runs inside the caller's per-step
/// transaction, so a failure leaves the original table and its rows intact.
fn migrate_address_refresh_key(conn: &Connection) -> rusqlite::Result<()> {
    let (mut columns, key) = address_refresh_layout(conn)?;
    // A table a newer binary opened also carries the retry time, which every
    // open adds; it is kept, not refused.
    if columns.last().is_some_and(|name| name == "retry_after") {
        columns.pop();
    }
    if columns != ADDRESS_REFRESH_COLUMNS {
        return Err(migration_error(format!(
            "indexer_address_refresh has unexpected columns {columns:?}"
        )));
    }
    match key.as_slice() {
        [address, mc_seqno] if address == "address" && mc_seqno == "mc_seqno" => {
            return conn.execute_batch(ADDRESS_REFRESH_SCHEMA);
        }
        [address] if address == "address" => {}
        _ => {
            return Err(migration_error(format!(
                "indexer_address_refresh has unexpected primary key {key:?}"
            )));
        }
    }
    let column_list = ADDRESS_REFRESH_COLUMNS.join(", ");
    // An index moves with its renamed table and keeps its name, so it is
    // dropped first; the replacement schema recreates it on the new table.
    conn.execute_batch(&format!(
        "DROP INDEX IF EXISTS idx_address_refresh_schedule;
         ALTER TABLE indexer_address_refresh RENAME TO indexer_address_refresh_single_key;
         {ADDRESS_REFRESH_SCHEMA}
         INSERT INTO indexer_address_refresh ({column_list})
             SELECT {column_list} FROM indexer_address_refresh_single_key;
         DROP TABLE indexer_address_refresh_single_key;"
    ))
}

/// Column names in declaration order and primary-key columns in key order.
fn address_refresh_layout(conn: &Connection) -> rusqlite::Result<(Vec<String>, Vec<String>)> {
    let mut statement = conn.prepare("PRAGMA table_info(indexer_address_refresh)")?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let columns = rows.iter().map(|(name, _)| name.clone()).collect();
    let mut key: Vec<(i64, String)> = rows
        .into_iter()
        .filter(|(_, position)| *position > 0)
        .map(|(name, position)| (position, name))
        .collect();
    key.sort();
    Ok((columns, key.into_iter().map(|(_, name)| name).collect()))
}

/// A layout the migration does not recognise is reported as a corrupt schema,
/// with the specific mismatch as its message.
fn migration_error(message: String) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
        Some(message),
    )
}

/// v11 introduces a published watermark. Rows indexed by a v10 binary carry
/// no record of which masterchain height was completely assembled when they
/// were written, so none of them can be declared published after the fact:
/// the explorer history is replayed from genesis under the new watermark.
/// The v10 nominator ledger was built from latest-state reads that no
/// checkpoint binds, so it is marked for a genesis rebuild and cannot be
/// served until that replay completes.
fn migrate_to_canonical_publication(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(CANONICAL_PUBLICATION_SCHEMA)?;
    conn.execute_batch(TRAVERSAL_SCHEMA)?;
    conn.execute_batch(ADDRESS_REFRESH_SCHEMA)?;
    for table in CANONICAL_PROGRESS_TABLES {
        conn.execute(&format!("DELETE FROM {table}"), [])?;
    }
    ledger::migrate_nominator_ledger(conn)?;
    conn.execute_batch(
        "DELETE FROM explorer_transactions;
         DELETE FROM explorer_blocks;
         DELETE FROM dns_domain_history;
         DELETE FROM indexer_meta
           WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%' OR key LIKE 'filehash:%';",
    )
}

/// When a failed refresh row may be tried again, as unix seconds; 0 for a
/// row that has not failed. Added on open, with a default, so the schema
/// version is unchanged and a build that does not know the column still
/// reads and writes the table.
fn add_address_refresh_retry_column(conn: &Connection) -> rusqlite::Result<()> {
    let mut columns = conn.prepare("PRAGMA table_info(indexer_address_refresh)")?;
    let names =
        columns.query_map([], |row| row.get::<_, String>(1))?.collect::<Result<Vec<_>, _>>()?;
    if !names.iter().any(|name| name == "retry_after") {
        conn.execute(
            "ALTER TABLE indexer_address_refresh ADD COLUMN retry_after INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    // Failed rows in due order: the scheduler finds the due ones without
    // passing over those still waiting.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_address_refresh_retry
             ON indexer_address_refresh(retry_after, mc_seqno, address) WHERE attempts > 0",
        [],
    )?;
    Ok(())
}

fn migrate_dns_checkpoint_hashes(conn: &Connection) -> rusqlite::Result<()> {
    let mut columns = conn.prepare("PRAGMA table_info(dns_domain_history)")?;
    let names =
        columns.query_map([], |row| row.get::<_, String>(1))?.collect::<Result<Vec<_>, _>>()?;
    if !names.iter().any(|name| name == "root_hash") {
        conn.execute("ALTER TABLE dns_domain_history ADD COLUMN root_hash TEXT", [])?;
    }
    if !names.iter().any(|name| name == "file_hash") {
        conn.execute("ALTER TABLE dns_domain_history ADD COLUMN file_hash TEXT", [])?;
    }
    // Older rows were only height-bound and cannot be upgraded honestly.
    conn.execute("DELETE FROM dns_domain_history", [])?;
    Ok(())
}

const DNS_HISTORY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS dns_domain_history (
        address TEXT NOT NULL,
        account_seqno INTEGER NOT NULL,
        observed_mc_seqno INTEGER NOT NULL,
        observed_at INTEGER NOT NULL,
        dto_json TEXT NOT NULL,
        root_hash TEXT NOT NULL,
        file_hash TEXT NOT NULL,
        PRIMARY KEY(address, observed_mc_seqno)
    );
    CREATE INDEX IF NOT EXISTS idx_dns_domain_history_checkpoint
        ON dns_domain_history(observed_mc_seqno, address);";

/// What a depositor put into a pool and what the pool paid them.
///
/// The contract's ledger records only what someone is owed right now, which
/// answers "what am I holding" but not "what did this earn me" -- the two
/// differ by the deposits that got them there, and nothing on chain records
/// those against an address. Reconstructing them afterwards is not possible
/// either: a withdrawal deletes the entry outright.
///
/// So the attribution is done while it is still visible, one row per depositor
/// per pool, by comparing each observation against the last. Deltas that
/// cannot be attributed -- a gap in observation across a distribution, for
/// instance -- are accumulated separately rather than folded into rewards,
/// because a number that quietly absorbs what it could not explain is worse
/// than one that admits the gap.
const NOMINATOR_LEDGER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS nominator_ledger (
        pool_address TEXT NOT NULL,
        nominator_address TEXT NOT NULL,
        deposited_total INTEGER NOT NULL DEFAULT 0,
        rewarded_total INTEGER NOT NULL DEFAULT 0,
        unattributed_total INTEGER NOT NULL DEFAULT 0,
        last_amount INTEGER NOT NULL DEFAULT 0,
        last_pending INTEGER NOT NULL DEFAULT 0,
        last_pool_state INTEGER NOT NULL DEFAULT 0,
        first_seen_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        last_mc_seqno INTEGER,
        last_mc_root_hash TEXT,
        last_mc_file_hash TEXT,
        coverage_gap_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(pool_address, nominator_address)
    );
    CREATE INDEX IF NOT EXISTS idx_nominator_ledger_address
        ON nominator_ledger(nominator_address);";

/// v4: the minimal durable, chain-wide index a read-only explorer needs.
///
/// The node remains authoritative for full block/transaction bodies.  These
/// tables deliberately store only deterministic identities and locations so
/// an explorer can resolve a transaction hash, paginate account history and
/// find a block by either hash without duplicating the node archive.
const EXPLORER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS explorer_blocks (
        workchain INTEGER NOT NULL,
        shard INTEGER NOT NULL,
        seqno INTEGER NOT NULL,
        root_hash TEXT NOT NULL,
        file_hash TEXT NOT NULL,
        gen_utime INTEGER NOT NULL,
        indexed_at INTEGER NOT NULL,
        observed_mc_seqno INTEGER NOT NULL,
        PRIMARY KEY(workchain, shard, seqno)
    );
    CREATE INDEX IF NOT EXISTS idx_explorer_blocks_root_hash
        ON explorer_blocks(root_hash);
    CREATE INDEX IF NOT EXISTS idx_explorer_blocks_file_hash
        ON explorer_blocks(file_hash);
    CREATE TABLE IF NOT EXISTS explorer_transactions (
        hash TEXT PRIMARY KEY,
        account TEXT NOT NULL,
        lt TEXT NOT NULL,
        workchain INTEGER NOT NULL,
        shard INTEGER NOT NULL,
        seqno INTEGER NOT NULL,
        fee TEXT,
        in_msg_hash TEXT,
        indexed_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_explorer_transactions_account
        ON explorer_transactions(account, seqno DESC, indexed_at DESC);
    CREATE INDEX IF NOT EXISTS idx_explorer_transactions_block
        ON explorer_transactions(workchain, shard, seqno);
    CREATE INDEX IF NOT EXISTS idx_explorer_transactions_recent
        ON explorer_transactions(seqno DESC, indexed_at DESC);";

/// v9: indexes matching the explorer list queries' ORDER BY clauses exactly,
/// so those sorts are served by an index walk instead of materialising and
/// sorting every row on each request.
const EXPLORER_ORDER_INDEX_SCHEMA: &str = "CREATE INDEX IF NOT EXISTS idx_explorer_blocks_gen_utime
        ON explorer_blocks(gen_utime DESC, seqno DESC, workchain, shard);
    CREATE INDEX IF NOT EXISTS idx_explorer_transactions_order
        ON explorer_transactions(seqno DESC, length(lt) DESC, lt DESC, hash);";

/// v14: blocks by the masterchain height that observed them. Every
/// per-height delete selects blocks by `observed_mc_seqno` and reaches their
/// transactions through `idx_explorer_transactions_block`.
const EXPLORER_OBSERVATION_INDEX_SCHEMA: &str =
    "CREATE INDEX IF NOT EXISTS idx_explorer_blocks_observed
        ON explorer_blocks(observed_mc_seqno);";

/// Explorer rows observed above a masterchain height (the hidden rows of an
/// unpublished batch). Each pair deletes transactions first, reached through
/// the blocks they belong to, then the blocks themselves; both statements are
/// served by indexes, so their cost follows the rows removed, not the table.
const DELETE_TRANSACTIONS_OBSERVED_ABOVE: &str = "DELETE FROM explorer_transactions
    WHERE (workchain, shard, seqno) IN (
        SELECT workchain, shard, seqno FROM explorer_blocks WHERE observed_mc_seqno > ?1)";
const DELETE_BLOCKS_OBSERVED_ABOVE: &str =
    "DELETE FROM explorer_blocks WHERE observed_mc_seqno > ?1";
/// Explorer rows observed at or above a masterchain height (a rewound suffix).
const DELETE_TRANSACTIONS_OBSERVED_FROM: &str = "DELETE FROM explorer_transactions
    WHERE (workchain, shard, seqno) IN (
        SELECT workchain, shard, seqno FROM explorer_blocks WHERE observed_mc_seqno >= ?1)";
const DELETE_BLOCKS_OBSERVED_FROM: &str =
    "DELETE FROM explorer_blocks WHERE observed_mc_seqno >= ?1";
/// Explorer rows observed below a masterchain height (outside retention).
const DELETE_TRANSACTIONS_OBSERVED_BELOW: &str = "DELETE FROM explorer_transactions
    WHERE (workchain, shard, seqno) IN (
        SELECT workchain, shard, seqno FROM explorer_blocks WHERE observed_mc_seqno < ?1)";
const DELETE_BLOCKS_OBSERVED_BELOW: &str =
    "DELETE FROM explorer_blocks WHERE observed_mc_seqno < ?1";

/// v11: the canonical publication watermark and the views every public
/// explorer read goes through.
///
/// Explorer rows are written in slices while a masterchain height is still
/// being assembled, so their mere presence proves nothing. A block is public
/// only once the masterchain height that referenced it has been published;
/// a transaction is public only through such a block. Without a published
/// state nothing is public at all (the scalar subquery yields NULL and every
/// comparison against it fails).
const CANONICAL_PUBLICATION_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS indexer_canonical_state (
        id INTEGER PRIMARY KEY CHECK(id = 1),
        published_mc_seqno INTEGER NOT NULL,
        published_mc_root_hash TEXT NOT NULL,
        published_mc_file_hash TEXT NOT NULL
    );
    CREATE VIEW IF NOT EXISTS published_explorer_blocks AS
        SELECT b.* FROM explorer_blocks b
        WHERE b.observed_mc_seqno <= (
            SELECT c.published_mc_seqno FROM indexer_canonical_state c WHERE c.id = 1
        );
    CREATE VIEW IF NOT EXISTS published_explorer_transactions AS
        SELECT t.*, b.gen_utime AS block_gen_utime FROM explorer_transactions t
        JOIN published_explorer_blocks b
          ON b.workchain = t.workchain AND b.shard = t.shard AND b.seqno = t.seqno;";

/// v11: durable traversal progress, decoupled from retained history.
///
/// `canonical_shard_frontier` holds the exact shard heads referenced by the
/// last published masterchain block; ancestry traversal stops only on an
/// exact match. It is progress metadata, so retention never touches it. The
/// batch tables persist one masterchain height's ancestry DAG (work items and
/// full-identity parent edges) and the per-address touch counts, so a crash
/// or a bounded tick resumes the same height. `indexer_address_refresh` hands
/// published touches to the contract refresher, bound to the exact published
/// masterchain block.
const TRAVERSAL_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS canonical_shard_frontier (
        workchain INTEGER NOT NULL,
        shard INTEGER NOT NULL,
        seqno INTEGER NOT NULL,
        root_hash TEXT NOT NULL,
        file_hash TEXT NOT NULL,
        published_mc_seqno INTEGER NOT NULL,
        PRIMARY KEY(workchain, shard)
    );
    CREATE TABLE IF NOT EXISTS indexer_master_batch (
        id INTEGER PRIMARY KEY CHECK(id = 1),
        mc_seqno INTEGER NOT NULL,
        mc_root_hash TEXT NOT NULL,
        mc_file_hash TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN ('scan_master', 'seed_shards', 'traverse'))
    );
    CREATE TABLE IF NOT EXISTS indexer_shard_work (
        batch_mc_seqno INTEGER NOT NULL,
        workchain INTEGER NOT NULL,
        shard INTEGER NOT NULL,
        seqno INTEGER NOT NULL,
        root_hash TEXT NOT NULL,
        file_hash TEXT NOT NULL,
        state TEXT NOT NULL
            CHECK(state IN ('discovered', 'parents_expanded', 'indexed', 'frontier')),
        is_head INTEGER NOT NULL DEFAULT 0,
        pending_parents INTEGER NOT NULL DEFAULT 0,
        UNIQUE(batch_mc_seqno, workchain, shard, seqno)
    );
    CREATE INDEX IF NOT EXISTS idx_indexer_shard_work_state
        ON indexer_shard_work(batch_mc_seqno, state, pending_parents, seqno);
    CREATE TABLE IF NOT EXISTS indexer_shard_edge (
        batch_mc_seqno INTEGER NOT NULL,
        child_workchain INTEGER NOT NULL,
        child_shard INTEGER NOT NULL,
        child_seqno INTEGER NOT NULL,
        child_root_hash TEXT NOT NULL,
        child_file_hash TEXT NOT NULL,
        parent_workchain INTEGER NOT NULL,
        parent_shard INTEGER NOT NULL,
        parent_seqno INTEGER NOT NULL,
        parent_root_hash TEXT NOT NULL,
        parent_file_hash TEXT NOT NULL,
        PRIMARY KEY(batch_mc_seqno, child_workchain, child_shard, child_seqno,
                    parent_workchain, parent_shard, parent_seqno)
    );
    CREATE INDEX IF NOT EXISTS idx_indexer_shard_edge_parent
        ON indexer_shard_edge(batch_mc_seqno, parent_workchain, parent_shard, parent_seqno);
    CREATE TABLE IF NOT EXISTS indexer_touched_address (
        batch_mc_seqno INTEGER NOT NULL,
        address TEXT NOT NULL,
        touch_count INTEGER NOT NULL,
        last_block_seqno INTEGER NOT NULL,
        last_gen_utime INTEGER NOT NULL,
        PRIMARY KEY(batch_mc_seqno, address)
    );";

/// v12: the refresh queue, one row per address and published height. Kept
/// apart from [`TRAVERSAL_SCHEMA`] because [`migrate_address_refresh_key`]
/// rebuilds an older table from this exact definition.
const ADDRESS_REFRESH_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS indexer_address_refresh (
        address TEXT NOT NULL,
        touch_count INTEGER NOT NULL,
        last_block_seqno INTEGER NOT NULL,
        last_gen_utime INTEGER NOT NULL,
        mc_seqno INTEGER NOT NULL,
        mc_root_hash TEXT NOT NULL,
        mc_file_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(address, mc_seqno)
    );
    -- The refresh scheduler walks rows in this order and stops once its
    -- window is full, instead of sorting the whole queue on every pass.
    CREATE INDEX IF NOT EXISTS idx_address_refresh_schedule
        ON indexer_address_refresh(attempts, mc_seqno, address);";

/// Tables holding canonical progress; emptied together whenever the index
/// is replayed from genesis.
const CANONICAL_PROGRESS_TABLES: &[&str] = &[
    "indexer_canonical_state",
    "canonical_shard_frontier",
    "indexer_master_batch",
    "indexer_shard_work",
    "indexer_shard_edge",
    "indexer_touched_address",
    "indexer_address_refresh",
];

/// One indexed account: either a recognized contract (`kind` is one of the
/// public explorer contract kinds, including Agent Account) or
/// `unclassified` (seen on-chain, code hash didn't match any known contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedRecord {
    pub address: String,
    pub kind: String,
    pub creator: Option<String>,
    pub counterparty: Option<String>,
    pub status: Option<String>,
    pub deadline: Option<u64>,
    pub last_seqno: u32,
    pub updated_at: u64,
    pub dto_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRequestRecord {
    pub service_address: String,
    pub request_id: u64,
    pub status: String,
    pub updated_at: u64,
    pub dto_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerBlockRecord {
    pub workchain: i32,
    pub shard: i64,
    pub seqno: u32,
    pub root_hash: String,
    pub file_hash: String,
    pub gen_utime: u32,
    /// Number of transactions indexed for this block. This is derived from
    /// the transaction table when records are read, so it cannot drift from
    /// the indexed identities.
    pub tx_count: usize,
    pub indexed_at: u64,
    /// Masterchain block whose shard topology referenced this exact block.
    /// For masterchain blocks this equals `seqno`.
    pub observed_mc_seqno: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerTransactionRecord {
    pub hash: String,
    pub account: String,
    pub lt: u64,
    pub workchain: i32,
    pub shard: i64,
    pub seqno: u32,
    pub gen_utime: u32,
    pub fee: Option<String>,
    pub in_msg_hash: Option<String>,
    pub indexed_at: u64,
}

/// A block's complete identity. A coordinate `(workchain, shard, seqno)`
/// alone names different blocks on different forks, so both hashes always
/// travel with it (lowercase hex, as stored everywhere in this database).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlockFullId {
    pub workchain: i32,
    pub shard: i64,
    pub seqno: u32,
    pub root_hash: String,
    pub file_hash: String,
}

impl BlockFullId {
    pub fn same_coordinate(&self, other: &Self) -> bool {
        self.workchain == other.workchain && self.shard == other.shard && self.seqno == other.seqno
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexerCheckpoint {
    pub shard_key: String,
    pub seqno: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerIndexStats {
    pub blocks: usize,
    pub transactions: usize,
    pub contracts: usize,
    pub latest_indexed_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDomainHistoryRecord {
    pub address: String,
    pub account_seqno: u32,
    pub observed_mc_seqno: u32,
    pub observed_at: u64,
    pub dto_json: String,
    pub root_hash: Option<String>,
    pub file_hash: Option<String>,
}

/// Filters accepted by [`IndexerStore::list`]. All fields are optional
/// (`None` = no filter on that column).
#[derive(Clone, Debug, Default)]
pub struct ListFilters<'a> {
    pub creator: Option<&'a str>,
    pub status: Option<&'a str>,
    pub deadline_after: Option<u64>,
    pub deadline_before: Option<u64>,
}

pub struct IndexerStore {
    conn: Mutex<Connection>,
    /// The connection holds one transaction open from `replay_writer` to
    /// `commit_replay`; on any other store no transaction outlives its lock.
    staged_replay: bool,
}

/// `PRAGMA auto_vacuum` of a database in incremental mode.
const INCREMENTAL_AUTO_VACUUM: i64 = 2;

/// What the write-ahead log keeps on disk once it has been reused.
const WRITE_AHEAD_LOG_KEPT_BYTES: i64 = 64 * 1024 * 1024;

/// Lets another process, such as a backup, read the database while the indexer
/// commits; with a rollback journal the reader makes the commit fail. The mode is
/// kept in the file, and a restored copy may carry the other one, so it is set on
/// every open. It cannot change while someone else has the database open: the
/// indexer then runs in the old mode until its next start. There a write that
/// meets a reader fails and is undone: publication retries it, but a queued refresh
/// of one address may be dropped until that address is touched again.
///
/// The log cannot be reused while a reader stays, so it grows for as long as that
/// reader runs; the size limit gives the space back afterwards.
fn use_write_ahead_log(conn: &Connection) {
    limit_write_ahead_log(conn);
    let set = || -> rusqlite::Result<String> {
        // Read to the end: the change is committed only after its first answer.
        let mut statement = conn.prepare("PRAGMA journal_mode = WAL")?;
        let mut rows = statement.query([])?;
        while rows.next()?.is_some() {}
        conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))
    };
    match set() {
        Ok(mode) if mode.eq_ignore_ascii_case("wal") => {}
        Ok(mode) => {
            tracing::warn!(target: "indexer", %mode, "the index database has no write-ahead log")
        }
        Err(error) => {
            tracing::warn!(target: "indexer", %error, "the index database has no write-ahead log")
        }
    }
}

/// Commits a write that changes nothing. Opening an index that is up to date writes
/// nothing, so without this a file, log, directory or full disk that takes no writes
/// would show only as an index that never advances. A database that is only busy can be
/// written later.
fn check_writable(conn: &Connection) -> rusqlite::Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let write = || {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        transaction.pragma_update(None, "user_version", version)?;
        transaction.commit()
    };
    match write() {
        Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            tracing::warn!(target: "indexer", %error, "the index database is busy");
            Ok(())
        }
        result => result,
    }
}

/// Each connection that writes has its own limit.
fn limit_write_ahead_log(conn: &Connection) {
    let limited = conn.query_row(
        &format!("PRAGMA journal_size_limit = {WRITE_AHEAD_LOG_KEPT_BYTES}"),
        [],
        |row| row.get::<_, i64>(0),
    );
    if let Err(error) = limited {
        tracing::warn!(target: "indexer", %error, "the write-ahead log has no size limit");
    }
}

impl IndexerStore {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        // Incremental auto-vacuum lets prune_history() return freed pages to the
        // OS via `PRAGMA incremental_vacuum`. On a fresh database this must be
        // set before any table is created; on a pre-existing database it is a
        // no-op until a full VACUUM, in which case pruning still bounds row
        // growth, only the file does not shrink. Setting it again writes to the
        // file, which a reader may block, so a database that has it is left alone.
        if conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))?
            != INCREMENTAL_AUTO_VACUUM
        {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        }
        use_write_ahead_log(&conn);
        check_writable(&conn)
            .with_context(|| format!("the index database {} is not writable", path.display()))?;
        Self::prepare_schema(&conn)?;
        Ok(Self { conn: Mutex::new(conn), staged_replay: false })
    }

    /// A separate writer keeps staged replay invisible to the query connection.
    /// Dropping this connection rolls back the outer transaction, including
    /// every per-block savepoint, on cancellation, errors or process exit.
    pub(super) fn replay_writer(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        limit_write_ahead_log(&conn);
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self { conn: Mutex::new(conn), staged_replay: true })
    }

    pub(super) fn database_path(&self) -> anyhow::Result<Option<std::path::PathBuf>> {
        Ok(self.lock()?.path().filter(|path| !path.is_empty()).map(std::path::PathBuf::from))
    }

    pub(super) fn commit_replay(self) -> anyhow::Result<()> {
        self.lock()?.execute_batch("COMMIT")?;
        Ok(())
    }

    /// In-memory store, for tests.
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        Self::prepare_schema(&conn)?;
        Ok(Self { conn: Mutex::new(conn), staged_replay: false })
    }

    /// Creates the current layout, brings an older database forward, then
    /// adds the indexes over columns that only a migration may have added: an
    /// old explorer table gains `observed_mc_seqno` in the v4 to v5 step, so
    /// an index on it cannot be created before the migrations have run.
    fn prepare_schema(conn: &Connection) -> anyhow::Result<()> {
        Self::init_schema(conn)?;
        Self::ensure_schema_version(conn)?;
        // A row an earlier build kept for an ordering of Domain Item zone
        // reads that no longer exists. Nothing reads it. A DELETE takes the write
        // lock even when no row matches, so it runs only for a row that is there.
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM indexer_meta WHERE key = 'dns_zone_item_turns')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            conn.execute("DELETE FROM indexer_meta WHERE key = 'dns_zone_item_turns'", [])?;
        }
        conn.execute_batch(EXPLORER_OBSERVATION_INDEX_SCHEMA)?;
        add_address_refresh_retry_column(conn)?;
        Ok(())
    }

    /// Prune explorer/indexer history older than `keep_from_mc_seqno`
    /// (exclusive) to bound the append-only history tables. The DNS-history and
    /// explorer block tables are keyed by the masterchain seqno at which the row
    /// was observed; explorer transactions carry no such column and are pruned
    /// referentially, through the blocks being pruned. The
    /// caller passes `published_mc_seqno - retention_window`: the watermark of
    /// what is actually published, never the remote chain tip, so an indexer
    /// far behind the tip cannot prune what it has only just scanned. A window
    /// of 0 disables pruning (the caller does not invoke this). Scanner
    /// progress lives in `canonical_shard_frontier`, which is never pruned.
    /// Returns the number of rows removed.
    pub fn prune_history(&self, keep_from_mc_seqno: u32) -> anyhow::Result<usize> {
        let conn = self.lock()?;
        let mut removed = 0usize;
        removed += conn.execute(
            "DELETE FROM dns_domain_history WHERE observed_mc_seqno < ?1",
            params![keep_from_mc_seqno],
        )?;
        // Explorer transactions have no observed_mc_seqno; they are dropped
        // through the blocks about to be pruned, before those blocks go, so
        // transactions cannot outlive their block. Every writer inserts and
        // deletes a block's transactions in the same transaction as the block
        // row, so no transaction exists without its block to be swept here.
        removed = removed.saturating_add(
            conn.execute(DELETE_TRANSACTIONS_OBSERVED_BELOW, params![keep_from_mc_seqno])?,
        );
        removed = removed.saturating_add(
            conn.execute(DELETE_BLOCKS_OBSERVED_BELOW, params![keep_from_mc_seqno])?,
        );
        if removed > 0 {
            // Return the freed pages to the OS (no-op unless auto_vacuum is
            // incremental for this database).
            conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(removed)
    }

    fn init_schema(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS indexer_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS indexed_contracts (
                address TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                creator TEXT,
                counterparty TEXT,
                status TEXT,
                deadline INTEGER,
                last_seqno INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                dto_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_indexed_contracts_kind
                ON indexed_contracts(kind);
            CREATE INDEX IF NOT EXISTS idx_indexed_contracts_kind_address
                ON indexed_contracts(kind, address);
            CREATE TABLE IF NOT EXISTS indexer_dns_recheck (
                seq INTEGER PRIMARY KEY,
                address TEXT NOT NULL UNIQUE,
                judged_mc_seqno INTEGER NOT NULL,
                judged_collection TEXT,
                last_block_seqno INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS service_request_lifecycle (
                service_address TEXT NOT NULL,
                request_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                dto_json TEXT NOT NULL,
                PRIMARY KEY(service_address, request_id)
            );
            CREATE INDEX IF NOT EXISTS idx_service_request_status
                ON service_request_lifecycle(service_address, status);",
        )?;
        conn.execute_batch(EXPLORER_SCHEMA)?;
        conn.execute_batch(EXPLORER_ORDER_INDEX_SCHEMA)?;
        conn.execute_batch(NOMINATOR_LEDGER_SCHEMA)?;
        conn.execute_batch(DNS_HISTORY_SCHEMA)?;
        conn.execute_batch(CANONICAL_PUBLICATION_SCHEMA)?;
        conn.execute_batch(TRAVERSAL_SCHEMA)?;
        conn.execute_batch(ADDRESS_REFRESH_SCHEMA)?;
        ledger::ensure_ledger_state(conn)?;
        Ok(())
    }

    /// The connection, with no transaction left open by an earlier caller.
    ///
    /// An outermost savepoint whose commit fails (another process reads the
    /// database, the disk is full) undoes its changes but stays open when it is
    /// dropped. The connection would keep its file lock, and every later write
    /// would fail or join that transaction and never be committed. Every
    /// transaction ends before its lock is released, so one that is open here
    /// is such a leftover, whose caller already got the error.
    fn lock(&self) -> anyhow::Result<std::sync::MutexGuard<'_, Connection>> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("indexer store lock poisoned"))?;
        if !self.staged_replay && !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK")?;
            tracing::warn!(target: "indexer", "rolled back a transaction that failed to commit");
        }
        Ok(conn)
    }

    /// The last completely assembled masterchain height, with its full
    /// identity. `None` until the first height is published.
    pub fn canonical_state(&self) -> anyhow::Result<Option<MasterchainCheckpoint>> {
        let conn = self.lock()?;
        read_canonical_state(&conn)
    }

    /// Published masterchain seqno, `0` before anything is published.
    pub fn published_mc_seqno(&self) -> anyhow::Result<u32> {
        Ok(self.canonical_state()?.map_or(0, |state| state.seqno))
    }

    /// Records [`CURRENT_SCHEMA_VERSION`] on a fresh database, or runs any
    /// pending [`MIGRATIONS`] to bring an older one forward. A version newer
    /// than this binary supports fails outright -- an older binary opening a
    /// database written by a future one is never safe to silently proceed
    /// with. Each migration step runs in its own transaction together with
    /// the stored version update, so a failure partway through a multi-step
    /// chain leaves the database exactly at the last version that was
    /// actually reached -- neither silently marked as fully migrated nor
    /// holding half of the failed step's changes.
    fn ensure_schema_version(conn: &Connection) -> anyhow::Result<()> {
        Self::ensure_schema_version_against(conn, CURRENT_SCHEMA_VERSION, MIGRATIONS)
    }

    /// The actual logic, with `current`/`migrations` as parameters rather
    /// than reading the module constants directly, so tests can exercise
    /// the "old version with a missing migration step" branch without
    /// needing a real second schema version to exist yet.
    fn ensure_schema_version_against(
        conn: &Connection,
        current: i64,
        migrations: &[fn(&Connection) -> rusqlite::Result<()>],
    ) -> anyhow::Result<()> {
        let existing: Option<String> = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |row| {
                row.get(0)
            })
            .optional()?;
        let mut version = match existing.as_deref().map(str::parse::<i64>) {
            None => {
                // Fresh database: `init_schema` just created the current
                // layout directly, so it's already at the current version.
                conn.execute(
                    "INSERT INTO indexer_meta (key, value) VALUES ('schema_version', ?1)",
                    params![current.to_string()],
                )?;
                return Ok(());
            }
            Some(Ok(v)) => v,
            Some(Err(_)) => anyhow::bail!("indexer database has a corrupt schema_version value"),
        };
        if version < 1 {
            anyhow::bail!("indexer database has an invalid schema_version {version}");
        }
        if version > current {
            anyhow::bail!(
                "indexer database schema version {version} is newer than this binary supports \
                 ({current}) -- upgrade tosctl"
            );
        }
        while version < current {
            let migration = migrations.get((version - 1) as usize).ok_or_else(|| {
                anyhow::anyhow!(
                    "indexer database schema version {version} has no migration path to \
                     {current} -- delete the indexer database file to rebuild from genesis, \
                     or pin the binary version that wrote it"
                )
            })?;
            let next = version.checked_add(1).ok_or_else(|| {
                anyhow::anyhow!("indexer database schema version {version} cannot advance")
            })?;
            // One step and its version bump commit together; a failing step
            // rolls back whatever it had already changed.
            let tx = conn.unchecked_transaction()?;
            migration(&tx)?;
            tx.execute(
                "UPDATE indexer_meta SET value = ?1 WHERE key = 'schema_version'",
                params![next.to_string()],
            )?;
            tx.commit()?;
            version = next;
        }
        Ok(())
    }

    /// Last seqno fully scanned for the given shard key (e.g.
    /// `"-1:-9223372036854775808"` for the masterchain, or
    /// `"0:9223372036854775808"` for workchain 0's shard). `0` means "never
    /// scanned" -- the caller starts from seqno 1 (genesis). Shard block
    /// seqnos advance independently of the masterchain's, so each shard is
    /// checkpointed separately.
    /// A missing checkpoint (never scanned) and a corrupt one (unparseable
    /// stored value) both fall back to `0` -- the safe behavior in both
    /// cases is "rescan this shard from genesis" -- but the two are
    /// distinguished in the log, since a corrupt value on an
    /// already-populated database is worth an operator's attention (a full
    /// rescan is redundant work, not silent data loss, so this is a
    /// deliberate fail-safe rather than a fail-closed).
    pub fn checkpoint(&self, shard_key: &str) -> anyhow::Result<u32> {
        let conn = self.lock()?;
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM indexer_meta WHERE key = ?1",
                params![format!("checkpoint:{shard_key}")],
                |row| row.get(0),
            )
            .optional()?;
        match value {
            None => Ok(0),
            Some(v) => match v.parse() {
                Ok(seqno) => Ok(seqno),
                Err(_) => {
                    tracing::warn!(
                        target: "indexer",
                        shard = %shard_key,
                        raw_value = %v,
                        "corrupt checkpoint value, falling back to a full rescan from genesis",
                    );
                    Ok(0)
                }
            },
        }
    }

    pub fn set_checkpoint(&self, shard_key: &str, seqno: u32) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO indexer_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![format!("checkpoint:{shard_key}"), seqno.to_string()],
        )?;
        Ok(())
    }

    /// The `.tos` zone at the published checkpoint as last evaluated, as the
    /// serialized status the DNS zone resolver wrote. `None` until then.
    pub fn dns_zone_status_json(&self) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row("SELECT value FROM indexer_meta WHERE key = 'dns_zone_status'", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(Into::into)
    }

    pub fn set_dns_zone_status_json(&self, status_json: &str) -> anyhow::Result<()> {
        let conn = self.lock()?;
        upsert_meta(&conn, "dns_zone_status", status_json)?;
        Ok(())
    }

    /// The last fact a `.tos` zone evaluation for a Domain Item established,
    /// which may be about an older checkpoint than the published one. Kept apart from the
    /// reported status so that neither overwrites the other.
    pub fn dns_zone_item_status_json(&self) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM indexer_meta WHERE key = 'dns_zone_item_status'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_dns_zone_item_status_json(&self, status_json: &str) -> anyhow::Result<()> {
        let conn = self.lock()?;
        upsert_meta(&conn, "dns_zone_item_status", status_json)?;
        Ok(())
    }

    /// How far unclassified addresses have been queued again for the `.tos`
    /// zone that last resolved, as the DNS zone resolver serialized it.
    pub fn dns_zone_catch_up_json(&self) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM indexer_meta WHERE key = 'dns_zone_catch_up'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_dns_zone_catch_up_json(&self, json: &str) -> anyhow::Result<()> {
        let conn = self.lock()?;
        upsert_meta(&conn, "dns_zone_catch_up", json)?;
        Ok(())
    }

    /// Writes one `indexer_meta` row directly, as another build would have.
    #[cfg(test)]
    pub(crate) fn set_meta_for_test(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let conn = self.lock()?;
        upsert_meta(&conn, key, value)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn meta_for_test(&self, key: &str) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row("SELECT value FROM indexer_meta WHERE key = ?1", params![key], |row| {
            row.get(0)
        })
        .optional()
        .map_err(Into::into)
    }

    /// The checkpoints at which a `.tos` zone read for a Domain Item failed,
    /// as the DNS zone resolver serialized them.
    pub fn dns_zone_unread_checkpoints_json(&self) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM indexer_meta WHERE key = 'dns_zone_unread_checkpoints'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_dns_zone_unread_checkpoints_json(&self, json: &str) -> anyhow::Result<()> {
        let conn = self.lock()?;
        upsert_meta(&conn, "dns_zone_unread_checkpoints", json)?;
        Ok(())
    }

    /// The block hash last recorded at this shard's checkpoint seqno, used
    /// to detect a reorg: if the chain later reports a *different* hash at
    /// that same seqno, the block the indexer already scanned was
    /// reorganized out from under it.
    pub fn checkpoint_block_hash(&self, shard_key: &str) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM indexer_meta WHERE key = ?1",
            params![format!("blockhash:{shard_key}")],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_checkpoint_block_hash(
        &self,
        shard_key: &str,
        block_hash: &str,
    ) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO indexer_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![format!("blockhash:{shard_key}"), block_hash],
        )?;
        Ok(())
    }

    /// Returns every valid shard checkpoint in deterministic shard-key
    /// order. Corrupt values are omitted (and separately warned about by
    /// [`Self::checkpoint`]) rather than being exposed as made-up progress.
    pub fn checkpoints(&self) -> anyhow::Result<Vec<IndexerCheckpoint>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT substr(key, 12), value FROM indexer_meta
             WHERE key LIKE 'checkpoint:%' ORDER BY key",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let shard_key: String = row.get(0)?;
                let raw: String = row.get(1)?;
                Ok((shard_key, raw))
            })?
            .filter_map(|row| match row {
                Ok((shard_key, raw)) => {
                    raw.parse::<u32>().ok().map(|seqno| Ok(IndexerCheckpoint { shard_key, seqno }))
                }
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Atomically records a block identity and every transaction short-ID
    /// returned for it. Replaying the same block is idempotent.
    pub fn index_explorer_block(
        &self,
        block: &ExplorerBlockRecord,
        transactions: &[ExplorerTransactionRecord],
    ) -> anyhow::Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO explorer_blocks
                (workchain, shard, seqno, root_hash, file_hash, gen_utime, indexed_at,
                 observed_mc_seqno)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(workchain, shard, seqno) DO UPDATE SET
                root_hash = excluded.root_hash,
                file_hash = excluded.file_hash,
                gen_utime = excluded.gen_utime,
                indexed_at = excluded.indexed_at,
                observed_mc_seqno = excluded.observed_mc_seqno",
            params![
                block.workchain,
                block.shard,
                block.seqno,
                block.root_hash,
                block.file_hash,
                block.gen_utime,
                block.indexed_at as i64,
                block.observed_mc_seqno,
            ],
        )?;
        // Replacing a block after a reorg must also remove transaction
        // identities that existed only in the old version of that block.
        tx.execute(
            "DELETE FROM explorer_transactions
             WHERE workchain = ?1 AND shard = ?2 AND seqno = ?3",
            params![block.workchain, block.shard, block.seqno],
        )?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO explorer_transactions
                    (hash, account, lt, workchain, shard, seqno, fee, in_msg_hash, indexed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(hash) DO UPDATE SET
                    account = excluded.account,
                    lt = excluded.lt,
                    workchain = excluded.workchain,
                    shard = excluded.shard,
                    seqno = excluded.seqno,
                    fee = excluded.fee,
                    in_msg_hash = excluded.in_msg_hash,
                    indexed_at = excluded.indexed_at",
            )?;
            for record in transactions {
                statement.execute(params![
                    record.hash,
                    record.account,
                    record.lt.to_string(),
                    record.workchain,
                    record.shard,
                    record.seqno,
                    record.fee,
                    record.in_msg_hash,
                    record.indexed_at as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes explorer identities from a reorganized suffix. Contract
    /// state is refreshed by the normal re-scan; transaction/block search
    /// must additionally forget identities that no longer exist.
    pub fn rewind_explorer(
        &self,
        workchain: i32,
        shard: i64,
        from_seqno: u32,
    ) -> anyhow::Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM explorer_transactions
             WHERE workchain = ?1 AND shard = ?2 AND seqno >= ?3",
            params![workchain, shard, from_seqno],
        )?;
        tx.execute(
            "DELETE FROM explorer_blocks
             WHERE workchain = ?1 AND shard = ?2 AND seqno >= ?3",
            params![workchain, shard, from_seqno],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes every shard block that was made canonical by a masterchain
    /// suffix. This is the topology-aware counterpart to a masterchain
    /// reorg rewind and removes retired split/merge branches as well.
    pub fn rewind_masterchain_observations(&self, from_mc_seqno: u32) -> anyhow::Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(DELETE_TRANSACTIONS_OBSERVED_FROM, params![from_mc_seqno])?;
        tx.execute(DELETE_BLOCKS_OBSERVED_FROM, params![from_mc_seqno])?;
        tx.commit()?;
        Ok(())
    }

    /// The highest new-request id ever scanned for a service, kept as one
    /// meta row per service. Ids probed and found absent are deliberately
    /// NOT stored as lifecycle rows -- a contract reporting a fabricated
    /// counter would otherwise grow the table by one batch of dead rows per
    /// visit -- so the scan position must survive on its own.
    pub fn service_scan_high_water(&self, service_address: &str) -> anyhow::Result<Option<u64>> {
        let conn = self.lock()?;
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM indexer_meta WHERE key = ?1",
                params![format!("svc-scan:{service_address}")],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
    }

    pub fn set_service_scan_high_water(
        &self,
        service_address: &str,
        high_water: u64,
    ) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO indexer_meta (key, value) VALUES (?1, ?2)",
            params![format!("svc-scan:{service_address}"), high_water.to_string()],
        )?;
        Ok(())
    }

    /// Clears all chain-derived state after a confirmed masterchain reorg.
    /// A full replay is intentionally conservative: contract snapshots and
    /// lifecycle evidence may also have originated on a retired branch and
    /// cannot be repaired safely from a short explorer-only rewind. The
    /// nominator ledger is marked for a genesis rebuild in the same
    /// transaction, so its totals stop being served immediately.
    pub fn reset_canonical_index(&self) -> anyhow::Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM explorer_transactions", [])?;
        tx.execute("DELETE FROM explorer_blocks", [])?;
        tx.execute("DELETE FROM indexed_contracts", [])?;
        tx.execute("DELETE FROM service_request_lifecycle", [])?;
        tx.execute("DELETE FROM dns_domain_history", [])?;
        // Verdicts about Items of the replaced history, and how far the
        // indexer had caught up with it, describe none of the new one.
        tx.execute("DELETE FROM indexer_dns_recheck", [])?;
        tx.execute("DELETE FROM indexer_meta WHERE key = 'dns_zone_catch_up'", [])?;
        for table in CANONICAL_PROGRESS_TABLES {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        // Totals built on the replaced history stop being servable in the
        // same transaction that forgets that history.
        ledger::mark_rebuild_required(&tx)?;
        tx.execute(
            "DELETE FROM indexer_meta
             WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%' OR key LIKE 'filehash:%'
                OR key LIKE 'svc-scan:%'",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// File-backed store for tests that simulate a process restart by
    /// dropping and reopening it. Commits stay atomic across a process
    /// crash; only the OS-crash fsync barrier is relaxed to keep tests fast.
    #[cfg(test)]
    pub(crate) fn open_for_tests(path: &Path) -> anyhow::Result<Self> {
        let store = Self::open(path)?;
        store.lock()?.execute_batch("PRAGMA synchronous = OFF;")?;
        Ok(store)
    }

    /// Every explorer row, published or hidden: `(blocks, transactions)`.
    #[cfg(test)]
    pub(crate) fn raw_explorer_row_counts(&self) -> anyhow::Result<(i64, i64)> {
        let conn = self.lock()?;
        Ok((
            conn.query_row("SELECT COUNT(*) FROM explorer_blocks", [], |row| row.get(0))?,
            conn.query_row("SELECT COUNT(*) FROM explorer_transactions", [], |row| row.get(0))?,
        ))
    }

    /// Raw transaction presence, published or hidden.
    #[cfg(test)]
    pub(crate) fn raw_transaction_exists(&self, hash: &str) -> anyhow::Result<bool> {
        let conn = self.lock()?;
        Ok(conn
            .query_row("SELECT 1 FROM explorer_transactions WHERE hash = ?1", params![hash], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    /// Declares everything up to `seqno` published, for tests that seed
    /// explorer rows directly instead of running the scanner.
    #[cfg(test)]
    pub(crate) fn publish_through_for_tests(&self, seqno: u32) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO indexer_canonical_state
                (id, published_mc_seqno, published_mc_root_hash, published_mc_file_hash)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET published_mc_seqno = excluded.published_mc_seqno,
                published_mc_root_hash = excluded.published_mc_root_hash,
                published_mc_file_hash = excluded.published_mc_file_hash",
            params![seqno, "00".repeat(32), "00".repeat(32)],
        )?;
        Ok(())
    }

    /// Stores the masterchain block of a checkpoint that
    /// [`Self::publish_through_for_tests`] declared published.
    #[cfg(test)]
    pub(crate) fn record_published_block_for_tests(
        &self,
        seqno: u32,
        gen_utime: u32,
    ) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO explorer_blocks
                (workchain, shard, seqno, root_hash, file_hash, gen_utime, indexed_at, observed_mc_seqno)
             VALUES (-1, ?1, ?2, ?3, ?3, ?4, 0, ?2)",
            params![i64::MIN, seqno, "00".repeat(32), gen_utime],
        )?;
        Ok(())
    }

    pub fn record_dns_domain_history(&self, record: &DnsDomainHistoryRecord) -> anyhow::Result<()> {
        anyhow::ensure!(
            record.root_hash.as_ref().is_some_and(|hash| !hash.is_empty())
                && record.file_hash.as_ref().is_some_and(|hash| !hash.is_empty()),
            "DNS history requires a full masterchain checkpoint"
        );
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO dns_domain_history(address,account_seqno,observed_mc_seqno,observed_at,dto_json,root_hash,file_hash)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(address,observed_mc_seqno) DO UPDATE SET
               account_seqno=excluded.account_seqno,observed_at=excluded.observed_at,
               dto_json=excluded.dto_json,root_hash=excluded.root_hash,file_hash=excluded.file_hash",
            params![record.address, record.account_seqno, record.observed_mc_seqno, record.observed_at, record.dto_json, record.root_hash, record.file_hash],
        )?;
        Ok(())
    }

    pub fn dns_domain_history(
        &self,
        after_mc_seqno: u32,
        after_address: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<DnsDomainHistoryRecord>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT h.address,h.account_seqno,h.observed_mc_seqno,h.observed_at,h.dto_json,
                    h.root_hash,h.file_hash
             FROM dns_domain_history h
             WHERE h.observed_mc_seqno>?1
                OR (h.observed_mc_seqno=?1 AND h.address>?2)
             ORDER BY h.observed_mc_seqno,h.address LIMIT ?3",
        )?;
        let rows = statement.query_map(params![after_mc_seqno, after_address, limit], |row| {
            Ok(DnsDomainHistoryRecord {
                address: row.get(0)?,
                account_seqno: row.get(1)?,
                observed_mc_seqno: row.get(2)?,
                observed_at: row.get::<_, i64>(3)? as u64,
                dto_json: row.get(4)?,
                root_hash: row.get(5)?,
                file_hash: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Published masterchain block at `seqno`; a pending height is invisible.
    pub fn masterchain_block(&self, seqno: u32) -> anyhow::Result<Option<ExplorerBlockRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT b.workchain, b.shard, b.seqno, b.root_hash, b.file_hash, b.gen_utime,
                    (SELECT COUNT(*) FROM explorer_transactions t
                     WHERE t.workchain=b.workchain AND t.shard=b.shard AND t.seqno=b.seqno),
                    b.indexed_at, b.observed_mc_seqno
             FROM published_explorer_blocks b WHERE b.workchain=-1 AND b.seqno=?1",
            params![seqno],
            row_to_explorer_block,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Raw row lookup, published or not. Internal diagnostics and tests only;
    /// public reads go through the published views.
    pub fn explorer_block_root(
        &self,
        workchain: i32,
        shard: i64,
        seqno: u32,
    ) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT root_hash FROM explorer_blocks
             WHERE workchain = ?1 AND shard = ?2 AND seqno = ?3",
            params![workchain, shard, seqno],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// A transaction is public only through a published block.
    pub fn explorer_transaction(
        &self,
        hash: &str,
    ) -> anyhow::Result<Option<ExplorerTransactionRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT t.hash, t.account, t.lt, t.workchain, t.shard, t.seqno,
                    t.block_gen_utime, t.indexed_at, t.fee, t.in_msg_hash
             FROM published_explorer_transactions t
             WHERE t.hash = ?1",
            params![hash],
            row_to_explorer_transaction,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn explorer_block_by_hash(
        &self,
        hash: &str,
    ) -> anyhow::Result<Option<ExplorerBlockRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT b.workchain, b.shard, b.seqno, b.root_hash, b.file_hash, b.gen_utime,
                    (SELECT COUNT(*) FROM explorer_transactions t
                     WHERE t.workchain = b.workchain AND t.shard = b.shard AND t.seqno = b.seqno),
                    b.indexed_at, b.observed_mc_seqno
             FROM published_explorer_blocks b WHERE b.root_hash = ?1 OR b.file_hash = ?1 LIMIT 1",
            params![hash],
            row_to_explorer_block,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Lists every indexed block newest-first across all observed shards.
    /// The transaction count is computed from the same durable index so the
    /// explorer never needs one node RPC round-trip per table row.
    pub fn list_explorer_blocks(
        &self,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<(Vec<ExplorerBlockRecord>, usize)> {
        let offset = i64::try_from(offset)?;
        let limit = i64::try_from(limit)?;
        let conn = self.lock()?;
        let total = usize::try_from(conn.query_row(
            "SELECT COUNT(*) FROM published_explorer_blocks",
            [],
            |row| row.get::<_, i64>(0),
        )?)?;
        // The ORDER BY matches `idx_explorer_blocks_gen_utime` exactly so the
        // sort is an index walk, not a full-table sort per request.
        let mut stmt = conn.prepare(
            "SELECT b.workchain, b.shard, b.seqno, b.root_hash, b.file_hash, b.gen_utime,
                    (SELECT COUNT(*) FROM explorer_transactions t
                     WHERE t.workchain = b.workchain AND t.shard = b.shard AND t.seqno = b.seqno),
                    b.indexed_at, b.observed_mc_seqno
             FROM published_explorer_blocks b
             ORDER BY b.gen_utime DESC, b.seqno DESC, b.workchain, b.shard
             LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt
            .query_map(params![limit, offset], row_to_explorer_block)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total))
    }

    /// Lists indexed transaction identities newest-first. `account = None`
    /// yields the network-wide feed; an address yields its complete indexed
    /// history. The returned total is computed before pagination.
    pub fn list_explorer_transactions(
        &self,
        account: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<(Vec<ExplorerTransactionRecord>, usize)> {
        let offset = i64::try_from(offset)?;
        let limit = i64::try_from(limit)?;
        let conn = self.lock()?;
        let (where_sql, account_param) =
            if account.is_some() { (" WHERE account = ?1", account) } else { ("", None) };
        let total = usize::try_from(if let Some(account) = account_param {
            conn.query_row(
                "SELECT COUNT(*) FROM published_explorer_transactions WHERE account = ?1",
                params![account],
                |row| row.get::<_, i64>(0),
            )?
        } else {
            conn.query_row("SELECT COUNT(*) FROM published_explorer_transactions", [], |row| {
                row.get::<_, i64>(0)
            })?
        })?;
        // Sorted on the transaction's own columns (matching
        // `idx_explorer_transactions_order` exactly for the network-wide
        // feed, and the `account` index's `seqno DESC` prefix for account
        // history) rather than the joined block's `gen_utime`, which no index
        // can serve. Observable ordering difference versus the older
        // gen_utime sort: same-seqno blocks in different shards group by
        // seqno instead of block time. A transaction without a published
        // block is not listed at all.
        let sql = format!(
            "SELECT t.hash, t.account, t.lt, t.workchain, t.shard, t.seqno,
                    t.block_gen_utime, t.indexed_at, t.fee, t.in_msg_hash
             FROM published_explorer_transactions t{where_sql}
             ORDER BY t.seqno DESC, length(t.lt) DESC, t.lt DESC, t.hash
             LIMIT ?{} OFFSET ?{}",
            if account.is_some() { 2 } else { 1 },
            if account.is_some() { 3 } else { 2 },
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = if let Some(account) = account {
            stmt.query_map(params![account, limit, offset], row_to_explorer_transaction)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![limit, offset], row_to_explorer_transaction)?
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok((rows, total))
    }

    /// Lists transaction identities belonging to one exact block. Logical
    /// times are decimal strings in SQLite so ordering uses length first to
    /// preserve unsigned 64-bit numeric order without integer overflow.
    pub fn list_explorer_block_transactions(
        &self,
        workchain: i32,
        shard: i64,
        seqno: u32,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<(Vec<ExplorerTransactionRecord>, usize)> {
        let offset = i64::try_from(offset)?;
        let limit = i64::try_from(limit)?;
        let conn = self.lock()?;
        let total = usize::try_from(conn.query_row(
            "SELECT COUNT(*) FROM published_explorer_transactions
             WHERE workchain = ?1 AND shard = ?2 AND seqno = ?3",
            params![workchain, shard, seqno],
            |row| row.get::<_, i64>(0),
        )?)?;
        let mut stmt = conn.prepare(
            "SELECT t.hash, t.account, t.lt, t.workchain, t.shard, t.seqno,
                    t.block_gen_utime, t.indexed_at, t.fee, t.in_msg_hash
             FROM published_explorer_transactions t
             WHERE t.workchain = ?1 AND t.shard = ?2 AND t.seqno = ?3
             ORDER BY length(t.lt) DESC, t.lt DESC, t.hash
             LIMIT ?4 OFFSET ?5",
        )?;
        let rows = stmt
            .query_map(
                params![workchain, shard, seqno, limit, offset],
                row_to_explorer_transaction,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total))
    }

    pub fn explorer_stats(&self) -> anyhow::Result<ExplorerIndexStats> {
        let conn = self.lock()?;
        let count = |sql: &str| -> anyhow::Result<usize> {
            Ok(usize::try_from(conn.query_row(sql, [], |row| row.get::<_, i64>(0))?)?)
        };
        let blocks = count("SELECT COUNT(*) FROM published_explorer_blocks")?;
        let transactions = count("SELECT COUNT(*) FROM published_explorer_transactions")?;
        let contracts =
            count("SELECT COUNT(*) FROM indexed_contracts WHERE kind != 'unclassified'")?;
        let latest_indexed_at: Option<i64> =
            conn.query_row("SELECT MAX(indexed_at) FROM published_explorer_blocks", [], |row| {
                row.get(0)
            })?;
        Ok(ExplorerIndexStats {
            blocks,
            transactions,
            contracts,
            latest_indexed_at: latest_indexed_at.map(u64::try_from).transpose()?,
        })
    }

    /// `true` if this address has already been seen (classified or not),
    /// i.e. it does not need a fresh code-hash lookup.
    pub fn is_known(&self, address: &str) -> anyhow::Result<bool> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM indexed_contracts WHERE address = ?1",
                params![address],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Returns the stored `kind` for an already-known address, if any.
    pub fn kind_of(&self, address: &str) -> anyhow::Result<Option<String>> {
        let conn = self.lock()?;
        let kind: Option<String> = conn
            .query_row(
                "SELECT kind FROM indexed_contracts WHERE address = ?1",
                params![address],
                |row| row.get(0),
            )
            .optional()?;
        Ok(kind)
    }

    pub fn upsert(&self, record: &IndexedRecord) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO indexed_contracts
                (address, kind, creator, counterparty, status, deadline, last_seqno, updated_at, dto_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(address) DO UPDATE SET
                kind = excluded.kind,
                creator = excluded.creator,
                counterparty = excluded.counterparty,
                status = excluded.status,
                deadline = excluded.deadline,
                last_seqno = excluded.last_seqno,
                updated_at = excluded.updated_at,
                dto_json = excluded.dto_json",
            params![
                record.address,
                record.kind,
                record.creator,
                record.counterparty,
                record.status,
                record.deadline,
                record.last_seqno,
                record.updated_at,
                record.dto_json,
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, address: &str) -> anyhow::Result<Option<IndexedRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT address, kind, creator, counterparty, status, deadline, last_seqno, updated_at, dto_json
             FROM indexed_contracts WHERE address = ?1",
            params![address],
            row_to_record,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Lists records of a given `kind` matching `filters`, sorted by address
    /// for stable pagination, returning `(page, total_matching)`.
    pub fn list(
        &self,
        kind: &str,
        filters: &ListFilters<'_>,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<(Vec<IndexedRecord>, usize)> {
        let offset = i64::try_from(offset)?;
        let limit = i64::try_from(limit)?;
        let conn = self.lock()?;

        let mut where_clauses = vec!["kind = ?1".to_owned()];
        let mut bind: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(kind.to_owned())];

        if let Some(creator) = filters.creator {
            bind.push(Box::new(creator.to_owned()));
            where_clauses.push(format!("creator = ?{}", bind.len()));
        }
        if let Some(status) = filters.status {
            bind.push(Box::new(status.to_owned()));
            where_clauses.push(format!("status = ?{}", bind.len()));
        }
        if let Some(after) = filters.deadline_after {
            bind.push(Box::new(after as i64));
            where_clauses.push(format!("deadline > ?{}", bind.len()));
        }
        if let Some(before) = filters.deadline_before {
            bind.push(Box::new(before as i64));
            where_clauses.push(format!("deadline < ?{}", bind.len()));
        }
        let where_sql = where_clauses.join(" AND ");

        let total: usize = conn.query_row(
            &format!("SELECT COUNT(*) FROM indexed_contracts WHERE {where_sql}"),
            rusqlite::params_from_iter(bind.iter().map(|b| b.as_ref())),
            |row| row.get::<_, i64>(0),
        )? as usize;

        bind.push(Box::new(limit));
        let limit_idx = bind.len();
        bind.push(Box::new(offset));
        let offset_idx = bind.len();

        let sql = format!(
            "SELECT address, kind, creator, counterparty, status, deadline, last_seqno, updated_at, dto_json
             FROM indexed_contracts WHERE {where_sql}
             ORDER BY address LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind.iter().map(|b| b.as_ref())), row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total))
    }

    /// One depositor's standing in one pool, as attributed so far.
    /// Raw ledger rows for one depositor. Whether they may be served is
    /// decided by [`Self::nominator_ledger_report`].
    pub fn nominator_ledger_entries(
        &self,
        nominator_address: &str,
    ) -> anyhow::Result<Vec<NominatorLedgerRecord>> {
        let conn = self.lock()?;
        read_ledger_entries(&conn, nominator_address)
    }

    pub fn upsert_service_request(&self, record: &ServiceRequestRecord) -> anyhow::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO service_request_lifecycle
                (service_address, request_id, status, updated_at, dto_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(service_address, request_id) DO UPDATE SET
                status = excluded.status, updated_at = excluded.updated_at,
                dto_json = excluded.dto_json",
            params![
                record.service_address,
                record.request_id.to_string(),
                record.status,
                record.updated_at as i64,
                record.dto_json
            ],
        )?;
        Ok(())
    }

    pub fn service_request(
        &self,
        service_address: &str,
        request_id: u64,
    ) -> anyhow::Result<Option<ServiceRequestRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT service_address, request_id, status, updated_at, dto_json
             FROM service_request_lifecycle WHERE service_address = ?1 AND request_id = ?2",
            params![service_address, request_id.to_string()],
            |row| {
                Ok(ServiceRequestRecord {
                    service_address: row.get(0)?,
                    request_id: row.get::<_, String>(1)?.parse().map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    status: row.get(2)?,
                    updated_at: row.get::<_, i64>(3)? as u64,
                    dto_json: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// Returns the highest ID ever indexed plus only non-terminal rows that
    /// still need an on-chain refresh. IDs are TEXT to preserve all uint64
    /// values, so compute the maximum after lossless Rust parsing.
    pub fn service_requests_for_refresh(
        &self,
        service_address: &str,
    ) -> anyhow::Result<(Option<u64>, u64, Vec<ServiceRequestRecord>)> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT service_address, request_id, status, updated_at, dto_json
             FROM service_request_lifecycle WHERE service_address = ?1",
        )?;
        let rows = stmt
            .query_map(params![service_address], |row| {
                let raw: String = row.get(1)?;
                let request_id = raw.parse().map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(ServiceRequestRecord {
                    service_address: row.get(0)?,
                    request_id,
                    status: row.get(2)?,
                    updated_at: row.get::<_, i64>(3)? as u64,
                    dto_json: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let max_row_id = rows.iter().map(|r| r.request_id).max();
        drop(stmt);
        drop(conn);
        let scan_high_water = self.service_scan_high_water(service_address)?;
        let max_id = match (max_row_id, scan_high_water) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let stored = rows.len() as u64;
        let active = rows
            .into_iter()
            .filter(|r| matches!(r.status.as_str(), "pending" | "refundable"))
            .collect();
        Ok((max_id, stored, active))
    }
}

/// Writes a database exactly as a v10 binary left it: a ledger that looks
/// complete, explorer history and checkpoints, and no provenance anywhere.
#[cfg(test)]
pub(crate) fn write_v10_database_for_tests(path: &Path) -> anyhow::Result<()> {
    let conn = rusqlite::Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE indexer_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE indexed_contracts (address TEXT PRIMARY KEY, kind TEXT NOT NULL,
            creator TEXT, counterparty TEXT, status TEXT, deadline INTEGER,
            last_seqno INTEGER NOT NULL, updated_at INTEGER NOT NULL,
            dto_json TEXT NOT NULL);
         CREATE TABLE service_request_lifecycle (service_address TEXT NOT NULL,
            request_id TEXT NOT NULL, status TEXT NOT NULL, updated_at INTEGER NOT NULL,
            dto_json TEXT NOT NULL, PRIMARY KEY(service_address, request_id));
         CREATE TABLE nominator_ledger (pool_address TEXT NOT NULL,
            nominator_address TEXT NOT NULL,
            deposited_total INTEGER NOT NULL DEFAULT 0,
            rewarded_total INTEGER NOT NULL DEFAULT 0,
            unattributed_total INTEGER NOT NULL DEFAULT 0,
            last_amount INTEGER NOT NULL DEFAULT 0,
            last_pending INTEGER NOT NULL DEFAULT 0,
            last_pool_state INTEGER NOT NULL DEFAULT 0,
            first_seen_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
            PRIMARY KEY(pool_address, nominator_address));",
    )?;
    conn.execute_batch(EXPLORER_SCHEMA)?;
    conn.execute_batch(EXPLORER_ORDER_INDEX_SCHEMA)?;
    conn.execute_batch(DNS_HISTORY_SCHEMA)?;
    conn.execute_batch(
        "INSERT INTO indexer_meta VALUES ('schema_version', '10');
         INSERT INTO indexer_meta VALUES ('checkpoint:-1:-9223372036854775808', '900');
         INSERT INTO nominator_ledger (pool_address, nominator_address, deposited_total,
            rewarded_total, unattributed_total, last_amount, first_seen_at, updated_at)
            VALUES ('-1:aaaa', '0:1111', 1000, 250, 0, 1250, 1, 2);
         INSERT INTO explorer_blocks VALUES (-1, -9223372036854775808, 900, 'r', 'f', 1, 1, 900);",
    )?;
    Ok(())
}

fn read_ledger_entries(
    conn: &Connection,
    nominator_address: &str,
) -> anyhow::Result<Vec<NominatorLedgerRecord>> {
    let mut statement = conn.prepare(
        "SELECT pool_address, nominator_address, deposited_total, rewarded_total,
                unattributed_total, last_amount, last_pending, first_seen_at, updated_at,
                coverage_gap_count, last_mc_seqno, last_mc_root_hash, last_mc_file_hash
         FROM nominator_ledger
         WHERE nominator_address = ?1
         ORDER BY pool_address",
    )?;
    let rows = statement.query_map(params![nominator_address], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            [
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
            ],
            row.get::<_, Option<u32>>(10)?,
            row.get::<_, Option<String>>(11)?,
            row.get::<_, Option<String>>(12)?,
        ))
    })?;
    rows.map(|row| {
        let (pool_address, nominator_address, numbers, seqno, root_hash, file_hash) = row?;
        let [deposited, rewarded, unattributed, amount, pending, first_seen, updated, gaps] =
            numbers.map(u64::try_from);
        Ok(NominatorLedgerRecord {
            pool_address,
            nominator_address,
            deposited_total: deposited?,
            rewarded_total: rewarded?,
            unattributed_total: unattributed?,
            last_amount: amount?,
            last_pending: pending?,
            first_seen_at: first_seen?,
            updated_at: updated?,
            coverage_gap_count: gaps?,
            last_mc_seqno: seqno,
            last_mc_root_hash: root_hash,
            last_mc_file_hash: file_hash,
        })
    })
    .collect()
}

fn read_canonical_state(conn: &Connection) -> anyhow::Result<Option<MasterchainCheckpoint>> {
    conn.query_row(
        "SELECT published_mc_seqno, published_mc_root_hash, published_mc_file_hash
         FROM indexer_canonical_state WHERE id = 1",
        [],
        |row| {
            Ok(MasterchainCheckpoint {
                seqno: row.get(0)?,
                root_hash: row.get(1)?,
                file_hash: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

/// The watermark and compatibility-checkpoint half of a publication. Shard
/// checkpoints only move forward, so a retired shard keeps its last value.
fn write_publication(
    conn: &Connection,
    master_shard: i64,
    anchor: &MasterchainCheckpoint,
    shard_heads: &[BlockFullId],
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO indexer_canonical_state
            (id, published_mc_seqno, published_mc_root_hash, published_mc_file_hash)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
            published_mc_seqno = excluded.published_mc_seqno,
            published_mc_root_hash = excluded.published_mc_root_hash,
            published_mc_file_hash = excluded.published_mc_file_hash",
        params![anchor.seqno, anchor.root_hash, anchor.file_hash],
    )?;
    let master_key = format!("-1:{master_shard}");
    upsert_meta(conn, &format!("checkpoint:{master_key}"), &anchor.seqno.to_string())?;
    upsert_meta(conn, &format!("blockhash:{master_key}"), &anchor.root_hash)?;
    upsert_meta(conn, &format!("filehash:{master_key}"), &anchor.file_hash)?;
    for head in shard_heads.iter().filter(|head| head.seqno > 0) {
        let key = format!("{}:{}", head.workchain, head.shard);
        let current: Option<String> = conn
            .query_row(
                "SELECT value FROM indexer_meta WHERE key = ?1",
                params![format!("checkpoint:{key}")],
                |row| row.get(0),
            )
            .optional()?;
        let current = current.and_then(|value| value.parse::<u32>().ok()).unwrap_or(0);
        if head.seqno >= current {
            upsert_meta(conn, &format!("checkpoint:{key}"), &head.seqno.to_string())?;
            upsert_meta(conn, &format!("blockhash:{key}"), &head.root_hash)?;
            upsert_meta(conn, &format!("filehash:{key}"), &head.file_hash)?;
        }
    }
    Ok(())
}

fn upsert_meta(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO indexer_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedRecord> {
    Ok(IndexedRecord {
        address: row.get(0)?,
        kind: row.get(1)?,
        creator: row.get(2)?,
        counterparty: row.get(3)?,
        status: row.get(4)?,
        deadline: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        last_seqno: row.get(6)?,
        updated_at: row.get(7)?,
        dto_json: row.get(8)?,
    })
}

fn row_to_explorer_block(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExplorerBlockRecord> {
    Ok(ExplorerBlockRecord {
        workchain: row.get(0)?,
        shard: row.get(1)?,
        seqno: row.get(2)?,
        root_hash: row.get(3)?,
        file_hash: row.get(4)?,
        gen_utime: row.get(5)?,
        tx_count: row.get::<_, i64>(6)? as usize,
        indexed_at: row.get::<_, i64>(7)? as u64,
        observed_mc_seqno: row.get(8)?,
    })
}

fn row_to_explorer_transaction(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ExplorerTransactionRecord> {
    let raw_lt: String = row.get(2)?;
    let lt = raw_lt.parse().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(ExplorerTransactionRecord {
        hash: row.get(0)?,
        account: row.get(1)?,
        lt,
        workchain: row.get(3)?,
        shard: row.get(4)?,
        seqno: row.get(5)?,
        gen_utime: row.get(6)?,
        fee: row.get(8)?,
        in_msg_hash: row.get(9)?,
        indexed_at: row.get::<_, i64>(7)? as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        address: &str,
        kind: &str,
        creator: &str,
        status: &str,
        deadline: u64,
    ) -> IndexedRecord {
        IndexedRecord {
            address: address.to_owned(),
            kind: kind.to_owned(),
            creator: Some(creator.to_owned()),
            counterparty: None,
            status: Some(status.to_owned()),
            deadline: Some(deadline),
            last_seqno: 1,
            updated_at: 1000,
            dto_json: "{}".to_owned(),
        }
    }

    #[test]
    fn checkpoint_defaults_to_zero_and_round_trips() {
        let store = IndexerStore::open_in_memory().unwrap();
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 0);
        store.set_checkpoint("-1:-9223372036854775808", 42).unwrap();
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 42);
        store.set_checkpoint("-1:-9223372036854775808", 43).unwrap();
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 43);
    }

    #[test]
    fn a_corrupt_checkpoint_value_falls_back_to_zero_rather_than_erroring() {
        let store = IndexerStore::open_in_memory().unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO indexer_meta (key, value) VALUES ('checkpoint:0:1', 'not-a-number')",
                [],
            )
            .unwrap();
        }
        assert_eq!(
            store.checkpoint("0:1").unwrap(),
            0,
            "corrupt data must trigger a safe rescan, not a panic/error"
        );
    }

    #[test]
    fn checkpoints_are_independent_per_shard_key() {
        let store = IndexerStore::open_in_memory().unwrap();
        store.set_checkpoint("-1:-9223372036854775808", 10).unwrap();
        store.set_checkpoint("0:9223372036854775808", 7).unwrap();
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 10);
        assert_eq!(store.checkpoint("0:9223372036854775808").unwrap(), 7);
    }

    #[test]
    fn checkpoint_block_hash_defaults_to_none_and_round_trips() {
        let store = IndexerStore::open_in_memory().unwrap();
        assert_eq!(store.checkpoint_block_hash("-1:-9223372036854775808").unwrap(), None);
        store.set_checkpoint_block_hash("-1:-9223372036854775808", "hash-a").unwrap();
        assert_eq!(
            store.checkpoint_block_hash("-1:-9223372036854775808").unwrap(),
            Some("hash-a".to_owned())
        );
        store.set_checkpoint_block_hash("-1:-9223372036854775808", "hash-b").unwrap();
        assert_eq!(
            store.checkpoint_block_hash("-1:-9223372036854775808").unwrap(),
            Some("hash-b".to_owned())
        );
    }

    #[test]
    fn fresh_database_records_current_schema_version() {
        let store = IndexerStore::open_in_memory().unwrap();
        let conn = store.conn.lock().unwrap();
        let version: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION.to_string());
    }

    #[test]
    fn v9_head_only_index_is_replayed_instead_of_trusting_its_checkpoint() {
        let store = IndexerStore::open_in_memory().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch(
            "UPDATE indexer_meta SET value = '9' WHERE key = 'schema_version';
             INSERT INTO indexer_meta(key,value) VALUES('checkpoint:-1:-9223372036854775808','136');
             INSERT INTO indexer_meta(key,value) VALUES('checkpoint:0:-9223372036854775808','313');
             INSERT INTO indexer_meta(key,value) VALUES('svc-scan:0:old','42');
             INSERT INTO nominator_ledger(pool_address,nominator_address,first_seen_at,updated_at)
               VALUES('0:pool','0:owner',1,2);
             INSERT INTO explorer_blocks(workchain,shard,seqno,root_hash,file_hash,gen_utime,indexed_at,observed_mc_seqno)
               VALUES(0,-9223372036854775808,124,'old-root','old-file',1,1,57);
             INSERT INTO explorer_transactions(hash,account,lt,workchain,shard,seqno,indexed_at)
               VALUES('old-tx','0:old','1',0,-9223372036854775808,124,1);",
        ).unwrap();
        IndexerStore::ensure_schema_version(&conn).unwrap();
        for table in ["explorer_blocks", "explorer_transactions"] {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0, "stale {table} must be replayed from genesis");
        }
        let remaining: i64 = conn.query_row(
            "SELECT COUNT(*) FROM indexer_meta WHERE key LIKE 'checkpoint:%' OR key LIKE 'blockhash:%'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(remaining, 0);
        let retained: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nominator_ledger WHERE pool_address='0:pool'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, 1, "block replay cannot reconstruct historical ledger deltas");
        let service_cursor: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key='svc-scan:0:old'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(service_cursor, "42");
    }

    #[test]
    fn dns_checkpoint_migration_discards_height_only_history() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dns_domain_history (
                address TEXT NOT NULL, account_seqno INTEGER NOT NULL,
                observed_mc_seqno INTEGER NOT NULL, observed_at INTEGER NOT NULL,
                dto_json TEXT NOT NULL, PRIMARY KEY(address, observed_mc_seqno)
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO dns_domain_history
             (address,account_seqno,observed_mc_seqno,observed_at,dto_json)
             VALUES('0:old',1,7,8,'{}')",
            [],
        )
        .unwrap();
        migrate_dns_checkpoint_hashes(&conn).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM dns_domain_history", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let columns = conn
            .prepare("PRAGMA table_info(dns_domain_history)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(columns.iter().any(|name| name == "root_hash"));
        assert!(columns.iter().any(|name| name == "file_hash"));
    }

    #[test]
    fn ordering_index_migration_applies_from_the_previous_version() {
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        // Simulate a database written at the previous schema version, before
        // the ordering indexes existed.
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_explorer_blocks_gen_utime;
             DROP INDEX IF EXISTS idx_explorer_transactions_order;",
        )
        .unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '8')", [])
            .unwrap();

        IndexerStore::ensure_schema_version(&conn).unwrap();

        let version: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION.to_string());
        for index in ["idx_explorer_blocks_gen_utime", "idx_explorer_transactions_order"] {
            let found: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    params![index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, 1, "migration must create {index}");
        }
    }

    #[test]
    fn reopening_a_database_with_a_newer_schema_version_fails_loudly() {
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO indexer_meta (key, value) VALUES ('schema_version', ?1)",
            params![(CURRENT_SCHEMA_VERSION + 1).to_string()],
        )
        .unwrap();
        let err = IndexerStore::ensure_schema_version(&conn).unwrap_err();
        assert!(err.to_string().contains("newer than this binary supports"), "{err}");
    }

    #[test]
    fn reopening_a_database_with_an_invalid_schema_version_fails_loudly() {
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '0')", [])
            .unwrap();
        let err = IndexerStore::ensure_schema_version(&conn).unwrap_err();
        assert!(err.to_string().contains("invalid schema_version"), "{err}");
    }

    #[test]
    fn an_old_version_with_no_migration_step_available_fails_loudly() {
        // CURRENT_SCHEMA_VERSION is 1 with no real migrations yet, so this
        // exercises the "missing migration" branch against an injected
        // higher target version rather than waiting for a real v2 to exist.
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '1')", [])
            .unwrap();
        let err = IndexerStore::ensure_schema_version_against(&conn, 3, &[]).unwrap_err();
        assert!(err.to_string().contains("no migration path"), "{err}");
    }

    #[test]
    fn migrations_run_in_order_and_update_the_stored_version_after_each_step() {
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '1')", [])
            .unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('migration_log', '')", [])
            .unwrap();

        fn append_log(conn: &Connection, step: &str) {
            conn.execute(
                "UPDATE indexer_meta SET value = value || ?1 WHERE key = 'migration_log'",
                params![step],
            )
            .unwrap();
        }
        fn migrate_to_v2(conn: &Connection) -> rusqlite::Result<()> {
            append_log(conn, "1->2;");
            Ok(())
        }
        fn migrate_to_v3(conn: &Connection) -> rusqlite::Result<()> {
            append_log(conn, "2->3;");
            Ok(())
        }

        IndexerStore::ensure_schema_version_against(&conn, 3, &[migrate_to_v2, migrate_to_v3])
            .unwrap();

        let version: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, "3");
        let log: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'migration_log'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(log, "1->2;2->3;", "migrations must run in order, once each");
    }

    #[test]
    fn a_failing_migration_leaves_the_version_at_the_last_successfully_reached_step() {
        let conn = Connection::open_in_memory().unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '1')", [])
            .unwrap();

        fn migrate_ok(_conn: &Connection) -> rusqlite::Result<()> {
            Ok(())
        }
        fn migrate_fails(_conn: &Connection) -> rusqlite::Result<()> {
            Err(rusqlite::Error::SqliteSingleThreadedMode)
        }

        let result =
            IndexerStore::ensure_schema_version_against(&conn, 3, &[migrate_ok, migrate_fails]);
        assert!(result.is_err());

        let version: String = conn
            .query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, "2", "the successful first step must be durably recorded");
    }

    #[test]
    fn unknown_address_is_not_known() {
        let store = IndexerStore::open_in_memory().unwrap();
        assert!(!store.is_known("0:aaaa").unwrap());
        assert_eq!(store.get("0:aaaa").unwrap(), None);
    }

    #[test]
    fn upsert_then_get_round_trips_and_is_known() {
        let store = IndexerStore::open_in_memory().unwrap();
        let rec = record("0:aaaa", "task_escrow", "0:creator", "open", 100);
        store.upsert(&rec).unwrap();
        assert!(store.is_known("0:aaaa").unwrap());
        assert_eq!(store.kind_of("0:aaaa").unwrap(), Some("task_escrow".to_owned()));
        assert_eq!(store.get("0:aaaa").unwrap(), Some(rec));
    }

    #[test]
    fn upsert_overwrites_existing_row() {
        let store = IndexerStore::open_in_memory().unwrap();
        store.upsert(&record("0:aaaa", "task_escrow", "0:creator", "open", 100)).unwrap();
        let updated = record("0:aaaa", "task_escrow", "0:creator", "settled", 100);
        store.upsert(&updated).unwrap();
        assert_eq!(store.get("0:aaaa").unwrap(), Some(updated));
    }

    #[test]
    fn service_request_lifecycle_round_trips_full_u64_ids_and_transitions() {
        let store = IndexerStore::open_in_memory().unwrap();
        let mut rec = ServiceRequestRecord {
            service_address: "-1:service".into(),
            request_id: u64::MAX,
            status: "pending".into(),
            updated_at: 10,
            dto_json: r#"{"status":"pending"}"#.into(),
        };
        store.upsert_service_request(&rec).unwrap();
        assert_eq!(store.service_request("-1:service", u64::MAX).unwrap(), Some(rec.clone()));
        rec.status = "responded".into();
        rec.updated_at = 11;
        rec.dto_json = r#"{"status":"responded"}"#.into();
        store.upsert_service_request(&rec).unwrap();
        assert_eq!(store.service_request("-1:service", u64::MAX).unwrap(), Some(rec));
    }

    #[test]
    fn list_filters_by_kind_creator_status_and_deadline_range() {
        let store = IndexerStore::open_in_memory().unwrap();
        store.upsert(&record("0:a", "task_escrow", "0:creator1", "open", 100)).unwrap();
        store.upsert(&record("0:b", "task_escrow", "0:creator1", "settled", 200)).unwrap();
        store.upsert(&record("0:c", "task_escrow", "0:creator2", "open", 300)).unwrap();
        store.upsert(&record("0:d", "dispute", "0:creator1", "open", 400)).unwrap();

        let (rows, total) = store.list("task_escrow", &ListFilters::default(), 0, 10).unwrap();
        assert_eq!(total, 3);
        assert_eq!(rows.len(), 3);

        let filters = ListFilters { creator: Some("0:creator1"), ..Default::default() };
        let (rows, total) = store.list("task_escrow", &filters, 0, 10).unwrap();
        assert_eq!(total, 2);
        assert_eq!(rows.iter().map(|r| r.address.as_str()).collect::<Vec<_>>(), vec!["0:a", "0:b"]);

        let filters = ListFilters { status: Some("open"), ..Default::default() };
        let (rows, _) = store.list("task_escrow", &filters, 0, 10).unwrap();
        assert_eq!(rows.iter().map(|r| r.address.as_str()).collect::<Vec<_>>(), vec!["0:a", "0:c"]);

        let filters = ListFilters {
            deadline_after: Some(150),
            deadline_before: Some(350),
            ..Default::default()
        };
        let (rows, _) = store.list("task_escrow", &filters, 0, 10).unwrap();
        assert_eq!(rows.iter().map(|r| r.address.as_str()).collect::<Vec<_>>(), vec!["0:b", "0:c"]);
    }

    #[test]
    fn list_paginates_with_offset_and_limit() {
        let store = IndexerStore::open_in_memory().unwrap();
        for i in 0..5 {
            store
                .upsert(&record(&format!("0:{i}"), "task_escrow", "0:creator", "open", 100))
                .unwrap();
        }
        let (rows, total) = store.list("task_escrow", &ListFilters::default(), 1, 2).unwrap();
        assert_eq!(total, 5);
        assert_eq!(rows.iter().map(|r| r.address.as_str()).collect::<Vec<_>>(), vec!["0:1", "0:2"]);
    }

    #[test]
    fn unclassified_kind_is_stored_and_listed_separately() {
        let store = IndexerStore::open_in_memory().unwrap();
        let rec = IndexedRecord {
            address: "0:wallet".to_owned(),
            kind: "unclassified".to_owned(),
            creator: None,
            counterparty: None,
            status: None,
            deadline: None,
            last_seqno: 1,
            updated_at: 1,
            dto_json: "{}".to_owned(),
        };
        store.upsert(&rec).unwrap();
        assert_eq!(store.kind_of("0:wallet").unwrap(), Some("unclassified".to_owned()));
        let (rows, total) = store.list("task_escrow", &ListFilters::default(), 0, 10).unwrap();
        assert_eq!(total, 0);
        assert!(rows.is_empty());
    }

    fn explorer_block(seqno: u32) -> ExplorerBlockRecord {
        ExplorerBlockRecord {
            workchain: -1,
            shard: i64::MIN,
            seqno,
            root_hash: format!("root-{seqno}"),
            file_hash: format!("file-{seqno}"),
            gen_utime: 1_700_000_000 + seqno,
            tx_count: 1,
            indexed_at: 1_000 + u64::from(seqno),
            observed_mc_seqno: seqno,
        }
    }

    fn explorer_transaction(
        hash: &str,
        account: &str,
        lt: u64,
        seqno: u32,
    ) -> ExplorerTransactionRecord {
        ExplorerTransactionRecord {
            hash: hash.to_owned(),
            account: account.to_owned(),
            lt,
            workchain: -1,
            shard: i64::MIN,
            seqno,
            gen_utime: 1_700_000_000 + seqno,
            fee: Some("1000".to_owned()),
            in_msg_hash: Some(format!("msg-{hash}")),
            indexed_at: 1_000 + u64::from(seqno),
        }
    }

    #[test]
    fn explorer_index_resolves_hashes_and_preserves_full_u64_logical_time() {
        let store = IndexerStore::open_in_memory().unwrap();
        let block = explorer_block(7);
        let transaction = explorer_transaction("tx-seven", "-1:account", u64::MAX, 7);
        store.index_explorer_block(&block, std::slice::from_ref(&transaction)).unwrap();
        store.publish_through_for_tests(7).unwrap();

        assert_eq!(store.explorer_block_by_hash("root-7").unwrap(), Some(block.clone()));
        assert_eq!(store.explorer_block_by_hash("file-7").unwrap(), Some(block));
        assert_eq!(store.explorer_transaction("tx-seven").unwrap(), Some(transaction));
        assert_eq!(
            store.explorer_stats().unwrap(),
            ExplorerIndexStats {
                blocks: 1,
                transactions: 1,
                contracts: 0,
                latest_indexed_at: Some(1_007),
            }
        );
    }

    #[test]
    fn dns_history_is_checkpoint_bound_and_removed_by_reorg_reset() {
        let store = IndexerStore::open_in_memory().expect("store");
        assert!(
            store
                .record_dns_domain_history(&DnsDomainHistoryRecord {
                    address: "0:unbound".to_owned(),
                    account_seqno: 1,
                    observed_mc_seqno: 7,
                    observed_at: 1_700_000_000,
                    dto_json: "{}".to_owned(),
                    root_hash: None,
                    file_hash: None,
                })
                .is_err()
        );
        store
            .index_explorer_block(
                &ExplorerBlockRecord {
                    workchain: -1,
                    shard: i64::MIN,
                    seqno: 7,
                    root_hash: "root-seven".to_owned(),
                    file_hash: "file-seven".to_owned(),
                    gen_utime: 1_700_000_000,
                    tx_count: 0,
                    indexed_at: 1_700_000_001,
                    observed_mc_seqno: 7,
                },
                &[],
            )
            .expect("block");
        store
            .record_dns_domain_history(&DnsDomainHistoryRecord {
                address: "0:domain".to_owned(),
                account_seqno: 3,
                observed_mc_seqno: 7,
                observed_at: 1_700_000_000,
                dto_json: r#"{"name":"alice.tos"}"#.to_owned(),
                root_hash: Some("root-seven".to_owned()),
                file_hash: Some("file-seven".to_owned()),
            })
            .expect("DNS history");
        let rows = store.dns_domain_history(0, "", 10).expect("read DNS history");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].root_hash.as_deref(), Some("root-seven"));
        assert_eq!(rows[0].file_hash.as_deref(), Some("file-seven"));
        store.reset_canonical_index().expect("reorg reset");
        assert!(store.dns_domain_history(0, "", 10).expect("history after reset").is_empty());
    }

    #[test]
    fn prune_history_drops_rows_older_than_retention_window() {
        let store = IndexerStore::open_in_memory().expect("store");
        let mk_block = |seqno: u32| ExplorerBlockRecord {
            workchain: -1,
            shard: i64::MIN,
            seqno,
            root_hash: format!("root-{seqno}"),
            file_hash: format!("file-{seqno}"),
            gen_utime: 1_700_000_000,
            tx_count: 1,
            indexed_at: 1_700_000_001,
            observed_mc_seqno: seqno,
        };
        let mk_tx = |seqno: u32| ExplorerTransactionRecord {
            hash: format!("tx-{seqno}"),
            account: "0:acct".to_owned(),
            lt: seqno as u64,
            workchain: -1,
            shard: i64::MIN,
            seqno,
            gen_utime: 1_700_000_000,
            fee: None,
            in_msg_hash: None,
            indexed_at: 1_700_000_001,
        };
        // One old block/tx/dns row (mc seqno 10) and one recent (mc seqno 1000).
        store.index_explorer_block(&mk_block(10), &[mk_tx(10)]).expect("old block");
        store.index_explorer_block(&mk_block(1000), &[mk_tx(1000)]).expect("new block");
        for (addr, seqno) in [("0:old", 10u32), ("0:new", 1000u32)] {
            store
                .record_dns_domain_history(&DnsDomainHistoryRecord {
                    address: addr.to_owned(),
                    account_seqno: 1,
                    observed_mc_seqno: seqno,
                    observed_at: 1_700_000_000,
                    dto_json: "{}".to_owned(),
                    root_hash: Some(format!("root-{seqno}")),
                    file_hash: Some(format!("file-{seqno}")),
                })
                .expect("dns");
        }

        let count = |sql: &str| -> i64 {
            store.conn.lock().unwrap().query_row(sql, [], |row| row.get(0)).unwrap()
        };
        assert_eq!(count("SELECT COUNT(*) FROM explorer_blocks"), 2);
        assert_eq!(count("SELECT COUNT(*) FROM explorer_transactions"), 2);
        assert_eq!(count("SELECT COUNT(*) FROM dns_domain_history"), 2);

        // Retain from mc seqno 500: the seqno-10 rows go, the seqno-1000 rows stay.
        let removed = store.prune_history(500).expect("prune");
        assert!(removed >= 3, "old block + dns + tx must be pruned, removed={removed}");
        assert_eq!(count("SELECT COUNT(*) FROM explorer_blocks"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM explorer_transactions"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM dns_domain_history"), 1);
        assert!(store.explorer_block_root(-1, i64::MIN, 1000).expect("q").is_some());
        assert!(store.explorer_block_root(-1, i64::MIN, 10).expect("q").is_none());
    }

    #[test]
    fn replacing_a_block_removes_retired_transactions_and_preserves_rich_fields() {
        let store = IndexerStore::open_in_memory().unwrap();
        let original = explorer_transaction("tx-retired", "-1:alice", 10, 7);
        store.index_explorer_block(&explorer_block(7), &[original]).unwrap();

        let mut replacement_block = explorer_block(7);
        replacement_block.root_hash = "root-7-reorganized".into();
        replacement_block.observed_mc_seqno = 9;
        let mut replacement = explorer_transaction("tx-canonical", "-1:bob", 11, 7);
        replacement.fee = Some("424242".into());
        replacement.in_msg_hash = Some("message-canonical".into());
        store.index_explorer_block(&replacement_block, std::slice::from_ref(&replacement)).unwrap();
        store.publish_through_for_tests(9).unwrap();

        assert_eq!(store.explorer_transaction("tx-retired").unwrap(), None);
        assert_eq!(store.explorer_transaction("tx-canonical").unwrap(), Some(replacement));
        assert_eq!(
            store.explorer_block_by_hash("root-7-reorganized").unwrap(),
            Some(replacement_block)
        );
        assert_eq!(store.explorer_stats().unwrap().transactions, 1);
    }

    #[test]
    fn explorer_transaction_lists_are_newest_first_filtered_and_paginated() {
        let store = IndexerStore::open_in_memory().unwrap();
        store
            .index_explorer_block(
                &explorer_block(1),
                &[explorer_transaction("tx-a", "-1:alice", 10, 1)],
            )
            .unwrap();
        store
            .index_explorer_block(
                &explorer_block(2),
                &[
                    explorer_transaction("tx-b", "-1:bob", 20, 2),
                    explorer_transaction("tx-c", "-1:alice", 30, 2),
                ],
            )
            .unwrap();
        store.publish_through_for_tests(2).unwrap();

        let (all, total) = store.list_explorer_transactions(None, 0, 2).unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            all.iter().map(|row| row.hash.as_str()).collect::<Vec<_>>(),
            vec!["tx-c", "tx-b"]
        );
        let (alice, alice_total) =
            store.list_explorer_transactions(Some("-1:alice"), 0, 10).unwrap();
        assert_eq!(alice_total, 2);
        assert_eq!(
            alice.iter().map(|row| row.hash.as_str()).collect::<Vec<_>>(),
            vec!["tx-c", "tx-a"]
        );

        let (blocks, block_total) = store.list_explorer_blocks(0, 1).unwrap();
        assert_eq!(block_total, 2);
        assert_eq!(blocks[0].seqno, 2);
        assert_eq!(blocks[0].tx_count, 2);

        let (block_transactions, block_transaction_total) =
            store.list_explorer_block_transactions(-1, i64::MIN, 2, 0, 10).unwrap();
        assert_eq!(block_transaction_total, 2);
        assert_eq!(block_transactions.iter().map(|row| row.lt).collect::<Vec<_>>(), vec![30, 20]);
    }

    /// Every public read path, as one tuple, so a before/after comparison
    /// covers all of them at once.
    fn public_view(store: &IndexerStore) -> (usize, usize, usize, bool, bool, bool, usize, usize) {
        let (blocks, block_total) = store.list_explorer_blocks(0, 50).unwrap();
        let (txs, tx_total) = store.list_explorer_transactions(None, 0, 50).unwrap();
        let (_, account_total) =
            store.list_explorer_transactions(Some("-1:pending"), 0, 50).unwrap();
        let by_block_hash = store.explorer_block_by_hash("root-8").unwrap().is_some();
        let by_tx_hash = store.explorer_transaction("tx-pending").unwrap().is_some();
        let master = store.masterchain_block(8).unwrap().is_some();
        let (_, per_block_total) =
            store.list_explorer_block_transactions(-1, i64::MIN, 8, 0, 50).unwrap();
        let stats = store.explorer_stats().unwrap();
        assert_eq!(blocks.len(), block_total);
        assert_eq!(txs.len(), tx_total);
        assert_eq!(stats.blocks, block_total);
        assert_eq!(stats.transactions, tx_total);
        (
            block_total,
            tx_total,
            account_total,
            by_block_hash,
            by_tx_hash,
            master,
            per_block_total,
            stats.latest_indexed_at.map_or(0, |value| value as usize),
        )
    }

    #[test]
    fn pending_rows_are_invisible_on_every_public_path_until_published() {
        let store = IndexerStore::open_in_memory().unwrap();
        store
            .index_explorer_block(
                &explorer_block(7),
                &[explorer_transaction("tx-published", "-1:published", 1, 7)],
            )
            .unwrap();
        store.publish_through_for_tests(7).unwrap();
        // Height 8 is written but its masterchain batch is still assembling.
        store
            .index_explorer_block(
                &explorer_block(8),
                &[explorer_transaction("tx-pending", "-1:pending", 2, 8)],
            )
            .unwrap();

        assert_eq!(public_view(&store), (1, 1, 0, false, false, false, 0, 1_007));
        assert!(store.explorer_transaction("tx-published").unwrap().is_some());
        assert!(store.explorer_block_root(-1, i64::MIN, 8).unwrap().is_some(), "row is durable");

        store.publish_through_for_tests(8).unwrap();
        assert_eq!(public_view(&store), (2, 2, 1, true, true, true, 1, 1_008));
    }

    #[test]
    fn nothing_is_public_before_the_first_publication() {
        let store = IndexerStore::open_in_memory().unwrap();
        store
            .index_explorer_block(&explorer_block(1), &[explorer_transaction("tx-1", "-1:a", 1, 1)])
            .unwrap();
        assert_eq!(store.explorer_stats().unwrap().blocks, 0);
        assert_eq!(store.explorer_stats().unwrap().transactions, 0);
        assert!(store.explorer_transaction("tx-1").unwrap().is_none());
    }

    #[test]
    fn explorer_rewind_removes_only_the_reorganized_suffix() {
        let store = IndexerStore::open_in_memory().unwrap();
        for seqno in 1..=3 {
            store
                .index_explorer_block(
                    &explorer_block(seqno),
                    &[explorer_transaction(
                        &format!("tx-{seqno}"),
                        "-1:account",
                        u64::from(seqno),
                        seqno,
                    )],
                )
                .unwrap();
        }
        store.rewind_explorer(-1, i64::MIN, 2).unwrap();
        store.publish_through_for_tests(3).unwrap();

        assert!(store.explorer_block_by_hash("root-1").unwrap().is_some());
        assert!(store.explorer_transaction("tx-1").unwrap().is_some());
        assert!(store.explorer_block_by_hash("root-2").unwrap().is_none());
        assert!(store.explorer_transaction("tx-3").unwrap().is_none());
        assert_eq!(store.explorer_stats().unwrap().blocks, 1);
    }

    /// Every statement that deletes explorer rows by observing height.
    const PER_HEIGHT_DELETES: &[(&str, &str)] = &[
        ("transactions above", DELETE_TRANSACTIONS_OBSERVED_ABOVE),
        ("blocks above", DELETE_BLOCKS_OBSERVED_ABOVE),
        ("transactions from", DELETE_TRANSACTIONS_OBSERVED_FROM),
        ("blocks from", DELETE_BLOCKS_OBSERVED_FROM),
        ("transactions below", DELETE_TRANSACTIONS_OBSERVED_BELOW),
        ("blocks below", DELETE_BLOCKS_OBSERVED_BELOW),
    ];

    fn query_plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        statement
            .query_map(params![1u32], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn full_scans(plan: &[String]) -> Vec<&String> {
        plan.iter()
            .filter(|detail| {
                detail.contains("SCAN explorer_transactions")
                    || detail.contains("SCAN explorer_blocks")
            })
            .collect()
    }

    #[test]
    fn per_height_deletes_are_served_by_indexes() {
        let store = IndexerStore::open_in_memory().unwrap();
        let conn = store.conn.lock().unwrap();
        // The guard must be able to see a full scan: the correlated form
        // these statements replaced walks every transaction row.
        let correlated = query_plan(
            &conn,
            "DELETE FROM explorer_transactions WHERE EXISTS (
                SELECT 1 FROM explorer_blocks b
                WHERE b.workchain = explorer_transactions.workchain
                  AND b.shard = explorer_transactions.shard
                  AND b.seqno = explorer_transactions.seqno
                  AND b.observed_mc_seqno > ?1)",
        );
        assert!(!full_scans(&correlated).is_empty(), "control plan: {correlated:?}");
        for (name, sql) in PER_HEIGHT_DELETES {
            let plan = query_plan(&conn, sql);
            assert!(full_scans(&plan).is_empty(), "{name} scans a whole table: {plan:?}");
            assert!(
                plan.iter().any(|detail| detail.contains("idx_explorer_blocks_observed")),
                "{name} does not select blocks by observing height: {plan:?}"
            );
            if sql.contains("DELETE FROM explorer_transactions") {
                assert!(
                    plan.iter().any(|detail| detail.contains("idx_explorer_transactions_block")),
                    "{name} does not reach transactions through their block: {plan:?}"
                );
            }
        }
    }

    fn has_index(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
            params![name],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    fn schema_version(conn: &Connection) -> String {
        conn.query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn a_v13_database_gains_the_observation_index() {
        let downgrade = "DROP INDEX idx_explorer_blocks_observed;
             UPDATE indexer_meta SET value = '13' WHERE key = 'schema_version';";
        // The migration step alone adds the index.
        let store = IndexerStore::open_in_memory().unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(downgrade).unwrap();
            assert!(!has_index(&conn, "idx_explorer_blocks_observed"));
            IndexerStore::ensure_schema_version(&conn).unwrap();
            assert!(has_index(&conn, "idx_explorer_blocks_observed"));
            assert_eq!(schema_version(&conn), "14");
        }
        // A v13 file on disk is upgraded in place when it is opened, and keeps
        // its rows.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tosctl-indexer.db");
        {
            let store = IndexerStore::open(&path).unwrap();
            store.index_explorer_block(&explorer_block(7), &[]).unwrap();
            store.conn.lock().unwrap().execute_batch(downgrade).unwrap();
        }
        let store = IndexerStore::open(&path).unwrap();
        let conn = store.conn.lock().unwrap();
        assert!(has_index(&conn, "idx_explorer_blocks_observed"));
        assert_eq!(schema_version(&conn), CURRENT_SCHEMA_VERSION.to_string());
        let blocks: i64 =
            conn.query_row("SELECT COUNT(*) FROM explorer_blocks", [], |row| row.get(0)).unwrap();
        assert_eq!(blocks, 1);
    }

    /// A database from before the v4 to v5 step has explorer tables without
    /// `observed_mc_seqno`, `fee` and `in_msg_hash`. Opening it must run the
    /// migrations first and only then index the observation column; creating
    /// that index up front fails on the missing column and the store never
    /// opens.
    #[test]
    fn a_pre_v5_layout_reaches_the_current_schema_with_the_observation_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tosctl-indexer.db");
        drop(IndexerStore::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "DROP VIEW IF EXISTS published_explorer_blocks;
                 DROP VIEW IF EXISTS published_explorer_transactions;
                 DROP INDEX idx_explorer_blocks_observed;
                 ALTER TABLE explorer_blocks DROP COLUMN observed_mc_seqno;
                 ALTER TABLE explorer_transactions DROP COLUMN fee;
                 ALTER TABLE explorer_transactions DROP COLUMN in_msg_hash;
                 UPDATE indexer_meta SET value = '4' WHERE key = 'schema_version';",
            )
            .unwrap();
            let columns: Vec<String> = conn
                .prepare("SELECT name FROM pragma_table_info('explorer_blocks')")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(!columns.iter().any(|c| c == "observed_mc_seqno"));
        }
        let store = IndexerStore::open(&path).unwrap();
        let conn = store.conn.lock().unwrap();
        assert_eq!(schema_version(&conn), CURRENT_SCHEMA_VERSION.to_string());
        assert!(has_index(&conn, "idx_explorer_blocks_observed"));
    }

    /// Masterchain blocks 1..=5 observed at their own height, and a basechain
    /// block at seqno 2 observed at height 5, so a coordinate that differs only
    /// in workchain must not be confused with the masterchain block 2. Every
    /// block carries two transactions.
    fn store_with_observed_heights() -> IndexerStore {
        let store = IndexerStore::open_in_memory().unwrap();
        let mut blocks: Vec<ExplorerBlockRecord> = (1..=5).map(explorer_block).collect();
        let mut basechain = explorer_block(2);
        basechain.workchain = 0;
        basechain.root_hash = "root-basechain-2".into();
        basechain.file_hash = "file-basechain-2".into();
        basechain.observed_mc_seqno = 5;
        blocks.push(basechain);
        for block in &blocks {
            let transactions: Vec<_> = (0..2u64)
                .map(|index| {
                    let mut tx = explorer_transaction(
                        &format!("tx-{}-{}-{index}", block.workchain, block.seqno),
                        "-1:account",
                        index,
                        block.seqno,
                    );
                    tx.workchain = block.workchain;
                    tx
                })
                .collect();
            store.index_explorer_block(block, &transactions).unwrap();
        }
        store
    }

    /// Remaining blocks as `(workchain, seqno)` and transaction hashes.
    fn remaining_rows(store: &IndexerStore) -> (Vec<(i32, u32)>, Vec<String>) {
        let conn = store.conn.lock().unwrap();
        let blocks = conn
            .prepare("SELECT workchain, seqno FROM explorer_blocks ORDER BY workchain, seqno")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let transactions = conn
            .prepare("SELECT hash FROM explorer_transactions ORDER BY hash")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        (blocks, transactions)
    }

    fn expected_rows(blocks: &[(i32, u32)]) -> (Vec<(i32, u32)>, Vec<String>) {
        let mut blocks = blocks.to_vec();
        blocks.sort();
        let mut transactions: Vec<String> = blocks
            .iter()
            .flat_map(|(workchain, seqno)| {
                (0..2).map(move |index| format!("tx-{workchain}-{seqno}-{index}"))
            })
            .collect();
        transactions.sort();
        (blocks, transactions)
    }

    #[test]
    fn per_height_deletes_remove_exactly_the_rows_on_their_side_of_the_height() {
        let all = [(-1, 1), (-1, 2), (-1, 3), (-1, 4), (-1, 5), (0, 2)];
        assert_eq!(remaining_rows(&store_with_observed_heights()), expected_rows(&all));
        let at_or_below_three = [(-1, 1), (-1, 2), (-1, 3)];

        // Hidden rows above the published height go when a batch is discarded.
        let store = store_with_observed_heights();
        store.publish_through_for_tests(3).unwrap();
        store.discard_pending_batch().unwrap();
        assert_eq!(remaining_rows(&store), expected_rows(&at_or_below_three));

        // ... and when the next batch opens.
        let store = store_with_observed_heights();
        store.publish_through_for_tests(3).unwrap();
        store
            .begin_batch(&MasterchainCheckpoint {
                seqno: 4,
                root_hash: "00".repeat(32),
                file_hash: "00".repeat(32),
            })
            .unwrap();
        assert_eq!(remaining_rows(&store), expected_rows(&at_or_below_three));

        // A rewind removes the observing height itself and everything above.
        let store = store_with_observed_heights();
        store.rewind_masterchain_observations(3).unwrap();
        assert_eq!(remaining_rows(&store), expected_rows(&[(-1, 1), (-1, 2)]));

        // Retention keeps the boundary height and everything above, and
        // counts every removed block and transaction.
        let store = store_with_observed_heights();
        assert_eq!(store.prune_history(3).unwrap(), 6);
        assert_eq!(remaining_rows(&store), expected_rows(&[(-1, 3), (-1, 4), (-1, 5), (0, 2)]));
    }
}

#[cfg(test)]
mod nominator_ledger_tests {
    use super::{IndexerStore, LedgerStatus, MasterchainCheckpoint};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Checkpoints only need to increase; every test store publishes far
    /// ahead of them.
    static NEXT_CHECKPOINT: AtomicU32 = AtomicU32::new(1);

    fn checkpoint() -> MasterchainCheckpoint {
        MasterchainCheckpoint {
            seqno: NEXT_CHECKPOINT.fetch_add(1, Ordering::Relaxed),
            root_hash: "00".repeat(32),
            file_hash: "00".repeat(32),
        }
    }

    /// A ledger replaying from genesis over published history.
    fn ledger_store() -> IndexerStore {
        let store = IndexerStore::open_in_memory().unwrap();
        assert!(store.begin_nominator_ledger_rebuild().unwrap());
        store.publish_through_for_tests(u32::MAX >> 1).unwrap();
        store
    }

    fn observe(
        store: &IndexerStore,
        pool: &str,
        state: i32,
        at: u64,
        positions: &[(String, u64, u64)],
    ) -> anyhow::Result<()> {
        store.observe_nominator_snapshot(pool, state, at, positions, &checkpoint(), 1)
    }

    const POOL: &str = "-1:aaaa";
    const ALICE: &str = "0:1111";
    const IDLE: i32 = 0;
    const STAKED: i32 = 2;

    fn only(store: &IndexerStore, who: &str) -> super::NominatorLedgerRecord {
        let mut rows = store.nominator_ledger_entries(who).unwrap();
        assert_eq!(rows.len(), 1, "expected one position for {who}");
        rows.remove(0)
    }

    #[test]
    fn a_first_sighting_is_not_treated_as_earnings() {
        // Whatever a depositor already holds when the indexer first sees them
        // was put there before anyone was watching. Calling it a reward would
        // invent profit out of a cold start.
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.deposited_total, 2_000);
        assert_eq!(entry.rewarded_total, 0);
        assert_eq!(entry.unattributed_total, 0);
    }

    #[test]
    fn a_deposit_while_idle_lands_in_the_principal() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        observe(&store, POOL, IDLE, 200, &[(ALICE.into(), 3_500, 0)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.deposited_total, 3_500, "2000 seen plus 1500 deposited");
        assert_eq!(entry.rewarded_total, 0);
    }

    #[test]
    fn a_deposit_while_staked_lands_in_pending() {
        let store = ledger_store();
        observe(&store, POOL, STAKED, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        observe(&store, POOL, STAKED, 200, &[(ALICE.into(), 2_000, 500)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.deposited_total, 2_500);
        assert_eq!(entry.rewarded_total, 0);
    }

    #[test]
    fn a_distribution_separates_the_reward_from_the_pending_deposit() {
        // pool.fc folds pending into the principal and adds the round's share
        // in the same step, so the reward is the growth beyond what was
        // already pending -- not the whole delta.
        let store = ledger_store();
        observe(&store, POOL, STAKED, 100, &[(ALICE.into(), 2_000, 500)]).unwrap();
        observe(&store, POOL, IDLE, 200, &[(ALICE.into(), 2_600, 0)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.rewarded_total, 100, "2600 - 2000 - 500 pending");
        assert_eq!(entry.deposited_total, 2_500, "2000 seen plus 500 pending");
        assert_eq!(entry.unattributed_total, 0);
    }

    #[test]
    fn a_losing_round_is_not_recorded_as_a_reward() {
        let store = ledger_store();
        observe(&store, POOL, STAKED, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        observe(&store, POOL, IDLE, 200, &[(ALICE.into(), 1_800, 0)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.rewarded_total, 0);
        assert_eq!(entry.unattributed_total, 200, "the shortfall is stated, not hidden");
    }

    #[test]
    fn a_change_no_previous_observation_explains_is_kept_apart() {
        // The principal shrank while the pool was idle, which no rule accounts
        // for -- an unobserved withdrawal and redeposit, most likely. It must
        // not quietly reduce or inflate the earnings figure.
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        observe(&store, POOL, IDLE, 200, &[(ALICE.into(), 1_500, 0)]).unwrap();

        let entry = only(&store, ALICE);
        assert_eq!(entry.rewarded_total, 0);
        assert_eq!(entry.deposited_total, 2_000);
        assert_eq!(entry.unattributed_total, 500);
    }

    #[test]
    fn rewards_accumulate_across_rounds() {
        let store = ledger_store();
        let mut principal = 1_000u64;
        observe(&store, POOL, IDLE, 0, &[(ALICE.into(), principal, 0)]).unwrap();
        for round in 1..=3u64 {
            observe(&store, POOL, STAKED, round * 10, &[(ALICE.into(), principal, 0)]).unwrap();
            principal += 50;
            observe(&store, POOL, IDLE, round * 10 + 5, &[(ALICE.into(), principal, 0)]).unwrap();
        }

        let entry = only(&store, ALICE);
        assert_eq!(entry.rewarded_total, 150);
        assert_eq!(entry.deposited_total, 1_000);
        assert_eq!(entry.unattributed_total, 0);
        assert_eq!(entry.last_amount, 1_150);
    }

    #[test]
    fn positions_are_tracked_per_pool() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        observe(&store, "-1:bbbb", IDLE, 100, &[(ALICE.into(), 700, 0)]).unwrap();

        let rows = store.nominator_ledger_entries(ALICE).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.iter().map(|r| r.deposited_total).sum::<u64>(), 2_700);
    }

    const BOB: &str = "0:2222";

    #[test]
    fn a_depositor_who_left_the_pool_is_zeroed_and_a_redeposit_counts_from_zero() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0), (BOB.into(), 500, 0)])
            .unwrap();
        // Alice withdrew everything; pool.fc deletes her dictionary entry.
        observe(&store, POOL, IDLE, 200, &[(BOB.into(), 500, 0)]).unwrap();
        let alice = only(&store, ALICE);
        assert_eq!((alice.last_amount, alice.last_pending), (0, 0), "current amount is zero");
        assert_eq!(alice.deposited_total, 2_000, "lifetime totals survive the exit");
        assert_eq!(alice.unattributed_total, 0, "a full exit is not unexplained");
        // She comes back with 700: a deposit measured from zero, not from 2000.
        observe(&store, POOL, IDLE, 300, &[(ALICE.into(), 700, 0), (BOB.into(), 500, 0)]).unwrap();
        let alice = only(&store, ALICE);
        assert_eq!(alice.deposited_total, 2_700);
        assert_eq!(alice.unattributed_total, 0);
        assert_eq!(alice.last_amount, 700);
        // Returning while the pool is staked lands in pending, also from zero.
        observe(&store, POOL, STAKED, 400, &[(BOB.into(), 500, 0)]).unwrap();
        observe(&store, POOL, STAKED, 500, &[(ALICE.into(), 0, 300), (BOB.into(), 500, 0)])
            .unwrap();
        let alice = only(&store, ALICE);
        assert_eq!(alice.deposited_total, 3_000);
        assert_eq!(alice.unattributed_total, 0);
    }

    #[test]
    fn more_than_one_touch_in_an_interval_is_a_coverage_gap_for_every_row() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0), (BOB.into(), 100, 0)])
            .unwrap();
        // Two transactions hit the pool before the next pinned snapshot: the
        // final state is known, the order of what produced it is not.
        store
            .observe_nominator_snapshot(
                POOL,
                IDLE,
                200,
                &[(ALICE.into(), 2_500, 0)],
                &checkpoint(),
                2,
            )
            .unwrap();
        let alice = only(&store, ALICE);
        assert_eq!(alice.coverage_gap_count, 1);
        assert_eq!(alice.last_amount, 2_500, "the final snapshot is still recorded");
        let bob = only(&store, BOB);
        assert_eq!(bob.coverage_gap_count, 1, "a zeroed row shares the interval's gap");
        assert!(!super::attribution_complete(true, &alice));
        // One touch per interval afterwards adds nothing.
        observe(&store, POOL, IDLE, 300, &[(ALICE.into(), 2_600, 0)]).unwrap();
        assert_eq!(only(&store, ALICE).coverage_gap_count, 1);
    }

    #[test]
    fn attribution_is_complete_only_for_a_valid_ledger_without_gaps_or_unexplained_change() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 100, &[(ALICE.into(), 2_000, 0)]).unwrap();
        let clean = only(&store, ALICE);
        assert!(super::attribution_complete(true, &clean));
        assert!(!super::attribution_complete(false, &clean), "never while not valid");
        let unexplained = super::NominatorLedgerRecord { unattributed_total: 1, ..clean.clone() };
        assert!(!super::attribution_complete(true, &unexplained));
        let gap = super::NominatorLedgerRecord { coverage_gap_count: 1, ..clean };
        assert!(!super::attribution_complete(true, &gap));
    }

    #[test]
    fn replaying_the_same_checkpoint_does_not_double_count() {
        let store = ledger_store();
        let first = checkpoint();
        let second = checkpoint();
        store
            .observe_nominator_snapshot(POOL, IDLE, 1, &[(ALICE.into(), 1_000, 0)], &first, 1)
            .unwrap();
        store
            .observe_nominator_snapshot(POOL, IDLE, 2, &[(ALICE.into(), 1_500, 0)], &second, 1)
            .unwrap();
        store
            .observe_nominator_snapshot(POOL, IDLE, 3, &[(ALICE.into(), 1_500, 0)], &second, 1)
            .unwrap();
        store
            .observe_nominator_snapshot(POOL, IDLE, 4, &[(ALICE.into(), 9_999, 0)], &first, 1)
            .unwrap();
        let alice = only(&store, ALICE);
        assert_eq!(alice.deposited_total, 1_500);
        assert_eq!(alice.last_amount, 1_500);
        assert_eq!(alice.last_mc_seqno, Some(second.seqno));
    }

    #[test]
    fn observations_are_refused_until_a_rebuild_starts_and_must_be_published() {
        let store = IndexerStore::open_in_memory().unwrap();
        store.publish_through_for_tests(10).unwrap();
        let error = observe(&store, POOL, IDLE, 1, &[(ALICE.into(), 1, 0)]).unwrap_err();
        assert!(error.to_string().contains("must be rebuilt"), "{error}");
        assert!(store.begin_nominator_ledger_rebuild().is_err(), "a rebuild starts at genesis");
        let store = IndexerStore::open_in_memory().unwrap();
        assert!(store.begin_nominator_ledger_rebuild().unwrap());
        store.publish_through_for_tests(10).unwrap();
        let beyond = MasterchainCheckpoint { seqno: 11, ..checkpoint() };
        assert!(store.observe_nominator_snapshot(POOL, IDLE, 1, &[], &beyond, 1).is_err());
        let forked =
            MasterchainCheckpoint { seqno: 10, root_hash: "11".repeat(32), ..checkpoint() };
        assert!(
            store.observe_nominator_snapshot(POOL, IDLE, 1, &[], &forked, 1).is_err(),
            "the published height itself must match exactly"
        );
    }

    #[test]
    fn amounts_beyond_the_storable_range_are_refused_not_wrapped() {
        let store = ledger_store();
        let error = observe(&store, POOL, IDLE, 1, &[(ALICE.into(), u64::MAX, 0)]).unwrap_err();
        assert!(error.to_string().contains("range"), "{error}");
        assert!(store.nominator_ledger_entries(ALICE).unwrap().is_empty());
        let error = observe(&store, POOL, IDLE, 1, &[(ALICE.into(), 1, 0), (ALICE.into(), 2, 0)])
            .unwrap_err();
        assert!(error.to_string().contains("twice"), "{error}");
    }

    #[test]
    fn a_canonical_reset_makes_the_ledger_unavailable_in_the_same_step() {
        let store = ledger_store();
        observe(&store, POOL, IDLE, 1, &[(ALICE.into(), 1_000, 0)]).unwrap();
        store.set_remote_mc_tip(1).unwrap();
        store.settle_nominator_ledger().unwrap();
        assert_eq!(store.nominator_ledger_state().unwrap().status, LedgerStatus::Valid);
        store.reset_canonical_index().unwrap();
        let state = store.nominator_ledger_state().unwrap();
        assert_eq!(state.status, LedgerStatus::RebuildRequired);
        assert_eq!(state.as_of, None);
        let report = store.nominator_ledger_report(ALICE).unwrap();
        assert!(matches!(
            report.availability,
            super::LedgerAvailability::Unavailable {
                code: "nominator_ledger_rebuild_required",
                ..
            }
        ));
        assert!(store.begin_nominator_ledger_rebuild().unwrap());
        assert!(store.nominator_ledger_entries(ALICE).unwrap().is_empty(), "old totals are gone");
    }

    #[test]
    fn serving_requires_a_valid_ledger_anchored_at_the_published_checkpoint() {
        use super::LedgerAvailability::{Available, Unavailable};
        let store = ledger_store();
        observe(&store, POOL, IDLE, 1, &[(ALICE.into(), 1_000, 0)]).unwrap();
        let code =
            |store: &IndexerStore| match store.nominator_ledger_report(ALICE).unwrap().availability
            {
                Available { caught_up, .. } => {
                    if caught_up {
                        "available"
                    } else {
                        "available_lagging"
                    }
                }
                Unavailable { code, .. } => code,
            };
        assert_eq!(code(&store), "nominator_ledger_rebuilding");
        let published = store.canonical_state().unwrap().unwrap();
        store.set_nominator_ledger_state_for_tests(LedgerStatus::Valid, Some(&published)).unwrap();
        store.set_remote_mc_tip(published.seqno).unwrap();
        assert_eq!(code(&store), "available");
        store.set_remote_mc_tip(published.seqno + 5).unwrap();
        assert_eq!(
            code(&store),
            "nominator_ledger_behind_chain",
            "an index behind the chain tip is never served as a success"
        );
        store.set_remote_mc_tip(published.seqno).unwrap();
        let behind = MasterchainCheckpoint { seqno: published.seqno - 1, ..published.clone() };
        store.set_nominator_ledger_state_for_tests(LedgerStatus::Valid, Some(&behind)).unwrap();
        assert_eq!(code(&store), "nominator_ledger_behind_index");
        let forked = MasterchainCheckpoint { root_hash: "77".repeat(32), ..published.clone() };
        store.set_nominator_ledger_state_for_tests(LedgerStatus::Valid, Some(&forked)).unwrap();
        assert_eq!(code(&store), "nominator_ledger_not_canonical");
        store.set_nominator_ledger_state_for_tests(LedgerStatus::Valid, None).unwrap();
        assert_eq!(code(&store), "nominator_ledger_not_canonical");
    }

    /// A database written by a v10 binary: its ledger looks complete, but
    /// nothing binds it to canonical history.
    #[test]
    fn a_v10_ledger_is_never_served_before_a_genesis_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v10.sqlite");
        super::write_v10_database_for_tests(&path).unwrap();
        let store = IndexerStore::open(&path).unwrap();
        let state = store.nominator_ledger_state().unwrap();
        assert_eq!(state.status, LedgerStatus::RebuildRequired);
        assert_eq!(state.as_of, None);
        let report = store.nominator_ledger_report(ALICE).unwrap();
        assert_eq!(report.entries.len(), 1, "the old row is still on disk");
        assert_eq!(report.entries[0].last_mc_seqno, None, "with no provenance");
        assert!(matches!(
            report.availability,
            super::LedgerAvailability::Unavailable {
                code: "nominator_ledger_rebuild_required",
                ..
            }
        ));
        assert_eq!(store.canonical_state().unwrap(), None, "the explorer replays from genesis");
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 0);
        assert!(store.explorer_block_root(-1, i64::MIN, 900).unwrap().is_none());
        drop(store);
        // Reopening does not re-run the migration or revive the ledger.
        let store = IndexerStore::open(&path).unwrap();
        assert_eq!(store.nominator_ledger_state().unwrap().status, LedgerStatus::RebuildRequired);
    }
}

/// Databases left behind by the two layouts that both recorded schema
/// version 11, and their upgrade to the composite refresh key.
#[cfg(test)]
mod refresh_key_migration_tests {
    use super::*;

    /// The single-column-key definition a version-11 binary created before the
    /// refresh queue held one row per published height.
    const SINGLE_KEY_REFRESH_TABLE: &str = "CREATE TABLE indexer_address_refresh (
        address TEXT PRIMARY KEY,
        touch_count INTEGER NOT NULL,
        last_block_seqno INTEGER NOT NULL,
        last_gen_utime INTEGER NOT NULL,
        mc_seqno INTEGER NOT NULL,
        mc_root_hash TEXT NOT NULL,
        mc_file_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0
    );";

    /// The upsert publication runs against the refresh queue.
    const COMPOSITE_UPSERT: &str = "INSERT INTO indexer_address_refresh
            (address, touch_count, last_block_seqno, last_gen_utime,
             mc_seqno, mc_root_hash, mc_file_hash, attempts)
         VALUES ('0:probe', 1, 1, 1, 1, 'r', 'f', 0)
         ON CONFLICT(address, mc_seqno) DO UPDATE SET attempts = 0";

    #[derive(Clone, Copy, Debug)]
    enum V11Layout {
        /// `PRIMARY KEY(address)`, no scheduling index.
        SingleKey,
        /// `PRIMARY KEY(address, mc_seqno)`, written before the scheduling
        /// index existed.
        CompositeWithoutIndex,
        /// `PRIMARY KEY(address, mc_seqno)` with the scheduling index.
        CompositeWithIndex,
    }

    /// One queued refresh row: address, height, attempts, touch count.
    type Queued = (String, u32, u32, u32);

    fn anchor(seqno: u32) -> MasterchainCheckpoint {
        MasterchainCheckpoint {
            seqno,
            root_hash: format!("{seqno:064x}"),
            file_hash: format!("{:064x}", u64::from(seqno) + 1_000),
        }
    }

    /// Writes a version-11 database with one published height (5) and queued
    /// refresh work. Every other table's definition is the same in both v11
    /// layouts, so the current schema stands in for it.
    fn write_v11_database(path: &Path, layout: V11Layout) -> Vec<Queued> {
        let conn = Connection::open(path).unwrap();
        IndexerStore::init_schema(&conn).unwrap();
        let queued: Vec<Queued> = match layout {
            V11Layout::SingleKey => {
                conn.execute_batch("DROP TABLE indexer_address_refresh;").unwrap();
                conn.execute_batch(SINGLE_KEY_REFRESH_TABLE).unwrap();
                vec![("0:aa".into(), 5, 2, 3), ("0:bb".into(), 4, 0, 1)]
            }
            V11Layout::CompositeWithoutIndex => {
                conn.execute_batch("DROP INDEX idx_address_refresh_schedule;").unwrap();
                vec![("0:aa".into(), 4, 1, 1), ("0:aa".into(), 5, 0, 2), ("0:bb".into(), 4, 0, 1)]
            }
            V11Layout::CompositeWithIndex => {
                vec![("0:aa".into(), 4, 1, 1), ("0:aa".into(), 5, 0, 2), ("0:bb".into(), 4, 0, 1)]
            }
        };
        let published = anchor(5);
        conn.execute(
            "INSERT INTO indexer_canonical_state
                (id, published_mc_seqno, published_mc_root_hash, published_mc_file_hash)
             VALUES (1, ?1, ?2, ?3)",
            params![published.seqno, published.root_hash, published.file_hash],
        )
        .unwrap();
        for (address, mc_seqno, attempts, touches) in &queued {
            let checkpoint = anchor(*mc_seqno);
            conn.execute(
                "INSERT INTO indexer_address_refresh
                    (address, touch_count, last_block_seqno, last_gen_utime,
                     mc_seqno, mc_root_hash, mc_file_hash, attempts)
                 VALUES (?1, ?2, ?3, 7, ?3, ?4, ?5, ?6)",
                params![
                    address,
                    touches,
                    mc_seqno,
                    checkpoint.root_hash,
                    checkpoint.file_hash,
                    attempts
                ],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '11')", [])
            .unwrap();
        queued
    }

    fn raw_queue(conn: &Connection) -> Vec<Queued> {
        let mut statement = conn
            .prepare(
                "SELECT address, mc_seqno, attempts, touch_count FROM indexer_address_refresh
                 ORDER BY address, mc_seqno",
            )
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn stored_version(conn: &Connection) -> String {
        conn.query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn schedule_index_count(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'idx_address_refresh_schedule'
               AND tbl_name = 'indexer_address_refresh'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn sorted(mut rows: Vec<Queued>) -> Vec<Queued> {
        rows.sort();
        rows
    }

    /// Publishes height `seqno` with one touch per address.
    fn publish(store: &IndexerStore, seqno: u32, touched: &[&str]) -> anyhow::Result<()> {
        let checkpoint = anchor(seqno);
        store.begin_batch(&checkpoint)?;
        let touches: Vec<AddressTouch> = touched
            .iter()
            .map(|address| AddressTouch {
                address: (*address).to_string(),
                count: 1,
                block_seqno: seqno,
                gen_utime: seqno,
            })
            .collect();
        let block = ExplorerBlockRecord {
            workchain: -1,
            shard: i64::MIN,
            seqno,
            root_hash: checkpoint.root_hash.clone(),
            file_hash: checkpoint.file_hash.clone(),
            gen_utime: seqno,
            tx_count: 0,
            indexed_at: 1,
            observed_mc_seqno: seqno,
        };
        store.commit_scanned_block(seqno, &ScannedTarget::Master, &block, &[], &touches)?;
        store.seed_batch_heads(seqno, &[])?;
        store.publish_batch(i64::MIN, &checkpoint)
    }

    /// The fixture really carries the defect: on the single-column key the
    /// publication's upsert is refused, so the upgrade tests below exercise a
    /// table that would freeze the indexer if left unmigrated.
    #[test]
    fn the_single_key_layout_refuses_the_publication_upsert() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v11-single-key.sqlite");
        write_v11_database(&path, V11Layout::SingleKey);
        let conn = Connection::open(&path).unwrap();
        let error = conn.execute(COMPOSITE_UPSERT, []).unwrap_err();
        assert!(error.to_string().contains("ON CONFLICT clause does not match"), "{error}");
    }

    fn upgrade_publish_and_restart(layout: V11Layout) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v11.sqlite");
        let queued = write_v11_database(&path, layout);

        let store = IndexerStore::open_for_tests(&path).unwrap();
        {
            let conn = store.lock().unwrap();
            assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string(), "{layout:?}");
            let (columns, key) = address_refresh_layout(&conn).unwrap();
            let mut expected = ADDRESS_REFRESH_COLUMNS.to_vec();
            expected.push("retry_after");
            assert_eq!(columns, expected, "{layout:?}");
            assert_eq!(key, ["address", "mc_seqno"], "{layout:?}");
            assert_eq!(schedule_index_count(&conn), 1, "{layout:?}");
            assert_eq!(raw_queue(&conn), sorted(queued.clone()), "queued work kept: {layout:?}");
            let leftovers: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master
                     WHERE name = 'indexer_address_refresh_single_key'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(leftovers, 0, "{layout:?}");
        }
        // The scheduler reads through the index, so the queue must be readable.
        let heads = store.address_refresh_queue(16).unwrap();
        assert!(heads.iter().any(|head| head.address == "0:aa"), "{layout:?}");
        assert!(heads.iter().any(|head| head.address == "0:bb"), "{layout:?}");

        publish(&store, 6, &["0:aa", "0:cc"]).unwrap();
        assert_eq!(store.published_mc_seqno().unwrap(), 6, "{layout:?}");
        let latest = store.latest_address_refresh("0:aa").unwrap().unwrap();
        assert_eq!(latest.checkpoint, anchor(6), "{layout:?}");
        let mut expected = queued.clone();
        expected.push(("0:aa".into(), 6, 0, 1));
        expected.push(("0:cc".into(), 6, 0, 1));
        {
            let conn = store.lock().unwrap();
            assert_eq!(raw_queue(&conn), sorted(expected.clone()), "{layout:?}");
        }
        drop(store);

        // A restart neither re-runs the rebuild nor loses the queue, and
        // publication keeps working.
        let store = IndexerStore::open_for_tests(&path).unwrap();
        {
            let conn = store.lock().unwrap();
            assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string(), "{layout:?}");
            assert_eq!(raw_queue(&conn), sorted(expected.clone()), "{layout:?}");
            assert_eq!(schedule_index_count(&conn), 1, "{layout:?}");
        }
        publish(&store, 7, &["0:bb"]).unwrap();
        assert_eq!(store.published_mc_seqno().unwrap(), 7, "{layout:?}");
        expected.push(("0:bb".into(), 7, 0, 1));
        let conn = store.lock().unwrap();
        assert_eq!(raw_queue(&conn), sorted(expected), "{layout:?}");
    }

    #[test]
    fn a_single_key_v11_database_is_migrated_and_keeps_publishing() {
        upgrade_publish_and_restart(V11Layout::SingleKey);
    }

    #[test]
    fn a_composite_key_v11_database_without_the_index_is_migrated() {
        upgrade_publish_and_restart(V11Layout::CompositeWithoutIndex);
    }

    #[test]
    fn a_composite_key_v11_database_with_the_index_is_migrated() {
        upgrade_publish_and_restart(V11Layout::CompositeWithIndex);
    }

    /// Opening re-creates the scheduling index before migrating, so that path
    /// alone cannot show the migration builds it. Run the migration step on
    /// the raw file and check it leaves the key and the index in place itself.
    #[test]
    fn the_migration_step_itself_builds_the_key_and_the_scheduling_index() {
        for layout in [V11Layout::SingleKey, V11Layout::CompositeWithoutIndex] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("v11.sqlite");
            let queued = write_v11_database(&path, layout);
            let conn = Connection::open(&path).unwrap();
            assert_eq!(schedule_index_count(&conn), 0, "{layout:?}");
            IndexerStore::ensure_schema_version(&conn).unwrap();
            assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string(), "{layout:?}");
            let (_, key) = address_refresh_layout(&conn).unwrap();
            assert_eq!(key, ["address", "mc_seqno"], "{layout:?}");
            assert_eq!(schedule_index_count(&conn), 1, "{layout:?}");
            assert_eq!(raw_queue(&conn), sorted(queued), "{layout:?}");
        }
    }

    /// A step that fails after the table was already rebuilt must leave the
    /// original table, its rows and the stored version as they were.
    #[test]
    fn a_failed_refresh_key_migration_rolls_back_completely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v11-single-key.sqlite");
        let queued = write_v11_database(&path, V11Layout::SingleKey);
        let conn = Connection::open(&path).unwrap();
        IndexerStore::init_schema(&conn).unwrap();

        // MIGRATIONS[10] is the v11 -> v12 step.
        let mut migrations = MIGRATIONS.to_vec();
        migrations[10] = |conn| {
            migrate_address_refresh_key(conn)?;
            let (_, key) = address_refresh_layout(conn)?;
            assert_eq!(key, ["address", "mc_seqno"], "the rebuild ran before the failure");
            Err(rusqlite::Error::SqliteSingleThreadedMode)
        };
        let result =
            IndexerStore::ensure_schema_version_against(&conn, CURRENT_SCHEMA_VERSION, &migrations);
        assert!(result.is_err());

        assert_eq!(stored_version(&conn), "11");
        let (_, key) = address_refresh_layout(&conn).unwrap();
        assert_eq!(key, ["address"], "the single-column key is restored");
        assert_eq!(raw_queue(&conn), sorted(queued.clone()));
        let leftovers: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE name = 'indexer_address_refresh_single_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(leftovers, 0);
        drop(conn);

        // The untouched database still upgrades normally afterwards.
        let store = IndexerStore::open_for_tests(&path).unwrap();
        let conn = store.lock().unwrap();
        assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string());
        assert_eq!(raw_queue(&conn), sorted(queued));
    }

    /// A refresh table in neither v11 layout is refused, not rebuilt.
    #[test]
    fn an_unrecognised_refresh_layout_is_refused_without_change() {
        for (definition, reason) in [
            (
                "CREATE TABLE indexer_address_refresh (
                    address TEXT NOT NULL, touch_count INTEGER NOT NULL,
                    last_block_seqno INTEGER NOT NULL, last_gen_utime INTEGER NOT NULL,
                    mc_seqno INTEGER PRIMARY KEY, mc_root_hash TEXT NOT NULL,
                    mc_file_hash TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);",
                "unexpected primary key",
            ),
            (
                "CREATE TABLE indexer_address_refresh (
                    address TEXT PRIMARY KEY, touch_count INTEGER NOT NULL,
                    last_block_seqno INTEGER NOT NULL, last_gen_utime INTEGER NOT NULL,
                    mc_seqno INTEGER NOT NULL, mc_root_hash TEXT NOT NULL,
                    mc_file_hash TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    note TEXT);",
                "unexpected columns",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("v11-unknown.sqlite");
            write_v11_database(&path, V11Layout::SingleKey);
            {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch("DROP TABLE indexer_address_refresh;").unwrap();
                conn.execute_batch(definition).unwrap();
            }
            let error = IndexerStore::open_for_tests(&path).err().unwrap();
            assert!(error.to_string().contains(reason), "{error}");
            let conn = Connection::open(&path).unwrap();
            assert_eq!(stored_version(&conn), "11", "{reason}");
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE name = 'indexer_address_refresh'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(sql, definition.trim_end_matches(';'), "{reason}");
        }
    }
}

/// Ledgers written at schema version 11 before `nominator_ledger` carried
/// provenance, and their repair by the v12 -> v13 step.
#[cfg(test)]
mod ledger_provenance_migration_tests {
    use super::*;

    /// `nominator_ledger` exactly as the first version-11 binaries created it,
    /// copied verbatim from their source. Those binaries had no ledger state
    /// table either; the provenance columns and the state arrived later
    /// without a schema version bump.
    const EARLY_V11_LEDGER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS nominator_ledger (
        pool_address TEXT NOT NULL,
        nominator_address TEXT NOT NULL,
        deposited_total INTEGER NOT NULL DEFAULT 0,
        rewarded_total INTEGER NOT NULL DEFAULT 0,
        unattributed_total INTEGER NOT NULL DEFAULT 0,
        last_amount INTEGER NOT NULL DEFAULT 0,
        last_pending INTEGER NOT NULL DEFAULT 0,
        last_pool_state INTEGER NOT NULL DEFAULT 0,
        first_seen_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY(pool_address, nominator_address)
    );
    CREATE INDEX IF NOT EXISTS idx_nominator_ledger_address
        ON nominator_ledger(nominator_address);";

    /// Tables the traversal schema adds; the first version-11 binary had none.
    const TRAVERSAL_TABLES: &[&str] = &[
        "canonical_shard_frontier",
        "indexer_master_batch",
        "indexer_shard_work",
        "indexer_shard_edge",
        "indexer_touched_address",
    ];

    const BASE_COLUMNS: [&str; 10] = [
        "pool_address",
        "nominator_address",
        "deposited_total",
        "rewarded_total",
        "unattributed_total",
        "last_amount",
        "last_pending",
        "last_pool_state",
        "first_seen_at",
        "updated_at",
    ];

    const POOL: &str = "-1:aaaa";
    const ALICE: &str = "0:1111";

    #[derive(Clone, Copy, Debug)]
    enum EarlyLedger {
        /// Left by the first version-11 binary: no traversal tables, no
        /// refresh queue, no ledger state, and an unprovenanced ledger row.
        FirstV11,
        /// Left by the version-11 binary that added canonical traversal,
        /// still before ledger provenance.
        TraversalV11,
        /// A first-v11 database later opened by a version-12 binary. Its
        /// startup created the ledger state and emptied the ledger for a
        /// replay, which then reached this status with the columns missing.
        SettledAtV12(LedgerStatus),
    }

    fn anchor(seqno: u32) -> MasterchainCheckpoint {
        MasterchainCheckpoint {
            seqno,
            root_hash: format!("{seqno:064x}"),
            file_hash: format!("{:064x}", u64::from(seqno) + 1_000),
        }
    }

    fn ledger_columns(conn: &Connection) -> Vec<String> {
        let mut statement = conn.prepare("PRAGMA table_info(nominator_ledger)").unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn full_columns() -> Vec<String> {
        BASE_COLUMNS
            .iter()
            .chain(&[
                "last_mc_seqno",
                "last_mc_root_hash",
                "last_mc_file_hash",
                "coverage_gap_count",
            ])
            .map(|name| (*name).to_string())
            .collect()
    }

    fn stored_version(conn: &Connection) -> String {
        conn.query_row("SELECT value FROM indexer_meta WHERE key = 'schema_version'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn has_table(conn: &Connection, name: &str) -> bool {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![name],
                |row| row.get(0),
            )
            .unwrap();
        count == 1
    }

    /// Raw ledger state row, read without the store.
    fn raw_state(conn: &Connection) -> (String, Option<u32>) {
        conn.query_row("SELECT status, as_of_mc_seqno FROM nominator_ledger_state", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
    }

    fn write_early_database(path: &Path, fixture: EarlyLedger) {
        let conn = Connection::open(path).unwrap();
        // Every table other than the ledger, the ledger state, the traversal
        // tables and the refresh queue already had its current definition.
        IndexerStore::init_schema(&conn).unwrap();
        conn.execute_batch(
            "DROP TABLE nominator_ledger_state;
             DROP TABLE indexer_address_refresh;
             DROP INDEX idx_nominator_ledger_address;
             DROP TABLE nominator_ledger;",
        )
        .unwrap();
        if !matches!(fixture, EarlyLedger::TraversalV11) {
            for table in TRAVERSAL_TABLES {
                conn.execute_batch(&format!("DROP TABLE {table};")).unwrap();
            }
        }
        conn.execute_batch(EARLY_V11_LEDGER_SCHEMA).unwrap();
        let published = anchor(5);
        conn.execute(
            "INSERT INTO indexer_canonical_state
                (id, published_mc_seqno, published_mc_root_hash, published_mc_file_hash)
             VALUES (1, ?1, ?2, ?3)",
            params![published.seqno, published.root_hash, published.file_hash],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nominator_ledger (pool_address, nominator_address, deposited_total,
                rewarded_total, unattributed_total, last_amount, first_seen_at, updated_at)
             VALUES (?1, ?2, 1000, 250, 0, 1250, 1, 2)",
            params![POOL, ALICE],
        )
        .unwrap();
        let version = match fixture {
            EarlyLedger::FirstV11 | EarlyLedger::TraversalV11 => "11",
            EarlyLedger::SettledAtV12(status) => {
                // What a version-12 startup creates around the old ledger,
                // followed by a replay that never wrote a row.
                IndexerStore::init_schema(&conn).unwrap();
                conn.execute("DELETE FROM nominator_ledger", []).unwrap();
                let as_of = (status == LedgerStatus::Valid).then_some(&published);
                conn.execute(
                    "UPDATE nominator_ledger_state SET status = ?1, as_of_mc_seqno = ?2,
                        as_of_mc_root_hash = ?3, as_of_mc_file_hash = ?4 WHERE id = 1",
                    params![
                        status.as_str(),
                        as_of.map(|c| c.seqno),
                        as_of.map(|c| c.root_hash.clone()),
                        as_of.map(|c| c.file_hash.clone())
                    ],
                )
                .unwrap();
                "12"
            }
        };
        conn.execute(
            "INSERT INTO indexer_meta (key, value) VALUES ('schema_version', ?1)",
            [version],
        )
        .unwrap();
        assert_eq!(ledger_columns(&conn), BASE_COLUMNS, "{fixture:?}");
    }

    fn assert_unavailable(store: &IndexerStore, fixture: EarlyLedger) {
        let state = store.nominator_ledger_state().unwrap();
        assert_eq!(state.status, LedgerStatus::RebuildRequired, "{fixture:?}");
        assert_eq!(state.as_of, None, "{fixture:?}");
        let report = store.nominator_ledger_report(ALICE).unwrap();
        assert!(
            matches!(
                report.availability,
                LedgerAvailability::Unavailable { code: "nominator_ledger_rebuild_required", .. }
            ),
            "{fixture:?}: {:?}",
            report.availability
        );
    }

    fn upgrade_and_restart(fixture: EarlyLedger) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("early-ledger.sqlite");
        write_early_database(&path, fixture);

        let store = IndexerStore::open_for_tests(&path).unwrap();
        {
            let conn = store.lock().unwrap();
            assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string(), "{fixture:?}");
            assert_eq!(ledger_columns(&conn), full_columns(), "{fixture:?}");
        }
        assert_unavailable(&store, fixture);
        let entries = store.nominator_ledger_entries(ALICE).unwrap();
        if let EarlyLedger::SettledAtV12(_) = fixture {
            assert!(entries.is_empty(), "{fixture:?}");
        } else {
            // The old row stays on disk until the replay drops it; its
            // defaulted columns are readable but never served.
            assert_eq!(entries.len(), 1, "{fixture:?}");
            assert_eq!(entries[0].last_mc_seqno, None, "{fixture:?}");
            assert_eq!(entries[0].coverage_gap_count, 0, "{fixture:?}");
        }
        drop(store);

        // A restart neither revives the ledger nor fails on the new columns.
        let store = IndexerStore::open_for_tests(&path).unwrap();
        assert_eq!(stored_version(&store.lock().unwrap()), CURRENT_SCHEMA_VERSION.to_string());
        assert_unavailable(&store, fixture);

        // The replay the indexer runs next now records provenance, and once
        // it settles a further restart leaves the rebuilt ledger valid.
        store.reset_canonical_index().unwrap();
        assert!(store.begin_nominator_ledger_rebuild().unwrap(), "{fixture:?}");
        assert!(store.nominator_ledger_entries(ALICE).unwrap().is_empty(), "{fixture:?}");
        store.publish_through_for_tests(10).unwrap();
        let observed = anchor(3);
        store
            .observe_nominator_snapshot(POOL, 0, 100, &[(ALICE.into(), 2_000, 0)], &observed, 2)
            .unwrap();
        let published = store.canonical_state().unwrap().unwrap();
        store.set_nominator_ledger_state_for_tests(LedgerStatus::Valid, Some(&published)).unwrap();
        let rebuilt = store.nominator_ledger_entries(ALICE).unwrap();
        assert_eq!(rebuilt.len(), 1, "{fixture:?}");
        assert_eq!(rebuilt[0].last_mc_seqno, Some(observed.seqno), "{fixture:?}");
        assert_eq!(rebuilt[0].coverage_gap_count, 1, "{fixture:?}");
        drop(store);

        let store = IndexerStore::open_for_tests(&path).unwrap();
        let state = store.nominator_ledger_state().unwrap();
        assert_eq!(state.status, LedgerStatus::Valid, "{fixture:?}");
        assert_eq!(state.as_of, Some(published), "{fixture:?}");
        assert_eq!(store.nominator_ledger_entries(ALICE).unwrap(), rebuilt, "{fixture:?}");
    }

    #[test]
    fn a_first_v11_ledger_gains_its_columns_and_must_be_rebuilt() {
        upgrade_and_restart(EarlyLedger::FirstV11);
    }

    #[test]
    fn a_traversal_era_v11_ledger_gains_its_columns_and_must_be_rebuilt() {
        upgrade_and_restart(EarlyLedger::TraversalV11);
    }

    /// The case only a repair at v13 reaches: the database already records
    /// version 12, and its ledger settled as valid without the columns.
    #[test]
    fn a_v12_ledger_settled_without_its_columns_is_no_longer_served() {
        upgrade_and_restart(EarlyLedger::SettledAtV12(LedgerStatus::Valid));
    }

    #[test]
    fn a_v12_ledger_replaying_without_its_columns_restarts_the_replay() {
        upgrade_and_restart(EarlyLedger::SettledAtV12(LedgerStatus::Rebuilding));
    }

    /// The fixture really carries the defect: the current ledger read fails
    /// on it, so the tests above exercise a table the binary could not use.
    #[test]
    fn the_early_ledger_layout_refuses_the_current_ledger_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("early-ledger.sqlite");
        write_early_database(&path, EarlyLedger::FirstV11);
        let conn = Connection::open(&path).unwrap();
        let error = read_ledger_entries(&conn, ALICE).unwrap_err();
        assert!(error.to_string().contains("no such column"), "{error}");
        assert!(!has_table(&conn, "nominator_ledger_state"));
        assert!(!has_table(&conn, "canonical_shard_frontier"));
    }

    /// Opening creates the ledger state before migrating, so that path alone
    /// cannot show the step creates it. Run the step on the raw first-v11
    /// file, which has no state table at all.
    #[test]
    fn the_repair_step_itself_creates_and_marks_the_ledger_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("early-ledger.sqlite");
        write_early_database(&path, EarlyLedger::FirstV11);
        let conn = Connection::open(&path).unwrap();
        ledger::repair_nominator_ledger_provenance(&conn).unwrap();
        assert_eq!(ledger_columns(&conn), full_columns());
        assert_eq!(raw_state(&conn), ("rebuild_required".to_string(), None));
    }

    /// Each column is repaired on its own: a ledger missing only one of them
    /// gains that one and is still marked for a replay.
    #[test]
    fn a_ledger_missing_any_single_column_is_repaired_and_marked() {
        let full = full_columns();
        for missing in &full[BASE_COLUMNS.len()..] {
            let conn = Connection::open_in_memory().unwrap();
            IndexerStore::init_schema(&conn).unwrap();
            conn.execute_batch(&format!("ALTER TABLE nominator_ledger DROP COLUMN {missing};"))
                .unwrap();
            conn.execute(
                "UPDATE nominator_ledger_state SET status = 'valid', as_of_mc_seqno = 5,
                    as_of_mc_root_hash = 'r', as_of_mc_file_hash = 'f' WHERE id = 1",
                [],
            )
            .unwrap();
            ledger::repair_nominator_ledger_provenance(&conn).unwrap();
            let mut columns = ledger_columns(&conn);
            assert_eq!(columns.last(), Some(missing), "{missing} is appended");
            columns.sort();
            let mut expected = full.clone();
            expected.sort();
            assert_eq!(columns, expected, "{missing}");
            assert_eq!(raw_state(&conn), ("rebuild_required".to_string(), None), "{missing}");
        }
    }

    /// A fully migrated version-12 database with a valid, provenanced ledger
    /// keeps its ledger, its state and its rows exactly as they were.
    #[test]
    fn a_valid_fully_migrated_ledger_is_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v12.sqlite");
        let published = anchor(9);
        {
            let conn = Connection::open(&path).unwrap();
            IndexerStore::init_schema(&conn).unwrap();
            conn.execute(
                "INSERT INTO indexer_canonical_state
                    (id, published_mc_seqno, published_mc_root_hash, published_mc_file_hash)
                 VALUES (1, ?1, ?2, ?3)",
                params![published.seqno, published.root_hash, published.file_hash],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nominator_ledger (pool_address, nominator_address,
                    deposited_total, rewarded_total, unattributed_total, last_amount,
                    last_pending, first_seen_at, updated_at, last_mc_seqno,
                    last_mc_root_hash, last_mc_file_hash, coverage_gap_count)
                 VALUES (?1, ?2, 1000, 250, 7, 1250, 40, 1, 2, 8, 'rr', 'ff', 3)",
                params![POOL, ALICE],
            )
            .unwrap();
            conn.execute(
                "UPDATE nominator_ledger_state SET status = 'valid', as_of_mc_seqno = ?1,
                    as_of_mc_root_hash = ?2, as_of_mc_file_hash = ?3 WHERE id = 1",
                params![published.seqno, published.root_hash, published.file_hash],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO indexer_meta (key, value) VALUES ('schema_version', '12')",
                [],
            )
            .unwrap();
        }
        let expected = NominatorLedgerRecord {
            pool_address: POOL.into(),
            nominator_address: ALICE.into(),
            deposited_total: 1000,
            rewarded_total: 250,
            unattributed_total: 7,
            last_amount: 1250,
            last_pending: 40,
            first_seen_at: 1,
            updated_at: 2,
            coverage_gap_count: 3,
            last_mc_seqno: Some(8),
            last_mc_root_hash: Some("rr".into()),
            last_mc_file_hash: Some("ff".into()),
        };
        // The upgrade, then a restart at the current version.
        for _ in 0..2 {
            let store = IndexerStore::open_for_tests(&path).unwrap();
            {
                let conn = store.lock().unwrap();
                assert_eq!(stored_version(&conn), CURRENT_SCHEMA_VERSION.to_string());
                assert_eq!(ledger_columns(&conn), full_columns());
            }
            let state = store.nominator_ledger_state().unwrap();
            assert_eq!(state.status, LedgerStatus::Valid);
            assert_eq!(state.as_of, Some(published.clone()));
            assert_eq!(store.nominator_ledger_entries(ALICE).unwrap(), vec![expected.clone()]);
        }
    }

    /// A ledger in neither the early nor the current layout is refused, not
    /// repaired.
    #[test]
    fn an_unrecognised_ledger_layout_is_refused_without_change() {
        let base: Vec<String> = BASE_COLUMNS.iter().map(|name| format!("{name} INTEGER")).collect();
        let extra: Vec<String> = base.iter().cloned().chain(["note TEXT".to_string()]).collect();
        let short: Vec<String> =
            base.iter().filter(|column| !column.starts_with("last_pool_state")).cloned().collect();
        for columns in [extra, short] {
            let definition = format!("CREATE TABLE nominator_ledger ({})", columns.join(", "));
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("v12-unknown.sqlite");
            write_early_database(&path, EarlyLedger::SettledAtV12(LedgerStatus::Valid));
            {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch("DROP TABLE nominator_ledger;").unwrap();
                conn.execute_batch(&definition).unwrap();
            }
            let error = IndexerStore::open_for_tests(&path).err().unwrap();
            assert!(error.to_string().contains("unexpected columns"), "{error}");
            let conn = Connection::open(&path).unwrap();
            assert_eq!(stored_version(&conn), "12", "{definition}");
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE name = 'nominator_ledger'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(sql, definition);
            assert_eq!(raw_state(&conn), ("valid".to_string(), Some(5)), "{definition}");
        }
    }

    /// A step that fails after adding the columns and marking the ledger
    /// leaves the columns absent, the state valid and the version at 12.
    #[test]
    fn a_failed_ledger_repair_rolls_back_completely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v12-early-ledger.sqlite");
        write_early_database(&path, EarlyLedger::SettledAtV12(LedgerStatus::Valid));
        let conn = Connection::open(&path).unwrap();
        IndexerStore::init_schema(&conn).unwrap();

        // MIGRATIONS[11] is the v12 -> v13 step.
        let mut migrations = MIGRATIONS.to_vec();
        migrations[11] = |conn| {
            ledger::repair_nominator_ledger_provenance(conn)?;
            let status: String =
                conn.query_row("SELECT status FROM nominator_ledger_state", [], |row| row.get(0))?;
            assert_eq!(status, "rebuild_required", "the repair ran before the failure");
            Err(rusqlite::Error::SqliteSingleThreadedMode)
        };
        let result =
            IndexerStore::ensure_schema_version_against(&conn, CURRENT_SCHEMA_VERSION, &migrations);
        assert!(result.is_err());

        assert_eq!(stored_version(&conn), "12");
        assert_eq!(ledger_columns(&conn), BASE_COLUMNS);
        assert_eq!(raw_state(&conn), ("valid".to_string(), Some(5)));
        drop(conn);

        // The untouched database still upgrades normally afterwards.
        let store = IndexerStore::open_for_tests(&path).unwrap();
        assert_eq!(stored_version(&store.lock().unwrap()), CURRENT_SCHEMA_VERSION.to_string());
        assert_unavailable(&store, EarlyLedger::SettledAtV12(LedgerStatus::Valid));
    }
}

#[cfg(test)]
mod concurrent_reader_tests {
    use super::*;
    use std::time::Duration;

    fn anchor(seqno: u32) -> MasterchainCheckpoint {
        MasterchainCheckpoint {
            seqno,
            root_hash: format!("{seqno:064x}"),
            file_hash: format!("{:064x}", u64::from(seqno) + 1_000),
        }
    }

    fn batches(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM indexer_master_batch", [], |row| row.get(0)).unwrap()
    }

    /// Another process in the middle of reading the database, as a backup is.
    fn reader(path: &Path) -> Connection {
        let conn =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        conn.busy_timeout(Duration::from_millis(50)).unwrap();
        conn.execute_batch("BEGIN").unwrap();
        batches(&conn);
        conn
    }

    fn pragma(conn: &Connection, name: &str) -> String {
        conn.query_row(&format!("PRAGMA {name}"), [], |row| {
            row.get::<_, rusqlite::types::Value>(0).map(|value| match value {
                rusqlite::types::Value::Integer(n) => n.to_string(),
                rusqlite::types::Value::Text(text) => text,
                other => format!("{other:?}"),
            })
        })
        .unwrap()
    }

    #[test]
    fn a_reader_does_not_stop_a_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        let store = IndexerStore::open(&path).unwrap();
        let backup = reader(&path);
        store.begin_batch(&anchor(1)).unwrap();
        assert_eq!(batches(&backup), 0, "the reader keeps its snapshot");
        backup.execute_batch("COMMIT").unwrap();
        assert_eq!(batches(&backup), 1);
    }

    #[test]
    fn every_open_restores_the_write_ahead_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        drop(IndexerStore::open(&path).unwrap());
        let copy = Connection::open(&path).unwrap();
        assert_eq!(pragma(&copy, "journal_mode"), "wal");
        assert_eq!(pragma(&copy, "auto_vacuum"), "2", "a new file still returns freed pages");
        assert_eq!(pragma(&copy, "journal_mode = DELETE"), "delete");
        drop(copy);
        let store = IndexerStore::open(&path).unwrap();
        assert_eq!(pragma(&store.lock().unwrap(), "journal_mode"), "wal");
    }

    #[test]
    fn an_index_that_cannot_be_written_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        drop(IndexerStore::open(&path).unwrap());
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        // A privileged account may write to it all the same.
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }
        let error = IndexerStore::open(&path).err().unwrap();
        assert!(error.to_string().contains("is not writable"), "{error}");

        // A writable file in a directory where no log can be created.
        let path = dir.path().join("restored.db");
        drop(IndexerStore::open(&path).unwrap());
        assert_eq!(pragma(&Connection::open(&path).unwrap(), "journal_mode = DELETE"), "delete");
        let writable = std::fs::metadata(dir.path()).unwrap().permissions();
        let mut permissions = writable.clone();
        permissions.set_readonly(true);
        std::fs::set_permissions(dir.path(), permissions).unwrap();
        let opened = IndexerStore::open(&path);
        std::fs::set_permissions(dir.path(), writable).unwrap();
        let error = opened.err().unwrap();
        assert!(error.to_string().contains("is not writable"), "{error}");

        // A log left by a crash that this account may only read.
        let path = dir.path().join("crashed.db");
        drop(IndexerStore::open(&path).unwrap());
        let running = Connection::open(&path).unwrap();
        running.execute_batch("PRAGMA user_version = 7;").unwrap();
        let copy = dir.path().join("copy.db");
        std::fs::copy(&path, &copy).unwrap();
        let log = dir.path().join("copy.db-wal");
        std::fs::copy(dir.path().join("crashed.db-wal"), &log).unwrap();
        let mut permissions = std::fs::metadata(&log).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&log, permissions).unwrap();
        let error = IndexerStore::open(&copy).err().unwrap();
        assert!(error.to_string().contains("is not writable"), "{error}");
    }

    #[test]
    fn opening_beside_a_reader_keeps_the_old_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        drop(IndexerStore::open(&path).unwrap());
        assert_eq!(pragma(&Connection::open(&path).unwrap(), "journal_mode = DELETE"), "delete");
        let _backup = reader(&path);
        let store = IndexerStore::open(&path).unwrap();
        assert_eq!(pragma(&store.lock().unwrap(), "journal_mode"), "delete");
        assert_eq!(batches(&store.lock().unwrap()), 0);
    }

    #[test]
    fn a_commit_that_failed_leaves_no_transaction_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        let store = IndexerStore::open(&path).unwrap();
        {
            let conn = store.lock().unwrap();
            assert_eq!(pragma(&conn, "journal_mode = DELETE"), "delete");
            conn.busy_timeout(Duration::from_millis(50)).unwrap();
        }
        let backup = reader(&path);
        assert!(store.begin_batch(&anchor(1)).is_err());
        assert!(
            !store.conn.lock().unwrap().is_autocommit(),
            "the failed savepoint is still open: the case that lock() ends"
        );
        // The reader ends; the next calls work, and the failed write left nothing.
        backup.execute_batch("COMMIT").unwrap();
        assert_eq!(batches(&store.lock().unwrap()), 0);
        assert!(store.lock().unwrap().is_autocommit());
        store.begin_batch(&anchor(1)).unwrap();
        drop(store);
        assert_eq!(batches(&Connection::open(&path).unwrap()), 1, "and this one is on disk");
    }

    #[test]
    fn a_staged_replay_keeps_its_transaction_and_is_dropped_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        let store = IndexerStore::open(&path).unwrap();
        let replay = IndexerStore::replay_writer(&path).unwrap();
        replay.begin_batch(&anchor(1)).unwrap();
        assert!(!replay.lock().unwrap().is_autocommit());
        for writer in [&store, &replay] {
            assert_eq!(
                pragma(&writer.lock().unwrap(), "journal_size_limit"),
                WRITE_AHEAD_LOG_KEPT_BYTES.to_string()
            );
        }
        assert_eq!(batches(&store.lock().unwrap()), 0);
        drop(replay);
        assert_eq!(batches(&store.lock().unwrap()), 0);
        let replay = IndexerStore::replay_writer(&path).unwrap();
        replay.begin_batch(&anchor(1)).unwrap();
        replay.commit_replay().unwrap();
        assert_eq!(batches(&store.lock().unwrap()), 1);
    }
}
