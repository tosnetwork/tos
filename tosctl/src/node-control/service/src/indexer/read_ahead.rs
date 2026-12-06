/*
 * Copyright (C) 2025-2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Read-ahead for the explorer indexer.
//!
//! The indexer applies masterchain heights strictly in order, one durable
//! step at a time, and each step used to wait for its own node reads. Most of
//! those reads do not depend on anything the indexer writes: the exact
//! identity of a masterchain height, its transaction pages, the shard heads it
//! references, and those heads' transaction pages and proof-derived parents.
//! This module fetches them for the next few heights in the background, so a
//! step usually finds its input already read.
//!
//! What it does not change:
//! - The store is written by the indexer task alone, in the same order and
//!   with the same checks as without read-ahead. Nothing here writes.
//! - Every prefetched read is the same call the step would make, and goes
//!   through the same validation when the step consumes it (exact page
//!   identity, proof-parent shape). Block reads are keyed by full identity,
//!   both hashes included, so a prefetched answer can only stand for the
//!   block it was read for.
//! - The pre-publish re-check of a masterchain height's identity is never
//!   served from here: it exists to observe the chain as it is now.
//! - A failed or missing prefetch is not an error. The step then reads for
//!   itself and fails, or succeeds, exactly as it would have.
//!
//! Memory: at most `heights` heights are pending or ready at once, plus the
//! shard-head reads they started; entries for heights below the one being
//! opened are dropped, and the whole read-ahead is dropped (aborting its
//! tasks) when the scan pass ends or anything it holds is discarded.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chain_rpc_client::v2::data_models::BlockIdExt;
use common::time_format;
use contracts::{ChainProvider, MasterchainCheckpoint};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::indexer_task::{
    ScannedBlock, full_id, is_anchor, masterchain_block_id, scan_exact_block,
};
use super::store::BlockFullId;

/// What was read ahead for one masterchain height.
struct HeightReads {
    master: BlockFullId,
    master_scan: Option<ScannedBlock>,
    shards: Option<Vec<BlockIdExt>>,
}

/// What was read ahead for one exact shard block.
struct BlockReads {
    /// The height whose task read it; dropped once that height is passed.
    height: u32,
    parents: Option<Vec<BlockIdExt>>,
    scan: Option<ScannedBlock>,
}

/// Aborts its task when dropped, so abandoning the read-ahead stops its
/// reads instead of leaving them running against the node.
struct AbortOnDrop(JoinHandle<Option<HeightReads>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// State shared with the background tasks.
struct Shared {
    provider: Arc<dyn ChainProvider>,
    master_shard: i64,
    permits: Semaphore,
    /// Shard blocks some task has taken on, so a head referenced by several
    /// consecutive heights is read once.
    claimed: Mutex<HashSet<BlockFullId>>,
    blocks: Mutex<HashMap<BlockFullId, BlockReads>>,
}

pub(super) struct ReadAhead {
    heights: u32,
    shared: Arc<Shared>,
    pending: BTreeMap<u32, AbortOnDrop>,
    ready: BTreeMap<u32, HeightReads>,
}

impl ReadAhead {
    /// `heights == 0` disables read-ahead: every lookup misses and every
    /// step reads for itself. `already_indexed` names shard blocks the index
    /// holds (the published frontier); they are never read ahead, since the
    /// step settles them without a read.
    pub(super) fn new(
        provider: Arc<dyn ChainProvider>,
        master_shard: i64,
        heights: u32,
        concurrency: u32,
        already_indexed: Vec<BlockFullId>,
    ) -> Self {
        Self {
            heights,
            shared: Arc::new(Shared {
                provider,
                master_shard,
                permits: Semaphore::new(usize::try_from(concurrency.max(1)).unwrap_or(1)),
                claimed: Mutex::new(already_indexed.into_iter().collect()),
                blocks: Mutex::new(HashMap::new()),
            }),
            pending: BTreeMap::new(),
            ready: BTreeMap::new(),
        }
    }

    /// The identity read ahead for masterchain height `seqno`, after making
    /// sure heights `seqno ..= min(seqno + heights - 1, target)` are being
    /// read. `None` when read-ahead is off or the read failed; the caller
    /// then looks the height up itself.
    pub(super) async fn master_id(&mut self, seqno: u32, target: u32) -> Option<BlockFullId> {
        if self.heights == 0 {
            return None;
        }
        self.evict_below(seqno);
        let last = seqno.saturating_add(self.heights.saturating_sub(1)).min(target);
        let mut height = seqno;
        while height <= last {
            if !self.pending.contains_key(&height) && !self.ready.contains_key(&height) {
                let shared = self.shared.clone();
                let task = tokio::spawn(read_height(shared, height));
                self.pending.insert(height, AbortOnDrop(task));
            }
            let Some(next) = height.checked_add(1) else { break };
            height = next;
        }
        if let Some(mut task) = self.pending.remove(&seqno) {
            // A cancelled or panicked task is a miss. Aborting the finished
            // task when the wrapper drops is harmless.
            match (&mut task.0).await {
                Ok(Some(reads)) => {
                    self.ready.insert(seqno, reads);
                }
                Ok(None) | Err(_) => return None,
            }
        }
        self.ready.get(&seqno).map(|reads| reads.master.clone())
    }

    /// The masterchain block's own scan, if it was read for exactly `anchor`.
    pub(super) fn take_master_scan(
        &mut self,
        anchor: &MasterchainCheckpoint,
    ) -> Option<ScannedBlock> {
        let reads = self.ready.get_mut(&anchor.seqno)?;
        if !is_anchor(&reads.master, anchor) {
            return None;
        }
        reads.master_scan.take().map(|scanned| restamp(scanned, anchor.seqno))
    }

    /// The shard heads read at `anchor`'s height, if read for exactly `anchor`.
    pub(super) fn take_shards(
        &mut self,
        anchor: &MasterchainCheckpoint,
    ) -> Option<Vec<BlockIdExt>> {
        let reads = self.ready.get_mut(&anchor.seqno)?;
        if !is_anchor(&reads.master, anchor) {
            return None;
        }
        reads.shards.take()
    }

    /// The raw proof-derived parents read for exactly `id`. The caller still
    /// validates them.
    pub(super) fn take_parents(&mut self, id: &BlockFullId) -> Option<Vec<BlockIdExt>> {
        let mut blocks = self.shared.blocks.lock().ok()?;
        blocks.get_mut(id)?.parents.take()
    }

    /// The scan read for exactly `id`, stamped as observed at `observed_mc_seqno`.
    pub(super) fn take_scan(
        &mut self,
        id: &BlockFullId,
        observed_mc_seqno: u32,
    ) -> Option<ScannedBlock> {
        let mut blocks = self.shared.blocks.lock().ok()?;
        let scanned = blocks.get_mut(id)?.scan.take()?;
        drop(blocks);
        Some(restamp(scanned, observed_mc_seqno))
    }

    /// Drops everything read ahead and stops the reads in flight. Called
    /// whenever the indexer discards or rebuilds what it was assembling.
    pub(super) fn clear(&mut self) {
        self.pending.clear();
        self.ready.clear();
        if let Ok(mut claimed) = self.shared.claimed.lock() {
            claimed.clear();
        }
        if let Ok(mut blocks) = self.shared.blocks.lock() {
            blocks.clear();
        }
    }

    fn evict_below(&mut self, seqno: u32) {
        self.pending.retain(|&height, _| height >= seqno);
        self.ready.retain(|&height, _| height >= seqno);
        if let Ok(mut blocks) = self.shared.blocks.lock() {
            blocks.retain(|_, reads| reads.height >= seqno);
        }
    }

    /// Heights pending, heights ready, and shard-block reads held.
    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize, usize) {
        let blocks = self.shared.blocks.lock().map(|b| b.len()).unwrap_or(usize::MAX);
        (self.pending.len(), self.ready.len(), blocks)
    }
}

/// Rows from a prefetched scan carry the moment and the masterchain height
/// at which they are applied, exactly as a scan made at that step would.
fn restamp(mut scanned: ScannedBlock, observed_mc_seqno: u32) -> ScannedBlock {
    let indexed_at = time_format::now();
    scanned.block.indexed_at = indexed_at;
    scanned.block.observed_mc_seqno = observed_mc_seqno;
    for transaction in &mut scanned.transactions {
        transaction.indexed_at = indexed_at;
    }
    scanned
}

/// Reads one height: its identity, then its own scan and its shard heads
/// side by side, then every head no other task has taken on.
async fn read_height(shared: Arc<Shared>, height: u32) -> Option<HeightReads> {
    let master = {
        let _permit = shared.permits.acquire().await.ok()?;
        masterchain_block_id(&shared.provider, shared.master_shard, height).await.ok()?
    };
    let (master_scan, shards) = tokio::join!(
        async {
            let _permit = shared.permits.acquire().await.ok()?;
            scan_exact_block(&shared.provider, &master, height).await.ok()
        },
        async {
            let _permit = shared.permits.acquire().await.ok()?;
            shared.provider.get_shards(height).await.ok().map(|info| info.shards)
        },
    );
    if let Some(heads) = &shards {
        // Dropping the set (when this task is aborted) aborts these too.
        let mut reads = tokio::task::JoinSet::new();
        for head in heads {
            let Ok(id) = full_id(head) else { continue };
            // A zerostate descriptor is settled without a read; it is not a
            // block that can be fetched.
            if id.seqno == 0 {
                continue;
            }
            let newly_claimed =
                shared.claimed.lock().map(|mut c| c.insert(id.clone())).unwrap_or(false);
            if newly_claimed {
                reads.spawn(read_block(shared.clone(), head.clone(), id, height));
            }
        }
        while reads.join_next().await.is_some() {}
    }
    Some(HeightReads { master, master_scan, shards })
}

async fn read_block(shared: Arc<Shared>, head: BlockIdExt, id: BlockFullId, height: u32) {
    let (parents, scan) = tokio::join!(
        async {
            let _permit = shared.permits.acquire().await.ok()?;
            shared.provider.get_block_parents(&head).await.ok()
        },
        async {
            let _permit = shared.permits.acquire().await.ok()?;
            scan_exact_block(&shared.provider, &id, height).await.ok()
        },
    );
    if let Ok(mut blocks) = shared.blocks.lock() {
        blocks.insert(id, BlockReads { height, parents, scan });
    }
}
