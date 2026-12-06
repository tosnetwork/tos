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
//! identity of a masterchain height, its transaction pages, and the
//! transaction pages and proof-derived parents of the shard blocks it
//! references. This module fetches them for the next few heights in the
//! background, so a step usually finds its input already read.
//!
//! What it does not change:
//! - The store is written by the indexer task alone, in the same order and
//!   with the same checks as without read-ahead. Nothing here writes.
//! - Every prefetched read is the same call the step would make, and goes
//!   through the same validation when the step consumes it (exact page
//!   identity, proof-parent shape). Reads are served only for the exact
//!   block they were read for: masterchain reads for the batch anchored on
//!   that block, shard-block reads by full identity, both hashes included.
//! - A height's shard list is never served from here. The node's answer does
//!   not name the masterchain block it was read from, so the step reads it
//!   itself. Read-ahead uses its own copy only to decide which shard blocks
//!   to prefetch; a wrong guess costs a read, never a wrong row.
//! - The pre-publish re-check of a masterchain height's identity is never
//!   served from here: it exists to observe the chain as it is now.
//! - A step never waits for read-ahead. What is not ready when the step
//!   needs it is a miss: the step reads for itself and fails, or succeeds,
//!   exactly as it would have.
//!
//! Memory: at most `heights` heights are in flight or ready at once, plus the
//! shard-block reads they started. Entries whose last referencing height is
//! below the one being opened are dropped. Discarding (`clear`) and dropping
//! the read-ahead abort every task it started; tasks of a discarded
//! generation can only write into that generation, which nothing reads.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use chain_rpc_client::v2::data_models::BlockIdExt;
use common::time_format;
use contracts::{ChainProvider, MasterchainCheckpoint};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;

use super::indexer_task::{
    ScannedBlock, full_id, is_anchor, masterchain_block_id, scan_exact_block,
};
use super::store::BlockFullId;

/// Seed entries for blocks the index already holds: never read, never evicted.
const ALREADY_INDEXED: u32 = u32::MAX;

/// What was read ahead for one masterchain height.
struct HeightReads {
    master: BlockFullId,
    master_scan: Option<ScannedBlock>,
}

/// What was read ahead for one exact shard block.
struct BlockReads {
    parents: Option<Vec<BlockIdExt>>,
    scan: Option<ScannedBlock>,
}

/// Connection to the node, shared by every generation so the concurrency
/// bound holds across a discard as well.
struct Shared {
    provider: Arc<dyn ChainProvider>,
    master_shard: i64,
    permits: Semaphore,
}

/// Everything read since the last discard. Tasks write only into the
/// generation they were started in.
#[derive(Default)]
struct Generation {
    heights: Mutex<BTreeMap<u32, HeightReads>>,
    /// Shard blocks some task has taken on, with the highest height that
    /// references them, so a head referenced by consecutive heights is read
    /// once and kept until the last of them is opened.
    claimed: Mutex<HashMap<BlockFullId, u32>>,
    blocks: Mutex<HashMap<BlockFullId, BlockReads>>,
    block_tasks: Mutex<Vec<AbortHandle>>,
}

impl Generation {
    fn seeded(already_indexed: &[BlockFullId]) -> Self {
        let claimed = already_indexed.iter().map(|id| (id.clone(), ALREADY_INDEXED)).collect();
        Self { claimed: Mutex::new(claimed), ..Self::default() }
    }

    fn abort_block_tasks(&self) {
        if let Ok(mut tasks) = self.block_tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

pub(super) struct ReadAhead {
    heights: u32,
    shared: Arc<Shared>,
    seed: Vec<BlockFullId>,
    generation: Arc<Generation>,
    height_tasks: BTreeMap<u32, AbortHandle>,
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
        let generation = Arc::new(Generation::seeded(&already_indexed));
        Self {
            heights,
            shared: Arc::new(Shared {
                provider,
                master_shard,
                permits: Semaphore::new(usize::try_from(concurrency.max(1)).unwrap_or(1)),
            }),
            seed: already_indexed,
            generation,
            height_tasks: BTreeMap::new(),
        }
    }

    /// Makes sure heights `seqno ..= min(seqno + heights - 1, target)` are
    /// being read, and returns the identity read for `seqno` if it is
    /// already there. Never waits: `None` (read-ahead off, the read not
    /// finished, or failed) means the caller looks the height up itself.
    pub(super) fn master_id(&mut self, seqno: u32, target: u32) -> Option<BlockFullId> {
        if self.heights == 0 {
            return None;
        }
        self.evict_below(seqno);
        let last = seqno.saturating_add(self.heights.saturating_sub(1)).min(target);
        let mut height = seqno;
        while height <= last {
            if !self.height_tasks.contains_key(&height) {
                let task =
                    tokio::spawn(read_height(self.shared.clone(), self.generation.clone(), height));
                self.height_tasks.insert(height, task.abort_handle());
            }
            let Some(next) = height.checked_add(1) else { break };
            height = next;
        }
        let heights = self.generation.heights.lock().ok()?;
        heights.get(&seqno).map(|reads| reads.master.clone())
    }

    /// The masterchain block's own scan, if it was read for exactly `anchor`.
    pub(super) fn take_master_scan(
        &mut self,
        anchor: &MasterchainCheckpoint,
    ) -> Option<ScannedBlock> {
        let mut heights = self.generation.heights.lock().ok()?;
        let reads = heights.get_mut(&anchor.seqno)?;
        if !is_anchor(&reads.master, anchor) {
            return None;
        }
        let scanned = reads.master_scan.take()?;
        drop(heights);
        Some(restamp(scanned, anchor.seqno))
    }

    /// The raw proof-derived parents read for exactly `id`. The caller still
    /// validates them.
    pub(super) fn take_parents(&mut self, id: &BlockFullId) -> Option<Vec<BlockIdExt>> {
        let mut blocks = self.generation.blocks.lock().ok()?;
        blocks.get_mut(id)?.parents.take()
    }

    /// The scan read for exactly `id`, stamped as observed at `observed_mc_seqno`.
    pub(super) fn take_scan(
        &mut self,
        id: &BlockFullId,
        observed_mc_seqno: u32,
    ) -> Option<ScannedBlock> {
        let mut blocks = self.generation.blocks.lock().ok()?;
        let scanned = blocks.get_mut(id)?.scan.take()?;
        drop(blocks);
        Some(restamp(scanned, observed_mc_seqno))
    }

    /// Drops everything read ahead and stops the reads in flight. Called
    /// whenever the indexer discards what it was assembling. A task that
    /// finishes after this writes into the discarded generation only.
    pub(super) fn clear(&mut self) {
        self.abort_all();
        self.generation = Arc::new(Generation::seeded(&self.seed));
    }

    fn abort_all(&mut self) {
        for (_, task) in std::mem::take(&mut self.height_tasks) {
            task.abort();
        }
        self.generation.abort_block_tasks();
    }

    fn evict_below(&mut self, seqno: u32) {
        let passed = self.height_tasks.split_off(&seqno);
        for (_, task) in std::mem::replace(&mut self.height_tasks, passed) {
            task.abort();
        }
        if let Ok(mut heights) = self.generation.heights.lock() {
            heights.retain(|&height, _| height >= seqno);
        }
        // Lock order everywhere: `claimed`, then `blocks`.
        if let Ok(mut claimed) = self.generation.claimed.lock() {
            claimed.retain(|_, height| *height >= seqno);
            if let Ok(mut blocks) = self.generation.blocks.lock() {
                blocks.retain(|id, _| claimed.contains_key(id));
            }
        }
        if let Ok(mut tasks) = self.generation.block_tasks.lock() {
            tasks.retain(|task| !task.is_finished());
        }
    }

    /// Height tasks, ready heights, and shard-block reads held.
    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize, usize) {
        let heights = self.generation.heights.lock().map(|h| h.len()).unwrap_or(usize::MAX);
        let blocks = self.generation.blocks.lock().map(|b| b.len()).unwrap_or(usize::MAX);
        (self.height_tasks.len(), heights, blocks)
    }

    /// Waits until every task started so far has finished.
    #[cfg(test)]
    pub(super) async fn settle(&self) {
        loop {
            let heights_done = self.height_tasks.values().all(AbortHandle::is_finished);
            let blocks_done = self
                .generation
                .block_tasks
                .lock()
                .map(|tasks| tasks.iter().all(AbortHandle::is_finished))
                .unwrap_or(true);
            if heights_done && blocks_done {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        self.abort_all();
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

/// Reads one height: its identity, then its own scan and its shard list side
/// by side. Publishes the height's reads, then starts a read of every shard
/// block in the list that no other task has taken on.
async fn read_height(shared: Arc<Shared>, generation: Arc<Generation>, height: u32) {
    let master = {
        let Ok(_permit) = shared.permits.acquire().await else { return };
        match masterchain_block_id(&shared.provider, shared.master_shard, height).await {
            Ok(master) => master,
            Err(_) => return,
        }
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
    if let Ok(mut heights) = generation.heights.lock() {
        heights.insert(height, HeightReads { master, master_scan });
    }
    for head in shards.unwrap_or_default() {
        let Ok(id) = full_id(&head) else { continue };
        // A zerostate descriptor is settled without a read; it is not a
        // block that can be fetched.
        if id.seqno == 0 {
            continue;
        }
        let newly_claimed = generation
            .claimed
            .lock()
            .map(|mut claimed| match claimed.get_mut(&id) {
                Some(last) => {
                    *last = (*last).max(height);
                    false
                }
                None => {
                    claimed.insert(id.clone(), height);
                    true
                }
            })
            .unwrap_or(false);
        if newly_claimed {
            let task =
                tokio::spawn(read_block(shared.clone(), generation.clone(), head, id, height));
            if let Ok(mut tasks) = generation.block_tasks.lock() {
                tasks.push(task.abort_handle());
            }
        }
    }
}

async fn read_block(
    shared: Arc<Shared>,
    generation: Arc<Generation>,
    head: BlockIdExt,
    id: BlockFullId,
    height: u32,
) {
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
    // Kept only while some height still references the block; a claim
    // evicted while this read ran leaves nothing behind. Lock order:
    // `claimed`, then `blocks`, as in eviction.
    if let Ok(claimed) = generation.claimed.lock()
        && claimed.contains_key(&id)
        && let Ok(mut blocks) = generation.blocks.lock()
    {
        blocks.insert(id, BlockReads { parents, scan });
    }
}
