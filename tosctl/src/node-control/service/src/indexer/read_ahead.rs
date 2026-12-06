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

/// A shard block's lifetime is extended by each ready height that refers to it.
struct BlockClaim {
    last_height: u32,
    started_at: u32,
    task: Option<AbortHandle>,
    reads: Option<BlockReads>,
}

/// All publication and child registration share this lock with cancellation.
#[derive(Default)]
struct Generation {
    closed: bool,
    first_height: u32,
    heights: BTreeMap<u32, HeightReads>,
    claims: HashMap<BlockFullId, BlockClaim>,
}

impl Generation {
    fn seeded(already_indexed: &[BlockFullId]) -> Self {
        let claims = already_indexed
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    BlockClaim {
                        last_height: ALREADY_INDEXED,
                        started_at: 0,
                        task: None,
                        reads: None,
                    },
                )
            })
            .collect();
        Self { claims, ..Self::default() }
    }

    fn accepts(&self, height: u32) -> bool {
        !self.closed && height >= self.first_height
    }

    fn claim_block(
        &mut self,
        id: BlockFullId,
        height: u32,
        spawn: impl FnOnce() -> AbortHandle,
    ) -> bool {
        if !self.accepts(height) {
            return false;
        }
        match self.claims.entry(id) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let claim = entry.get_mut();
                claim.last_height = claim.last_height.max(height);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(BlockClaim {
                    last_height: height,
                    started_at: height,
                    task: Some(spawn()),
                    reads: None,
                });
            }
        }
        true
    }

    fn close(&mut self) {
        self.closed = true;
        self.heights.clear();
        for (_, claim) in self.claims.drain() {
            if let Some(task) = claim.task {
                task.abort();
            }
        }
    }

    fn evict_below(&mut self, seqno: u32) {
        self.first_height = self.first_height.max(seqno);
        self.heights.retain(|&height, _| height >= self.first_height);
        self.claims.retain(|_, claim| {
            if claim.last_height >= self.first_height {
                return true;
            }
            if let Some(task) = &claim.task {
                task.abort();
            }
            false
        });
    }
}

pub(super) struct ReadAhead {
    heights: u32,
    shared: Arc<Shared>,
    seed: Vec<BlockFullId>,
    generation: Arc<Mutex<Generation>>,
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
        let generation = Arc::new(Mutex::new(Generation::seeded(&already_indexed)));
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
        let generation = self.generation.lock().ok()?;
        generation.heights.get(&seqno).map(|reads| reads.master.clone())
    }

    /// The masterchain block's own scan, if it was read for exactly `anchor`.
    pub(super) fn take_master_scan(
        &mut self,
        anchor: &MasterchainCheckpoint,
    ) -> Option<ScannedBlock> {
        let mut generation = self.generation.lock().ok()?;
        let reads = generation.heights.get_mut(&anchor.seqno)?;
        if !is_anchor(&reads.master, anchor) {
            return None;
        }
        let scanned = reads.master_scan.take()?;
        drop(generation);
        Some(restamp(scanned, anchor.seqno))
    }

    /// The raw proof-derived parents read for exactly `id`. The caller still
    /// validates them.
    pub(super) fn take_parents(&mut self, id: &BlockFullId) -> Option<Vec<BlockIdExt>> {
        let mut generation = self.generation.lock().ok()?;
        generation.claims.get_mut(id)?.reads.as_mut()?.parents.take()
    }

    /// The scan read for exactly `id`, stamped as observed at `observed_mc_seqno`.
    pub(super) fn take_scan(
        &mut self,
        id: &BlockFullId,
        observed_mc_seqno: u32,
    ) -> Option<ScannedBlock> {
        let mut generation = self.generation.lock().ok()?;
        let scanned = generation.claims.get_mut(id)?.reads.as_mut()?.scan.take()?;
        drop(generation);
        Some(restamp(scanned, observed_mc_seqno))
    }

    /// Drops everything read ahead and stops the reads in flight. Called
    /// whenever the indexer discards what it was assembling.
    pub(super) fn clear(&mut self) {
        self.abort_all();
        self.generation = Arc::new(Mutex::new(Generation::seeded(&self.seed)));
    }

    fn abort_all(&mut self) {
        if let Ok(mut generation) = self.generation.lock() {
            generation.close();
        }
        for (_, task) in std::mem::take(&mut self.height_tasks) {
            task.abort();
        }
    }

    fn evict_below(&mut self, seqno: u32) {
        if let Ok(mut generation) = self.generation.lock() {
            generation.evict_below(seqno);
        }
        let retained = self.height_tasks.split_off(&seqno);
        for (_, task) in std::mem::replace(&mut self.height_tasks, retained) {
            task.abort();
        }
    }

    /// Height tasks, ready heights, and shard-block reads held.
    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize, usize) {
        let generation = self.generation.lock().unwrap();
        let reads = generation.claims.values().filter(|claim| claim.reads.is_some()).count();
        (self.height_tasks.len(), generation.heights.len(), reads)
    }

    /// Waits until every task started so far has finished.
    #[cfg(test)]
    pub(super) async fn settle(&self) {
        loop {
            let heights_done = self.height_tasks.values().all(AbortHandle::is_finished);
            let blocks_done = self
                .generation
                .lock()
                .unwrap()
                .claims
                .values()
                .filter_map(|claim| claim.task.as_ref())
                .all(AbortHandle::is_finished);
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
async fn read_height(shared: Arc<Shared>, generation: Arc<Mutex<Generation>>, height: u32) {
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
    {
        let Ok(mut state) = generation.lock() else { return };
        if !state.accepts(height) {
            return;
        }
        state.heights.insert(height, HeightReads { master, master_scan });
    }
    for head in shards.unwrap_or_default() {
        let Ok(id) = full_id(&head) else { continue };
        // A zerostate descriptor is settled without a block read.
        if id.seqno == 0 {
            continue;
        }
        let Ok(mut state) = generation.lock() else { return };
        if !state.claim_block(id.clone(), height, || {
            tokio::spawn(read_block(shared.clone(), generation.clone(), head, id, height))
                .abort_handle()
        }) {
            return;
        }
    }
}

async fn read_block(
    shared: Arc<Shared>,
    generation: Arc<Mutex<Generation>>,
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
    // An expired claim may have been replaced by a later height while this
    // task was finishing. Only the task that owns the current claim may publish.
    if let Ok(mut state) = generation.lock()
        && let Some(claim) = state.claims.get_mut(&id)
        && claim.started_at == height
    {
        claim.reads = Some(BlockReads { parents, scan });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn closing_a_generation_refuses_child_registration_after_the_lookup() {
        let generation = Arc::new(Mutex::new(Generation::default()));
        let worker_generation = generation.clone();
        let (found, looked_up) = oneshot::channel();
        let (resume, register) = oneshot::channel();
        let worker = tokio::spawn(async move {
            let head = BlockFullId {
                workchain: 0,
                shard: i64::MIN,
                seqno: 1,
                root_hash: "01".repeat(32),
                file_hash: "02".repeat(32),
            };
            found.send(()).unwrap();
            register.await.unwrap();
            assert!(!worker_generation.lock().unwrap().claim_block(head, 1, || panic!(
                "a closed generation must not spawn a shard task"
            )));
        });
        looked_up.await.unwrap();
        generation.lock().unwrap().close();
        resume.send(()).unwrap();
        worker.await.unwrap();
        assert!(generation.lock().unwrap().claims.is_empty());
    }
}
