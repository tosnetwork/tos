/*
 * Copyright (C) 2025-2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! A request pacer for the indexer's node reads.
//!
//! A node meters each source address over a sliding window and refuses what
//! exceeds it. An indexer that is refused mid-height abandons the pass and
//! repeats it on the next tick, so running into that budget costs more than
//! staying under it. Every read the indexer makes, the read-ahead's included,
//! goes through one pacer and so cannot exceed the configured rate, however
//! many reads are in flight.
//!
//! The pacer counts provider calls. A client configured with several
//! endpoints may retry one call on another endpoint without spending another
//! token; endpoints that are the same node share that node's budget, so the
//! indexer should be pointed at one endpoint per node.
use std::sync::Arc;
use std::time::Duration;

use chain_block::{Cell, ConfigParamEnum, MsgAddressInt};
use chain_rpc_client::v2::data_models::BlockIdExt;
use common::tvm_stack_parser::TvmStackParser;
use contracts::chain_provider::{
    AddressInfo, BlockTransactionsExtPage, BlockTransactionsPage, ExtendedAddressInfo,
    MasterchainInfo, ShardsInfo, WalletInfo,
};
use contracts::config_contract::{ProposalAnswer, ProposalRead};
use contracts::{ChainProvider, MasterchainCheckpoint};
use tl_api::tos::tvm::StackEntry;
use tokio::time::Instant;

/// Token bucket: `rate` requests per second, with at most `burst` saved up.
///
/// Over any window of `w` seconds it admits at most `rate * w + burst`
/// requests, so a burst never exceeds a quarter of a second's worth on top
/// of the steady rate.
pub(super) struct RequestPacer {
    rate: f64,
    burst: f64,
    state: tokio::sync::Mutex<PacerState>,
}

struct PacerState {
    tokens: f64,
    last: Instant,
}

impl RequestPacer {
    /// `per_second` is validated by the configuration to be at least 1; a
    /// zero here is still treated as one rather than as "unpaced".
    pub(super) fn new(per_second: u32) -> Self {
        let rate = f64::from(per_second.max(1));
        let burst = (rate / 4.0).max(1.0);
        Self {
            rate,
            burst,
            state: tokio::sync::Mutex::new(PacerState { tokens: burst, last: Instant::now() }),
        }
    }

    /// Waits until one request may be sent.
    pub(super) async fn acquire(&self) {
        loop {
            let wait = {
                let mut state = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
                state.tokens = (state.tokens + elapsed * self.rate).min(self.burst);
                state.last = now;
                if state.tokens >= 1.0 {
                    state.tokens -= 1.0;
                    return;
                }
                Duration::from_secs_f64((1.0 - state.tokens) / self.rate)
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// A [`ChainProvider`] that spends one pacer token before every call.
pub(super) struct PacedChainProvider {
    inner: Arc<dyn ChainProvider>,
    pacer: RequestPacer,
}

impl PacedChainProvider {
    pub(super) fn new(inner: Arc<dyn ChainProvider>, per_second: u32) -> Self {
        Self { inner, pacer: RequestPacer::new(per_second) }
    }
}

#[async_trait::async_trait]
impl ChainProvider for PacedChainProvider {
    async fn run_get_method(
        &self,
        address: String,
        method: &str,
        stack: Vec<StackEntry>,
    ) -> anyhow::Result<TvmStackParser> {
        self.pacer.acquire().await;
        self.inner.run_get_method(address, method, stack).await
    }

    async fn run_get_method_at_unverified(
        &self,
        address: String,
        method: &str,
        stack: Vec<StackEntry>,
        checkpoint: &MasterchainCheckpoint,
    ) -> anyhow::Result<TvmStackParser> {
        self.pacer.acquire().await;
        self.inner.run_get_method_at_unverified(address, method, stack, checkpoint).await
    }

    async fn get_balance(&self, address: &MsgAddressInt) -> anyhow::Result<u64> {
        self.pacer.acquire().await;
        self.inner.get_balance(address).await
    }

    async fn read_proposals(
        &self,
        address: &MsgAddressInt,
        read: ProposalRead,
    ) -> anyhow::Result<ProposalAnswer> {
        self.pacer.acquire().await;
        self.inner.read_proposals(address, read).await
    }

    async fn get_balance_at_unverified(
        &self,
        address: &MsgAddressInt,
        checkpoint: &MasterchainCheckpoint,
    ) -> anyhow::Result<u64> {
        self.pacer.acquire().await;
        self.inner.get_balance_at_unverified(address, checkpoint).await
    }

    async fn get_address_info_at_unverified(
        &self,
        address: &MsgAddressInt,
        checkpoint: &MasterchainCheckpoint,
    ) -> anyhow::Result<AddressInfo> {
        self.pacer.acquire().await;
        self.inner.get_address_info_at_unverified(address, checkpoint).await
    }

    async fn get_config_param_at_unverified(
        &self,
        param_id: u32,
        checkpoint: &MasterchainCheckpoint,
    ) -> anyhow::Result<ConfigParamEnum> {
        self.pacer.acquire().await;
        self.inner.get_config_param_at_unverified(param_id, checkpoint).await
    }

    async fn get_optional_config_param_cell_at_unverified(
        &self,
        param_id: u32,
        checkpoint: &MasterchainCheckpoint,
    ) -> anyhow::Result<Option<Cell>> {
        self.pacer.acquire().await;
        self.inner.get_optional_config_param_cell_at_unverified(param_id, checkpoint).await
    }

    async fn send_boc(&self, boc: &[u8]) -> anyhow::Result<()> {
        self.pacer.acquire().await;
        self.inner.send_boc(boc).await
    }

    async fn get_config_param(&self, param_id: u32) -> anyhow::Result<ConfigParamEnum> {
        self.pacer.acquire().await;
        self.inner.get_config_param(param_id).await
    }

    async fn get_config_param_cell(&self, param_id: u32) -> anyhow::Result<Cell> {
        self.pacer.acquire().await;
        self.inner.get_config_param_cell(param_id).await
    }

    async fn get_optional_config_param(
        &self,
        param_id: u32,
    ) -> anyhow::Result<Option<ConfigParamEnum>> {
        self.pacer.acquire().await;
        self.inner.get_optional_config_param(param_id).await
    }

    async fn get_address_info(&self, address: &MsgAddressInt) -> anyhow::Result<AddressInfo> {
        self.pacer.acquire().await;
        self.inner.get_address_info(address).await
    }

    async fn get_extended_address_info(
        &self,
        address: &MsgAddressInt,
    ) -> anyhow::Result<ExtendedAddressInfo> {
        self.pacer.acquire().await;
        self.inner.get_extended_address_info(address).await
    }

    async fn get_wallet_info(&self, address: &MsgAddressInt) -> anyhow::Result<WalletInfo> {
        self.pacer.acquire().await;
        self.inner.get_wallet_info(address).await
    }

    async fn get_masterchain_info(&self) -> anyhow::Result<MasterchainInfo> {
        self.pacer.acquire().await;
        self.inner.get_masterchain_info().await
    }

    async fn get_shards(&self, seqno: u32) -> anyhow::Result<ShardsInfo> {
        self.pacer.acquire().await;
        self.inner.get_shards(seqno).await
    }

    async fn get_block_parents(&self, id: &BlockIdExt) -> anyhow::Result<Vec<BlockIdExt>> {
        self.pacer.acquire().await;
        self.inner.get_block_parents(id).await
    }

    async fn get_block_transactions_page(
        &self,
        workchain: i32,
        shard: i64,
        seqno: u32,
        after_lt: Option<u64>,
        after_account: Option<&str>,
        count: u32,
    ) -> anyhow::Result<BlockTransactionsPage> {
        self.pacer.acquire().await;
        self.inner
            .get_block_transactions_page(workchain, shard, seqno, after_lt, after_account, count)
            .await
    }

    async fn get_block_transactions_ext_page(
        &self,
        workchain: i32,
        shard: i64,
        seqno: u32,
        after_lt: Option<u64>,
        after_account: Option<&str>,
        count: u32,
    ) -> anyhow::Result<BlockTransactionsExtPage> {
        self.pacer.acquire().await;
        self.inner
            .get_block_transactions_ext_page(
                workchain,
                shard,
                seqno,
                after_lt,
                after_account,
                count,
            )
            .await
    }

    async fn get_block_timestamp(
        &self,
        workchain: i32,
        shard: i64,
        seqno: u32,
    ) -> anyhow::Result<u32> {
        self.pacer.acquire().await;
        self.inner.get_block_timestamp(workchain, shard, seqno).await
    }

    async fn get_exact_block_timestamp(&self, id: &BlockIdExt) -> anyhow::Result<u32> {
        self.pacer.acquire().await;
        self.inner.get_exact_block_timestamp(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn admits_the_burst_then_the_steady_rate() {
        // 40/s: a burst of 10, then one every 25 ms.
        let pacer = RequestPacer::new(40);
        let start = Instant::now();
        for _ in 0..10 {
            pacer.acquire().await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO, "the saved-up burst is immediate");
        for _ in 0..40 {
            pacer.acquire().await;
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(999) && elapsed <= Duration::from_millis(1001),
            "forty more at 40/s take one second, took {elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn any_ten_second_window_stays_within_rate_plus_burst() {
        let pacer = Arc::new(RequestPacer::new(40));
        let admitted = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));
        let mut workers = Vec::new();
        // Many concurrent callers cannot buy extra admissions.
        for _ in 0..16 {
            let pacer = pacer.clone();
            let admitted = admitted.clone();
            workers.push(tokio::spawn(async move {
                for _ in 0..60 {
                    pacer.acquire().await;
                    if let Ok(mut log) = admitted.lock() {
                        log.push(Instant::now());
                    }
                }
            }));
        }
        for worker in workers {
            assert!(worker.await.is_ok());
        }
        let log = admitted.lock().map(|log| log.clone()).unwrap_or_default();
        assert_eq!(log.len(), 16 * 60);
        let window = Duration::from_secs(10);
        let mut worst = 0usize;
        for (i, &from) in log.iter().enumerate() {
            let within = log[i..].iter().take_while(|&&t| t < from + window).count();
            worst = worst.max(within);
        }
        // 40/s for 10 s plus a burst of 10.
        assert!(worst <= 410, "{worst} requests fell in one 10 s window");
        assert!(worst >= 395, "the pacer should not throttle below its rate: {worst}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_rate_is_paced_at_one_per_second_not_unpaced() {
        let pacer = RequestPacer::new(0);
        let start = Instant::now();
        for _ in 0..3 {
            pacer.acquire().await;
        }
        assert!(start.elapsed() >= Duration::from_secs(2));
    }
}
