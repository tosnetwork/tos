// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The chain, the wallet and the node of a running network.
use super::{
    Account, AccountView, Payment, Position, RegistryChain, Signed, Step, Ui, WalletView, step,
};
use crate::commands::nodectl::{
    utils::{
        get_wallet_config, load_config_vault_rpc_client, make_wallet, node_adnl_config,
        select_node, wallet_address,
    },
    vote_cmd::pinned_wallet_reserve,
};
use anyhow::{Context, ensure};
use chain_block::{Cell, ConfigParamEnum, MsgAddressInt, read_single_root_boc, write_boc};
use chain_rpc_client::v2::{
    client_json_rpc::ClientJsonRpc,
    data_models::{AccountState, TransactionId},
};
use contracts::{
    DefaultChainProvider, ElectorWrapper, ElectorWrapperImpl, WalletContract, contract_provider,
};
use control_client::{client_adnl::ControlClientAdnl, client_api::ClientAPI};
use std::{io::Write, net::SocketAddrV4, path::Path, sync::Arc, time::Duration};
use tl_api::tos::tvm::{
    Number, StackEntry, numberdecimal::NumberDecimal, stackentry::StackEntryNumber,
};

const PAUSE: Duration = Duration::from_secs(2);
const PAGE: u32 = 16;

pub(super) struct LiveChain {
    rpc: Arc<ClientJsonRpc>,
    wallet: WalletContract,
    wallet_address: MsgAddressInt,
    node: tokio::sync::Mutex<ControlClientAdnl>,
}

impl LiveChain {
    pub(super) async fn open(path: &Path, node: &str) -> anyhow::Result<(Self, Account)> {
        let (config, vault, rpc) = load_config_vault_rpc_client(path).await?;
        let binding = config
            .bindings
            .get(node)
            .with_context(|| format!("node '{node}' has no binding; see `tosctl config bind`"))?;
        let wallet_config =
            get_wallet_config(&binding.wallet, &config.wallets, config.master_wallet.as_ref())?;
        let (wallet_address, secret) = wallet_address(wallet_config, vault.clone()).await?;
        let account = Account::from_config(&config, node, wallet_address.clone())?;
        let wallet = make_wallet(rpc.clone(), wallet_config, secret, &binding.wallet).await?;
        let (_, node) = select_node(&config, Some(node))?;
        let node = ControlClientAdnl::new(node_adnl_config(node, Some(vault)).await?, 1);
        Ok((Self { rpc, wallet, wallet_address, node: tokio::sync::Mutex::new(node) }, account))
    }
}

fn position(id: &TransactionId) -> anyhow::Result<Position> {
    let hash = match id.hash.as_slice() {
        // An account without transactions.
        [] => [0; 32],
        hash => hash.try_into().context("a transaction hash is not 32 bytes long")?,
    };
    Ok(Position { lt: id.lt, hash })
}

#[async_trait::async_trait]
impl RegistryChain for LiveChain {
    async fn network_id(&self) -> anyhow::Result<i32> {
        Ok(self.wallet.global_id())
    }

    async fn named_registry(&self) -> anyhow::Result<Option<[u8; 32]>> {
        match self.rpc.get_optional_config_param(46).await? {
            None => Ok(None),
            Some(ConfigParamEnum::ConfigParam46(registry)) => {
                Ok(Some(*registry.contract_address.as_array()))
            }
            Some(other) => anyhow::bail!("configuration parameter 46 is not an address: {other:?}"),
        }
    }

    async fn account(&self, address: &MsgAddressInt) -> anyhow::Result<AccountView> {
        let info = self.rpc.get_address_information(address).await?;
        Ok(AccountView {
            active: info.state == AccountState::Active,
            code: info.code.unwrap_or_default(),
            data: info.data.unwrap_or_default(),
            last: position(&info.last_transaction_id)?,
        })
    }

    async fn wallet(&self, address: &MsgAddressInt) -> anyhow::Result<WalletView> {
        let account = self.rpc.get_address_information(address).await?;
        let wallet = self.rpc.get_wallet_information(address).await?;
        // The time comes with one answer and the sequence number with the other. Without a
        // transaction in between, both describe the wallet at that time.
        ensure!(
            account.last_transaction_id.lt == wallet.last_transaction_id.lt,
            "the wallet {address} changed while it was read"
        );
        Ok(WalletView {
            seqno: wallet.seqno.with_context(|| {
                format!("{address} is not an active wallet with a sequence number")
            })?,
            balance: account.balance,
            time: account.sync_utime,
            last_lt: account.last_transaction_id.lt,
        })
    }

    async fn min_value(&self, registry: &MsgAddressInt, sweep: bool) -> anyhow::Result<u64> {
        let sweep = StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
            number: Number::Tvm_NumberDecimal(NumberDecimal {
                number: if sweep { "-1" } else { "0" }.to_owned(),
            }),
        });
        let answer = contract_provider!(self.rpc.clone())
            .get_method(registry.to_string(), "get_min_value", vec![sweep])
            .await?;
        u64::try_from(answer.i64(0)?).context("the registry returned a negative price")
    }

    async fn history(&self, address: &MsgAddressInt, from: &Position) -> anyhow::Result<Vec<Step>> {
        let hash = chain_block::base64_encode(from.hash);
        let page = self.rpc.get_transactions(address, from.lt, &hash, PAGE).await?;
        page.transactions
            .iter()
            .map(|transaction| {
                let boc = chain_block::base64_decode(&transaction.data)
                    .context("a transaction is not valid base64")?;
                step(&read_single_root_boc(&boc)?)
            })
            .collect()
    }

    async fn open_election(&self) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
        let elector = ElectorWrapperImpl::new(contract_provider!(self.rpc.clone()));
        if elector.get_active_election_id().await? == 0 {
            return Ok(None);
        }
        let election = elector.elections_info().await?;
        if election.finished {
            return Ok(None);
        }
        Ok(Some(election.participants.into_iter().map(|member| member.wallet_addr).collect()))
    }

    async fn advertised(&self) -> anyhow::Result<Option<SocketAddrV4>> {
        self.node.lock().await.get_advertised_address().await
    }

    async fn wallet_fees(&self, body: &Cell) -> anyhow::Result<u128> {
        let chain = DefaultChainProvider::new(self.rpc.clone());
        Ok(pinned_wallet_reserve(&chain, &self.wallet_address, body).await?.0)
    }

    async fn sign(&self, payment: &Payment) -> anyhow::Result<Signed> {
        let message = self
            .wallet
            .build_message_valid_until(
                payment.destination.clone(),
                payment.value,
                payment.body.clone(),
                true,
                Some(payment.seqno),
                None,
                payment.valid_until,
            )
            .await?;
        Ok(Signed { hash: *message.repr_hash().as_array(), boc: write_boc(&message)? })
    }

    async fn send(&self, signed: &Signed) -> anyhow::Result<()> {
        self.rpc.send_boc(&signed.boc).await
    }

    async fn pause(&self) {
        tokio::time::sleep(PAUSE).await;
    }
}

pub(super) struct Terminal;

impl Ui for Terminal {
    fn show(&mut self, line: &str) {
        println!("{line}");
    }

    fn confirm(&mut self, question: &str) -> anyhow::Result<bool> {
        print!("{question} [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
    }
}
