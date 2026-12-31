// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The chain, the wallet and the node of a running network.
use super::{AccountView, Payment, Position, RegistryChain, Signed, Step, Ui, WalletView, step};
use crate::commands::nodectl::{
    utils::{
        get_wallet_config, make_wallet, network_global_id, node_adnl_config, select_node,
        wallet_address,
    },
    vote_cmd::pinned_wallet_reserve,
};
use anyhow::{Context, ensure};
use chain_block::{
    Cell, ConfigParamEnum, Deserializable, MsgAddressInt, SizeLimitsConfig, UInt256, ValidatorSet,
    read_single_root_boc, write_boc,
};
use chain_rpc_client::v2::{
    client_json_rpc::{ClientJsonRpc, canonicalize_chain_rpc_endpoint},
    data_models::{AccountState, TransactionId},
};
use common::app_config::{AppConfig, ChainRpcConfig};
use contracts::{
    DefaultChainProvider, ElectorWrapper, ElectorWrapperImpl, WalletContract, contract_provider,
};
use control_client::{client_adnl::ControlClientAdnl, client_api::ClientAPI};
use futures_util::future::try_join_all;
use secrets_vault::{vault::SecretVault, vault_builder::SecretVaultBuilder};
use std::{io::Write, net::SocketAddrV4, path::Path, sync::Arc, time::Duration};
use tl_api::tos::tvm::{
    Number, StackEntry, numberdecimal::NumberDecimal, stackentry::StackEntryNumber,
};

const PAUSE: Duration = Duration::from_secs(2);
const PAGE: u32 = 16;

pub(super) struct LiveChain {
    config: AppConfig,
    /// Endpoints of `network` only.
    rpc: Arc<ClientJsonRpc>,
    network: i32,
    vault: Option<Arc<SecretVault>>,
    wallet: Option<(WalletContract, MsgAddressInt)>,
    node: Option<tokio::sync::Mutex<ControlClientAdnl>>,
}

impl LiveChain {
    /// Reads the chain only. A command adds the node and the wallet if it needs them.
    pub(super) async fn open(path: &Path) -> anyhow::Result<Self> {
        let config = AppConfig::load(path)?;
        let (rpc, network) = one_network(&config.chain_rpc).await?;
        Ok(Self { config, rpc: Arc::new(rpc), network, vault: None, wallet: None, node: None })
    }

    pub(super) fn config(&self) -> &AppConfig {
        &self.config
    }

    pub(super) async fn with_node(mut self, name: &str) -> anyhow::Result<Self> {
        let (_, node) = select_node(&self.config, Some(name))?;
        let node = node_adnl_config(node, self.vault.clone()).await?;
        self.node = Some(tokio::sync::Mutex::new(ControlClientAdnl::new(node, 1)));
        Ok(self)
    }

    pub(super) async fn with_wallet(mut self, name: &str) -> anyhow::Result<(Self, MsgAddressInt)> {
        let vault = SecretVaultBuilder::from_env().await?;
        let master = self.config.master_wallet.as_ref();
        let config = get_wallet_config(name, &self.config.wallets, master)?;
        let (address, secret) = wallet_address(config, vault.clone()).await?;
        ensure!(address.workchain_id() == -1, "{address} is not on the masterchain");
        let wallet = make_wallet(self.rpc.clone(), config, secret, name).await?;
        self.vault = Some(vault);
        self.wallet = Some((wallet, address.clone()));
        Ok((self, address))
    }

    /// The wallet that the binding of a node names.
    pub(super) async fn with_wallet_of(self, node: &str) -> anyhow::Result<(Self, MsgAddressInt)> {
        let binding =
            self.config.bindings.get(node).with_context(|| {
                format!("node '{node}' has no binding; see `tosctl config bind`")
            })?;
        let name = binding.wallet.clone();
        self.with_wallet(&name).await
    }

    fn opened_wallet(&self) -> anyhow::Result<&(WalletContract, MsgAddressInt)> {
        self.wallet.as_ref().context("this command has opened no wallet")
    }

    async fn opened_node(&self) -> anyhow::Result<tokio::sync::MutexGuard<'_, ControlClientAdnl>> {
        Ok(self.node.as_ref().context("this command has opened no node")?.lock().await)
    }
}

/// A client of the endpoints that say that they serve one and the same network, and its global
/// id. The client sends every question to another endpoint, and an answer about another network
/// would settle or repeat a message of this one. An endpoint that does not say its network is
/// left out until the next command: it could come back with another one.
async fn one_network(config: &ChainRpcConfig) -> anyhow::Result<(ClientJsonRpc, i32)> {
    let key = &config.api_key;
    let answers = config.resolved_endpoints().into_iter().map(|endpoint| async move {
        // Without the path, which can hold a key.
        let (_, origin) = canonicalize_chain_rpc_endpoint(&endpoint.0)?;
        let rpc = ClientJsonRpc::connect_many(vec![endpoint.clone()], key.clone())?;
        anyhow::Ok((endpoint, origin, network_global_id(&rpc).await))
    });
    let mut first: Option<(String, i32)> = None;
    let mut endpoints = Vec::new();
    for (endpoint, origin, answer) in try_join_all(answers).await? {
        let network = match answer {
            Ok(network) => network,
            Err(error) => {
                eprintln!("warning: {origin} is not used, it does not say its network: {error:#}");
                continue;
            }
        };
        let (other, expected) = first.get_or_insert_with(|| (origin.clone(), network));
        ensure!(
            network == *expected,
            "the endpoints in chain_rpc of the configuration serve different networks: {other} \
             has the global id {expected}, and {origin} has {network}. Nothing is sent. Leave only \
             those of one network in it"
        );
        endpoints.push(endpoint);
    }
    let (_, network) =
        first.context("no endpoint in chain_rpc of the configuration says its network")?;
    Ok((ClientJsonRpc::connect_many(endpoints, key.clone())?, network))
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
        Ok(self.network)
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
            time: info.sync_utime,
        })
    }

    async fn wallet(
        &self,
        address: &MsgAddressInt,
    ) -> anyhow::Result<(u64, anyhow::Result<WalletView>)> {
        let account = self.rpc.get_address_information(address).await?;
        let wallet = self.rpc.get_wallet_information(address).await;
        let last_lt = account.last_transaction_id.lt;
        let newest = wallet.as_ref().map_or(last_lt, |w| w.last_transaction_id.lt.max(last_lt));
        let view = || {
            let wallet = wallet?;
            // The time comes with one answer and the sequence number with the other. Without a
            // transaction in between, both describe the wallet at that time.
            ensure!(
                last_lt == wallet.last_transaction_id.lt,
                "the wallet {address} changed while it was read"
            );
            let seqno = wallet.seqno.with_context(|| {
                format!("{address} is not an active wallet with a sequence number")
            })?;
            Ok(WalletView { seqno, balance: account.balance, time: account.sync_utime, last_lt })
        };
        Ok((newest, view()))
    }

    async fn price(
        &self,
        registry: &MsgAddressInt,
        getter: &str,
        arguments: &[i64],
    ) -> anyhow::Result<u64> {
        let arguments = arguments
            .iter()
            .map(|number| {
                let number = NumberDecimal { number: number.to_string() };
                StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
                    number: Number::Tvm_NumberDecimal(number),
                })
            })
            .collect();
        let answer = contract_provider!(self.rpc.clone())
            .get_method(registry.to_string(), getter, arguments)
            .await?;
        u64::try_from(answer.i64(0)?).context("the registry returned a negative price")
    }

    async fn validators(&self) -> anyhow::Result<(UInt256, ValidatorSet)> {
        let cell = self.rpc.get_config_param_cell(34).await?;
        Ok((cell.repr_hash(), ValidatorSet::construct_from_cell(cell)?))
    }

    async fn next_validators(&self) -> anyhow::Result<Option<ValidatorSet>> {
        match self.rpc.get_optional_config_param(36).await? {
            None => Ok(None),
            Some(ConfigParamEnum::ConfigParam36(set)) => Ok(Some(set.next_validators)),
            Some(other) => anyhow::bail!("configuration parameter 36 is unexpected: {other:?}"),
        }
    }

    async fn message_limit(&self) -> anyhow::Result<usize> {
        let limits = match self.rpc.get_optional_config_param(43).await? {
            None => SizeLimitsConfig::default(),
            Some(ConfigParamEnum::ConfigParam43(limits)) => limits,
            Some(other) => anyhow::bail!("configuration parameter 43 is unexpected: {other:?}"),
        };
        Ok(limits.max_ext_msg_size.try_into()?)
    }

    async fn vote(&self, hash: &UInt256) -> anyhow::Result<(UInt256, Vec<u8>)> {
        let answer = self.opened_node().await?.create_proposal_vote(hash.as_array()).await;
        let (validator_id, vote) = answer.context("the node did not sign")?;
        Ok((validator_id.into(), vote))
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
        self.opened_node().await?.get_advertised_address().await
    }

    async fn wallet_fees(&self, body: &Cell) -> anyhow::Result<u128> {
        let chain = DefaultChainProvider::new(self.rpc.clone());
        Ok(pinned_wallet_reserve(&chain, &self.opened_wallet()?.1, body).await?.0)
    }

    async fn sign(&self, payment: &Payment) -> anyhow::Result<Signed> {
        let (wallet, _) = self.opened_wallet()?;
        let message = wallet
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
