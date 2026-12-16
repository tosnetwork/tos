/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::commands::nodectl::{output_format::OutputFormat, utils::save_config};
use anyhow::Context;
use colored::Colorize;
use common::app_config::{AppConfig, BindingStatus, NodeBinding, PoolConfig};
use std::path::Path;

#[derive(clap::Args, Clone)]
#[command(about = "Manage node bindings in the configuration")]
pub struct BindCmd {
    #[command(subcommand)]
    action: BindAction,
}

#[derive(clap::Subcommand, Clone)]
pub enum BindAction {
    /// Bind a wallet (and optionally a pool) to a node
    Add(BindAddCmd),
    /// Convert an idle direct binding to a single-nominator pool after checking the old account
    AttachPool(AttachPoolCmd),
    /// Remove a node binding (only allowed when binding is in idle state)
    Rm(BindRmCmd),
    /// List all node bindings
    Ls(BindLsCmd),
}

#[derive(clap::Args, Clone)]
#[command(about = "Bind a wallet and optional pool to a node")]
pub struct BindAddCmd {
    #[arg(short = 'n', long = "node", help = "Node name (must exist in nodes)")]
    node: String,
    #[arg(short = 'w', long = "wallet", help = "Wallet name (must exist in wallets)")]
    wallet: String,
    #[arg(short = 'p', long = "pool", help = "Pool name (optional, must exist in pools)")]
    pool: Option<String>,
}

#[derive(clap::Args, Clone)]
#[command(about = "Remove a node binding")]
pub struct BindRmCmd {
    #[arg(short = 'n', long = "node", help = "Node name to remove from bindings")]
    node: String,
}

#[derive(clap::Args, Clone)]
#[command(about = "List all node bindings")]
pub struct BindLsCmd {
    #[arg(long = "format", default_value = "table", help = "Output format: table or json")]
    format: OutputFormat,
}

impl BindCmd {
    pub async fn run(&self, path: &Path) -> anyhow::Result<()> {
        match &self.action {
            BindAction::AttachPool(cmd) => cmd.run(path).await,
            BindAction::Add(cmd) => cmd.run(path).await,
            BindAction::Rm(cmd) => cmd.run(path).await,
            BindAction::Ls(cmd) => cmd.run(path).await,
        }
    }
}

fn binding_config(path: &Path) -> anyhow::Result<(Vec<u8>, AppConfig)> {
    let original = std::fs::read(path)?;
    let format = path.extension().and_then(|s| s.to_str()).unwrap_or_default();
    let config = AppConfig::load_bytes(&original, format, &path.display().to_string())?;
    Ok((original, config))
}

fn save_binding_change(config: &AppConfig, path: &Path, original: &[u8]) -> anyhow::Result<()> {
    let _lock = AppConfig::lock_for_update(path)?;
    anyhow::ensure!(
        std::fs::read(path)? == original,
        "configuration changed during verification; retry binding change"
    );
    save_config(config, path)
}

#[derive(clap::Args, Clone)]
pub struct AttachPoolCmd {
    #[arg(long)]
    node: String,
    #[arg(long)]
    wallet: String,
    #[arg(long)]
    pool: String,
    #[arg(long, allow_hyphen_values = true, value_parser = super::utils::address_arg)]
    address: String,
    #[arg(long, allow_hyphen_values = true, value_parser = super::utils::address_arg)]
    owner: Option<String>,
}

impl AttachPoolCmd {
    fn prepare<'a>(&self, config: &'a AppConfig) -> anyhow::Result<(&'a NodeBinding, AppConfig)> {
        let binding = config.bindings.get(&self.node).context("missing direct binding")?;
        anyhow::ensure!(
            binding.wallet == self.wallet
                && binding.pool.is_none()
                && !binding.enable
                && binding.status == BindingStatus::Idle,
            "expected a disabled, idle direct binding for the specified wallet"
        );
        anyhow::ensure!(
            config.nodes.contains_key(&self.node) && config.wallets.contains_key(&self.wallet),
            "missing node or wallet"
        );
        anyhow::ensure!(
            !self.pool.trim().is_empty()
                && !config.bindings.values().any(|b| b.pool.as_ref() == Some(&self.pool)),
            "missing pool name or pool already bound"
        );
        let pool =
            PoolConfig::SNP { address: Some(self.address.clone()), owner: self.owner.clone() };
        if let Some(existing) = config.pools.get(&self.pool) {
            anyhow::ensure!(existing == &pool, "existing pool registration differs");
        }
        let mut updated = config.clone();
        updated.pools.insert(self.pool.clone(), pool);
        updated.bindings.get_mut(&self.node).context("missing direct binding")?.pool =
            Some(self.pool.clone());
        Ok((binding, updated))
    }

    async fn run(&self, path: &Path) -> anyhow::Result<()> {
        let (original, config) = binding_config(path)?;
        let (direct, updated) = self.prepare(&config)?;
        // Check the old wallet, never the prospective pool. Commit both changes together.
        verify_removal(&config, &self.node, direct)
            .await
            .context("cannot confirm direct stake recovery; binding retained")?;
        save_binding_change(&updated, path, &original)
    }
}

impl BindAddCmd {
    pub async fn run(&self, path: &Path) -> anyhow::Result<()> {
        let (original, mut config) = binding_config(path)?;

        anyhow::ensure!(
            !config.bindings.contains_key(&self.node),
            "Binding already exists for '{}'. Use config bind rm before replacing it.",
            self.node
        );
        if !config.nodes.contains_key(&self.node) {
            anyhow::bail!("Node '{}' not found in configuration", self.node);
        }

        if !config.wallets.contains_key(&self.wallet) {
            anyhow::bail!("Wallet '{}' not found in configuration", self.wallet);
        }

        if let Some(pool_name) = &self.pool {
            if !config.pools.contains_key(pool_name) {
                anyhow::bail!("Pool '{}' not found in configuration", pool_name);
            }
            for (node_name, binding) in &config.bindings {
                if binding.pool.as_deref() == Some(pool_name) && *node_name != self.node {
                    anyhow::bail!(
                        "Pool '{}' is already bound to node '{}'. A pool can only be bound to one node.",
                        pool_name,
                        node_name
                    );
                }
            }
        }

        let binding = NodeBinding {
            wallet: self.wallet.clone(),
            pool: self.pool.clone(),
            enable: false,
            status: Default::default(),
        };
        config.bindings.insert(self.node.clone(), binding);
        save_binding_change(&config, path, &original)?;

        let pool_info = self.pool.as_deref().map(|p| format!(", pool='{}'", p)).unwrap_or_default();
        println!(
            "\n{} Binding added: node='{}', wallet='{}'{}\n",
            "OK".green().bold(),
            self.node,
            self.wallet,
            pool_info
        );
        Ok(())
    }
}

async fn verify_removal(
    config: &AppConfig,
    node: &str,
    binding: &NodeBinding,
) -> anyhow::Result<()> {
    use chain_block::ConfigParamEnum;
    use elections::providers::{DefaultElectionsProvider, ElectionsProvider};
    use std::sync::Arc;
    let rpc = super::utils::try_create_rpc_client(config).await?;
    let vault = secrets_vault::vault_builder::SecretVaultBuilder::from_env().await?;
    let account =
        service::runtime_config::binding_account(config, binding, rpc.clone(), vault.clone())
            .await?;
    let adnl = super::utils::node_adnl_config(
        config.nodes.get(node).context("binding node missing")?,
        Some(vault),
    )
    .await?;
    let mut provider = DefaultElectionsProvider::new(
        adnl,
        Arc::new(contracts::DefaultChainProvider::new(rpc.clone())),
    );
    let check = async {
        let snapshot = provider.elector_snapshot(&[account]).await?;
        let block = &snapshot.block;
        let seqno = block.seq_no;
        let same_block = |id: &chain_rpc_client::v2::data_models::BlockIdExt| {
            id.workchain == -1
                && id.shard == i64::MIN
                && id.seqno == seqno
                && id.root_hash == block.root_hash.as_slice()
                && id.file_hash == block.file_hash.as_slice()
        };
        let (param, id) = rpc.get_config_param_at(34, seqno).await?;
        anyhow::ensure!(same_block(&id), "CP34 and Elector checkpoints differ");
        let ConfigParamEnum::ConfigParam34(current) = param else { anyhow::bail!("invalid CP34") };
        let next = match rpc.get_optional_config_param_cell_at(36, seqno).await? {
            Some((cell, id)) => {
                anyhow::ensure!(same_block(&id), "CP36 and Elector checkpoints differ");
                let ConfigParamEnum::ConfigParam36(value) =
                    ConfigParamEnum::construct_from_cell_and_number(cell, 36)?
                else {
                    anyhow::bail!("invalid CP36")
                };
                Some(value.next_validators)
            }
            None => None,
        };
        elections::ensure_binding_clear(
            &mut provider,
            account,
            &snapshot,
            &current.cur_validators,
            next.as_ref(),
        )
        .await?;
        let header = rpc.get_block_header(-1, &i64::MIN.to_string(), seqno).await?;
        anyhow::ensure!(
            header.id.as_ref().is_some_and(same_block)
                && common::time_format::now().abs_diff(u64::from(header.gen_utime)) <= 60,
            "binding checkpoint is stale or inconsistent"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let _ = provider.shutdown().await;
    check
}

impl BindRmCmd {
    pub async fn run(&self, path: &Path) -> anyhow::Result<()> {
        let (original, mut config) = binding_config(path)?;

        let binding = config
            .bindings
            .get(&self.node)
            .ok_or_else(|| anyhow::anyhow!("Binding for node '{}' not found", self.node))?;

        anyhow::ensure!(!binding.enable, "Disable elections before removing the binding");
        if binding.status != BindingStatus::Idle {
            anyhow::bail!(
                "Cannot remove binding for node '{}': status is '{}', must be 'idle'. \
                 Disable elections first and wait for stake recovery to complete.",
                self.node,
                binding.status
            );
        }

        verify_removal(&config, &self.node, binding)
            .await
            .context("cannot confirm stake recovery; binding retained")?;
        config.bindings.remove(&self.node);
        save_binding_change(&config, path, &original)?;

        println!("\n{} Binding {} removed\n", "OK".green().bold(), self.node);
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct BindingView {
    node: String,
    wallet: String,
    pool: Option<String>,
    enable: bool,
    status: String,
}

impl BindLsCmd {
    pub async fn run(&self, path: &Path) -> anyhow::Result<()> {
        let config = AppConfig::load(path)?;

        if config.bindings.is_empty() {
            match self.format {
                OutputFormat::Json => println!("[]"),
                OutputFormat::Table => println!("\n{}\n", "No bindings configured".yellow()),
            }
            return Ok(());
        }

        let mut views: Vec<BindingView> = config
            .bindings
            .into_iter()
            .map(|(node, b)| BindingView {
                node,
                wallet: b.wallet,
                pool: b.pool,
                enable: b.enable,
                status: b.status.to_string(),
            })
            .collect();
        views.sort_by(|a, b| a.node.cmp(&b.node));

        match self.format {
            OutputFormat::Json => print_bindings_json(&views)?,
            OutputFormat::Table => print_bindings_table(&views),
        }
        Ok(())
    }
}

fn print_bindings_json(views: &[BindingView]) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(views)?);
    Ok(())
}

fn print_bindings_table(views: &[BindingView]) {
    println!("\n{} {} ({})\n", "OK".green().bold(), "Bindings:".green(), views.len());
    println!(
        "  {:<20} {:<20} {:<20} {:<12} {}",
        "Node".cyan().bold(),
        "Wallet".cyan().bold(),
        "Pool".cyan().bold(),
        "Enable".cyan().bold(),
        "Status".cyan().bold(),
    );
    println!("  {}", "─".repeat(90).dimmed());

    for v in views {
        let enable_str = if v.enable { "yes".green().to_string() } else { "no".red().to_string() };
        println!(
            "  {:<20} {:<20} {:<20} {:<21} {}",
            v.node,
            v.wallet,
            v.pool.as_deref().unwrap_or("-"),
            enable_str,
            v.status,
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attach_pool_requires_clear_direct_stake_and_matching_configuration() {
        let cfg: AppConfig = serde_json::from_value(serde_json::json!({
            "nodes":{"n":{"server_address":"127.0.0.1:1","server_key":{"name":"fixture"},"client_key":{"name":"fixture"},"timeouts":1}},
            "wallets":{"w":{"key":{"name":"fixture"},"version":"V4R2","subwallet_id":42}},
            "http": {}, "chain_rpc":{"urls":["http://127.0.0.1:0/"]},
            "bindings":{"n":{"wallet":"w"}}
        })).unwrap();
        let cmd = AttachPoolCmd {
            node: "n".into(),
            wallet: "w".into(),
            pool: "p".into(),
            address: format!("-1:{}", "11".repeat(32)),
            owner: None,
        };
        let (direct, staged) = cmd.prepare(&cfg).unwrap();
        assert!(direct.pool.is_none());
        assert_eq!(staged.bindings["n"].pool.as_deref(), Some("p"));
        assert!(!staged.bindings["n"].enable);
        assert!(cfg.pools.is_empty() && cfg.bindings["n"].pool.is_none());
        let mut partial = cfg.clone();
        partial.pools = staged.pools.clone();
        assert!(cmd.prepare(&partial).is_ok());
        for case in 0..6 {
            let mut changed = partial.clone();
            match case {
                0 => changed.bindings.get_mut("n").unwrap().enable = true,
                1 => changed.bindings.get_mut("n").unwrap().status = BindingStatus::Draining,
                2 => changed.bindings.get_mut("n").unwrap().pool = Some("other".into()),
                3 => changed.bindings.get_mut("n").unwrap().wallet = "other".into(),
                4 => {
                    changed.bindings.insert("other".into(), staged.bindings["n"].clone());
                }
                _ => {
                    changed
                        .pools
                        .insert("p".into(), PoolConfig::SNP { address: None, owner: None });
                }
            }
            assert!(cmd.prepare(&changed).is_err(), "case {case}");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let original = serde_json::to_vec(&cfg).unwrap();
        std::fs::write(&path, &original).unwrap();
        assert!(cmd.run(&path).await.unwrap_err().to_string().contains("binding retained"));
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[tokio::test]
    async fn binding_stale_idle_cannot_be_removed_or_overwritten_offline() {
        // Seed synthetic input only. The sandbox may reject private persistence
        // under its temporary root before we reach the command under test.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut config: AppConfig = serde_json::from_value(serde_json::json!({
            "nodes": {}, "http": {}, "chain_rpc":{"urls":["http://127.0.0.1:0/"]},
            "bindings":{"n":{"wallet":"w","enable":true,"status":"idle"}}
        }))
        .unwrap();
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let rm = BindRmCmd { node: "n".into() };
        let err = rm.run(&path).await.unwrap_err();
        assert!(err.to_string().contains("Disable elections before"), "{err:#}");
        config.bindings.get_mut("n").unwrap().enable = false;
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = rm.run(&path).await.unwrap_err();
        assert!(err.to_string().contains("binding retained"), "{err:#}");
        let add = BindAddCmd { node: "n".into(), wallet: "other".into(), pool: None };
        let err = add.run(&path).await.unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err:#}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
