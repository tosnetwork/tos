// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Orders of a pool owner, signed on a machine without a network.
//!
//! `prepare` (online) reads proven state and writes a request with its proofs. `sign`
//! (offline) checks the proofs, rebuilds the request from its own files, shows it, and
//! signs. `submit` (online) sends the signed bytes and reads the result at the account the
//! order was meant for.
//!
//! A pause, a lock and a migration to new keys go the same way and are signed by the
//! rescue key. The identity file names the wallet's initial authority, which fixes the
//! address, and its current one. The authority of a signed pause or migration is kept as
//! a candidate beside the current one, and takes its place only when a proof shows it
//! installed.
//!
//! Three things can go wrong with the account itself, and each has its own answer here.
//! An account that was frozen for unpaid storage fees takes no order, and no order can
//! restore it: the chain takes a state from an owner-signed message only when that state
//! gives the address, which only the first state does. `restore-state` writes the state the
//! account was frozen with, after its hash has matched the frozen hash a proof shows, for
//! an ordinary transfer to carry. An account that does not exist, or that is
//! uninitialized after this machine knew other keys for it, is never deployed. And a
//! proven state that shows requests which the signing ledger did not sign stops `sign`
//! until the owner has decided, in words that the ledger records.
//!
//! `check-identity` reads one public identity file and nothing else, and prints the
//! address that the file's birth identity produces. It is the check to make before a
//! wallet is funded at the address its identity file states.

use super::wallet_self_pay_cmd::{
    AddressMismatch, AuthorityRecord, CandidateRecord, Identity, SUCCESSOR_SCHEMA, Successor,
    bind_submission_pin, check_auth_policy, check_chain, create_successor, fixed_hex, key_id,
    payment_fee_reserve, primary_role, read_identity, replace_identity, require_payment_balance,
    unused_output,
};
use anyhow::{Context, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chain_block::{
    AccountStatus, Cell, Deserializable, Message, MsgAddressInt, Serializable, SliceData,
    read_single_root_boc, write_boc,
};
use chain_rpc_client::v2::{client_json_rpc::ClientJsonRpc, data_models::RelayNetworkDomainPin};
use common::app_config::ProofVerifierConfig;
use contracts::{
    MasterchainCheckpoint,
    agent_account_auth::read_byte_chain,
    owner_order_receipts::{
        Amounts, ControlClaim, ProvenAfter, TargetStep, Verdict, WalletStep, control_verdict,
        credited_amounts, follow_step, target_step, wallet_step, withdrawn_amounts,
    },
    owner_orders::{
        BuiltControl, BuiltOrder, DEFAULT_CHANGE_ATTACH, DEFAULT_VALIDITY_SECONDS,
        DEFAULT_WITHDRAW_ATTACH, OwnerOrder, OwnerWallet, PoolState, ProvenBefore, RequestTerms,
        WalletStanding, check_against_pool, check_name, check_signing_time, describe,
        describe_control, new_deadline, pool_state, require_same_request, tos,
    },
    proven_getters::{
        AccountAbsent, LocalClock, ProvenAccountState, ProvenGetterProvider, ReadPolicy,
    },
    proven_transactions::ProvenTransaction,
    signing_ledger::{
        Fate, KeptState, LedgerWallet, SignedRecord, SigningLedger, SlotRole, WalletObservation,
        fate,
    },
    wallet_self_pay::{
        self, Authority, Control, PaymentRole, Policy, Profile, WalletState, key_fingerprint,
    },
};
use daily_key::{
    ExportDailyKeyCmd, ImportDailyKeyCmd, export_daily_key, export_lines, import_daily_key,
    import_lines, passphrase_at_terminal,
};
use secrets_vault::{
    private_file::write_private_atomic, vault::SecretVault, vault_builder::SecretVaultBuilder,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use wallet_pq_signer::{Purpose, Role, vault};
use zeroize::Zeroizing;
// What a payment to a masterchain account or to a wallet named by its identity adds.
use super::wallet_self_pay_cmd::schema_profile;
use contracts::{
    owner_order_receipts::credit_only_step, owner_orders::RecipientBirth,
    proven_getters::ProvenPresence,
};

const CONFIG_SCHEMA: &str = "tos-owner-config-v1";
const REQUEST_SCHEMA: &str = "tos-owner-request-v1";
const SIGNED_SCHEMA: &str = "tos-owner-signed-v1";
const STATE_SCHEMA: &str = "tos-owner-wallet-state-v1";
/// The data cell of a wallet with the largest daily key is below 4 KiB.
const MAX_STATE_BOC_CHARS: usize = 16 << 10;
const REQUEST_FILE: &str = "request.json";
const WALLET_PROOF: &str = "wallet-proof";
const POOL_PROOF: &str = "pool-proof";
/// A request and a signed message are a few kilobytes.
const MAX_JSON_BYTES: u64 = 1 << 20;
/// Network identity, version and every price an order depends on.
const CONFIG_PARAMS: [u32; 6] = [8, 18, 19, 21, 24, 25];
/// The same with the AUTH policy. The wallet contract reads it for the daily key only, so
/// an order of the rescue key must not depend on its presence or content.
const CONFIG_PARAMS_WITH_POLICY: [u32; 7] = [8, 18, 19, 21, 24, 25, 48];
const EXPIRED: &str = "the deadline passed and the wallet never used the request; prepare it again";

/// What to say about a request that expired unused.
fn expired_detail(ledger: &SigningLedger, record: &SignedRecord) -> String {
    if ledger.continued_elsewhere(&record.operation, &record.request_hash) {
        format!(
            "the deadline passed and the wallet never used this request. The operation {} went \
             on with another request; submit that signed file to read its result",
            record.operation
        )
    } else {
        EXPIRED.to_owned()
    }
}
const HISTORY_LIMIT: u32 = 256;
/// What the owner types to start a ledger. It is not a possible operation id.
const NEW_LEDGER_ANSWER: &str = "new ledger";
/// What the owner types, besides the operation id, before a lock is signed. It is not a
/// possible operation id either.
const LOCK_ANSWER: &str = "lock for good";
const NEW_LEDGER_WARNING: &str = "\
This machine has no record of what was signed for this wallet. If its orders were signed on
another machine, or with a ledger that is lost, stop and copy the current ledger to this
machine. Without that ledger, wait until the deadline of every earlier signature has passed
(at most 3600 s after it was made), and check on the chain what was executed. Otherwise one
payment can be made twice. If the wallet has been used already, the new ledger starts from
the state the chain shows and records that you said so.";
/// What the owner types to go on from a state the ledger cannot account for. It is not a
/// possible operation id.
const ADOPT_ANSWER: &str = "adopt chain state";
const ADOPT_WARNING: &str = "\
The wallet's proven state shows requests that were not signed with this machine's ledger.
If you did not sign them yourself, on another machine or with another ledger, somebody else
holds a key of this wallet: stop here, and pause or migrate the wallet with the rescue key
from a machine you trust. If you go on, this ledger starts again from the state the chain
shows and records your decision. A request that was signed elsewhere and has not executed
yet stays unknown to it, and can still execute until its deadline has passed.";
const ABSENT: &str = "\
the wallet's account does not exist on the chain: it never held funds, or it was deleted for \
unpaid storage fees. Nothing is prepared, signed or sent. A new wallet needs funds before its \
first order. A wallet that was active before must not be funded and deployed again without a \
decision of its owner: an account that is opened again obeys the wallet's FIRST keys, and its \
pools obey this address (see 'When the account is frozen or gone' in the guide)";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, clap::Args)]
#[command(about = "Pool orders of a Quantum self-pay wallet, signed offline")]
pub struct OwnerCmd {
    #[command(subcommand)]
    action: OwnerAction,
}

#[derive(Clone, clap::Subcommand)]
enum OwnerAction {
    /// Online: write a signing request with the proofs it rests on
    Prepare(PrepareCmd),
    /// Offline: check a request, show it, and sign it
    Sign(SignCmd),
    /// Online: send a signed order and read its result at the target account
    Submit(SubmitCmd),
    /// Offline: make the two keys that a migration will install
    NewKeys(NewKeysCmd),
    /// Offline, on the machine that made the keys: write the daily key alone into a file
    /// sealed under a passphrase, for the signing machine. The rescue key is never written
    ExportDailyKey(ExportDailyKeyCmd),
    /// Offline, on the signing machine: store the daily key of such a file in this
    /// machine's vault. Takes no 24 words and never a rescue key
    ImportDailyKey(ImportDailyKeyCmd),
    /// Online: write the wallet's present state to a file, to restore the account with
    /// if it is ever frozen
    KeepState(KeepStateCmd),
    /// Online: for a frozen wallet, check a kept state against the frozen hash and write
    /// the file that a transfer from any funded wallet carries to restore the account
    RestoreState(RestoreStateCmd),
    /// Anywhere: check a public identity file in itself and print the address its keys
    /// give. Reads that one file; needs no configuration, vault, ledger or network
    CheckIdentity(CheckIdentityCmd),
}

#[derive(Clone, clap::Args)]
struct CheckIdentityCmd {
    /// The wallet's public identity file.
    #[arg(long)]
    quantum_identity: PathBuf,
}

#[derive(Clone, clap::Args)]
struct RestoreStateCmd {
    #[command(flatten)]
    files: TrustedFiles,
    /// The file that `keep-state` wrote after the wallet's last order. Without it the
    /// state is taken from this machine's ledger.
    #[arg(long)]
    wallet_state: Option<PathBuf>,
    /// New file for the state, in the form `wallet send --state-init-boc` takes.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Clone, clap::Args)]
struct KeepStateCmd {
    #[command(flatten)]
    files: TrustedFiles,
    /// New file for the wallet's present state. Keep it with the identity file.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Clone, clap::Args)]
struct NewKeysCmd {
    /// The wallet's identity file.
    #[arg(long)]
    quantum_identity: PathBuf,
    /// New private file for the 24 words of the new keys. Keep it offline.
    #[arg(long)]
    mnemonic_backup_file: PathBuf,
    /// New public file with the two new public keys, for `prepare ... migrate`.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Clone, clap::Args)]
struct TrustedFiles {
    /// The wallet's enrolled identity with the list of its pools.
    #[arg(long)]
    quantum_identity: PathBuf,
    /// This machine's own owner configuration.
    #[arg(long)]
    owner_config: PathBuf,
}

#[derive(Clone, clap::Args)]
struct PrepareCmd {
    #[command(flatten)]
    files: TrustedFiles,
    /// Your name for this piece of business. The signing ledger never pays one operation
    /// twice; the name is bound by the ledger, not by the signature.
    #[arg(long)]
    operation: String,
    /// New directory for the request.
    #[arg(long)]
    output: PathBuf,
    /// Seconds the signature stays valid after the proven state.
    #[arg(long, default_value_t = DEFAULT_VALIDITY_SECONDS)]
    valid_for: u32,
    /// Ask for the rescue key's signature instead of the daily key's. A pause, a lock and
    /// a migration always take the rescue key.
    #[arg(long)]
    rescue: bool,
    /// Start a signing ledger. Only when no earlier signature of this wallet, made on any
    /// machine, can still be used.
    #[arg(long)]
    new_ledger: bool,
    #[command(subcommand)]
    order: OrderArgs,
}

#[derive(Clone, clap::Args)]
struct SignCmd {
    #[command(flatten)]
    files: TrustedFiles,
    /// The request directory written by `prepare`.
    #[arg(long)]
    request: PathBuf,
    /// New file for the signed order.
    #[arg(long)]
    output: PathBuf,
    /// Start a signing ledger. Only when no earlier signature of this wallet, made on any
    /// machine, can still be used.
    #[arg(long)]
    new_ledger: bool,
    /// For a transfer made with --to-identity: the recipient's identity file as this
    /// machine got it by a way you trust. The request must pay exactly that wallet.
    #[arg(long)]
    recipient_identity: Option<PathBuf>,
    /// Go on although the wallet's proven state shows requests that this machine's ledger
    /// did not sign. Asks for a typed confirmation and records it.
    #[arg(long, conflicts_with = "new_ledger")]
    adopt_chain_state: bool,
}

#[derive(Clone, clap::Args)]
struct SubmitCmd {
    #[command(flatten)]
    files: TrustedFiles,
    /// The file written by `sign`.
    #[arg(long, conflicts_with = "request", required_unless_present = "request")]
    signed: Option<PathBuf>,
    /// How long to wait for the result. Run the command again to continue.
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..=7200))]
    wait_seconds: u64,
    /// Refuse a file that holds another request than this one: the request hash that
    /// `prepare` printed, 64 lowercase hex digits. Nothing is read from the ledger or
    /// sent before the comparison.
    #[arg(long, value_parser = expected_request)]
    expect_request: Option<String>,
    /// Look at the request's outcome once and send nothing, whatever the state.
    #[arg(long)]
    no_broadcast: bool,
    /// Instead of --signed, with --no-broadcast: the request directory written by
    /// `prepare`. Only its request.json is read.
    #[arg(long)]
    request: Option<PathBuf>,
}

/// A request hash as an argument: one hash has one spelling.
fn expected_request(text: &str) -> Result<String, String> {
    if canonical_hash(text) {
        Ok(text.to_owned())
    } else {
        Err("a request hash is 64 lowercase hex digits".to_owned())
    }
}

const AMOUNT: std::ops::RangeFrom<u64> = 1..;

#[derive(Clone, clap::Subcommand)]
enum OrderArgs {
    /// Deploy a pool of the identity file with its first deposit
    DeployPool {
        #[arg(long)]
        pool: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(AMOUNT))]
        amount_nanotos: u64,
    },
    /// Add principal to a pool
    Deposit {
        #[arg(long)]
        pool: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(AMOUNT))]
        amount_nanotos: u64,
    },
    /// Take principal back; the pool always pays this wallet
    Withdraw {
        #[arg(long)]
        pool: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(AMOUNT))]
        amount_nanotos: u64,
        #[arg(long, default_value_t = DEFAULT_WITHDRAW_ATTACH)]
        attach_nanotos: u64,
    },
    /// Name another operator in the pool
    ChangeOperator {
        #[arg(long)]
        pool: String,
        #[arg(long, allow_hyphen_values = true)]
        new_operator: String,
        #[arg(long, default_value_t = DEFAULT_CHANGE_ATTACH)]
        attach_nanotos: u64,
    },
    /// Pay an active account of workchain 0 or the masterchain, or a wallet by its identity
    Transfer {
        /// An account that is active: 0:<64 hex digits> or -1:<64 hex digits>. The
        /// payment comes back when the account does not take it.
        #[arg(
            long,
            allow_hyphen_values = true,
            conflicts_with = "to_identity",
            required_unless_present = "to_identity"
        )]
        to: Option<String>,
        /// Instead of --to: the public identity file of the wallet to pay, as its
        /// `wallet create` wrote it. The address is computed from it. The wallet need not
        /// be active yet, and the payment does not come back.
        #[arg(long)]
        to_identity: Option<PathBuf>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(AMOUNT))]
        amount_nanotos: u64,
    },
    /// Switch the daily key off and keep both keys; a later migration undoes it
    Pause,
    /// Disable the daily algorithm of this wallet for good; nothing undoes it
    Lock,
    /// Replace the daily key and the rescue key at the same address
    Migrate {
        /// The public file written by `new-keys`.
        #[arg(long)]
        successor: PathBuf,
        /// 1: the new daily key signs payments. 2: only the new rescue key signs.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        policy: u8,
    },
}

/// The order that the arguments name for the wallet at `address`.
fn order_of(args: &OrderArgs, address: &MsgAddressInt) -> anyhow::Result<OwnerOrder> {
    Ok(match args.clone() {
        OrderArgs::DeployPool { pool, amount_nanotos } => {
            OwnerOrder::DeployPool { pool, amount_nanotos }
        }
        OrderArgs::Deposit { pool, amount_nanotos } => OwnerOrder::Deposit { pool, amount_nanotos },
        OrderArgs::Withdraw { pool, amount_nanotos, attach_nanotos } => {
            OwnerOrder::Withdraw { pool, amount_nanotos, attach_nanotos }
        }
        OrderArgs::ChangeOperator { pool, new_operator, attach_nanotos } => {
            OwnerOrder::ChangeOperator { pool, new_operator, attach_nanotos }
        }
        OrderArgs::Transfer { to, to_identity, amount_nanotos } => match (to, to_identity) {
            (Some(recipient), None) => OwnerOrder::Transfer { recipient, amount_nanotos },
            (None, Some(file)) => {
                OwnerOrder::TransferToIdentity { recipient: read_recipient(&file)?, amount_nanotos }
            }
            (Some(_), Some(_)) => bail!("give --to or --to-identity, not both"),
            (None, None) => bail!("name the recipient with --to or with --to-identity"),
        },
        OrderArgs::Pause => OwnerOrder::Pause,
        OrderArgs::Lock => OwnerOrder::Lock,
        OrderArgs::Migrate { successor, policy } => {
            let successor: Successor = read_json(&successor)?;
            ensure!(successor.schema == SUCCESSOR_SCHEMA, "unsupported format of the new keys");
            ensure!(
                successor.address == address.to_string(),
                "the file of new keys was made for another wallet"
            );
            OwnerOrder::Migrate {
                primary_key: successor.primary_key,
                rescue_key: successor.rescue_key,
                policy,
            }
        }
    })
}

/// What one machine trusts, provisioned by the owner. Nothing in it comes from a request.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnerConfig {
    schema: String,
    global_id: i32,
    namespace: String,
    ledger: PathBuf,
    proof: ProofSection,
    /// Only on the online machine. Its presence makes `sign` refuse the configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    online: Option<OnlineSection>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProofSection {
    executable: PathBuf,
    anchor_file: PathBuf,
    timeout_seconds: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OnlineSection {
    liteserver_config: PathBuf,
    live_state_file: PathBuf,
    live_max_age_seconds: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    seqno: u32,
    root_hash: String,
    file_hash: String,
}

impl From<&Checkpoint> for MasterchainCheckpoint {
    fn from(value: &Checkpoint) -> Self {
        Self {
            seqno: value.seqno,
            root_hash: value.root_hash.clone(),
            file_hash: value.file_hash.clone(),
        }
    }
}

/// Who signs, and for which point of the wallet's history.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    rescue: bool,
    authority_hash: String,
    epoch: u64,
    nonce: u64,
    deadline: u32,
}

impl Terms {
    fn parse(&self) -> anyhow::Result<RequestTerms> {
        let authority_hash = fixed_hex(&self.authority_hash, "authority hash")?;
        // The ledger and the proven state compare this text: one hash has one spelling.
        ensure!(
            self.authority_hash == hex::encode(authority_hash),
            "authority hash must be in lowercase hex"
        );
        Ok(RequestTerms {
            role: payment_role(self.rescue),
            authority_hash,
            epoch: self.epoch,
            nonce: self.nonce,
            deadline: self.deadline,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestFile {
    schema: String,
    operation: String,
    order: OwnerOrder,
    terms: Terms,
    checkpoint: Checkpoint,
    request_boc: String,
    /// Only for a payment to an identity: what the online machine saw of the recipient's
    /// account. The signature does not cover it and the signing machine cannot check it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient_reported: Option<RecipientReport>,
}

/// The wallet's state as `keep-state` writes it. Everything in it is public. Only the
/// address and the data are read back, and the data is trusted nowhere: its hash is
/// compared with a proven one.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    schema: String,
    address: String,
    /// Hash of the wallet's code and this data together, as a frozen account shows it.
    state_hash: String,
    data_boc: String,
    block_seqno: u32,
    block_utime: u32,
    epoch: u64,
    primary_nonce: u64,
    rescue_nonce: u64,
    message_counter: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedFile {
    schema: String,
    operation: String,
    order: OwnerOrder,
    terms: Terms,
    message_boc: String,
}

fn payment_role(rescue: bool) -> PaymentRole {
    if rescue { PaymentRole::Rescue } else { PaymentRole::Primary }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    // Without O_NONBLOCK, opening a pipe would wait for its other end.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).with_context(|| format!("cannot open {path:?}"))?;
    ensure!(file.metadata()?.is_file(), "{path:?} is not a regular file");
    let mut bytes = Vec::new();
    file.take(MAX_JSON_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).is_ok_and(|size| size <= MAX_JSON_BYTES),
        "{path:?} is too large"
    );
    serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("cannot read {path:?}: {}", place(&error)))
}

/// Where a file does not parse. The parser's own message can quote the file, and a file
/// named by mistake may hold a secret.
fn place(error: &serde_json::Error) -> String {
    format!("unexpected content at line {} column {}", error.line(), error.column())
}

/// A message for the terminal: nothing in it moves the cursor or hides text.
fn plain(text: &str) -> String {
    text.chars()
        .flat_map(|character| {
            let keep = matches!(character, '\'' | '"');
            let escaped: Vec<char> = character.escape_debug().collect();
            if keep { vec![character] } else { escaped }
        })
        .collect()
}

/// These orders take keys from a vault in a local file only. The URL holds the vault's
/// password, so no message repeats any part of the URL itself. A refusal of the vault's
/// directory names that directory, its mode and its owner, and no secret.
fn require_file_vault(url: &str) -> anyhow::Result<()> {
    let paths = SecretVaultBuilder::file_persistence_paths(url).map_err(|error| {
        if error.downcast_ref::<secrets_vault::errors::error::VaultError>().is_some() {
            // The parser's message can quote a part of the URL.
            anyhow::anyhow!("VAULT_URL is not a valid vault address")
        } else {
            anyhow::anyhow!(
                "the place of the vault that VAULT_URL names is not accepted: {}",
                plain(&format!("{error:#}"))
            )
        }
    })?;
    ensure!(
        paths.is_some(),
        "VAULT_URL must name a vault in a local file (file://) for owner orders"
    );
    Ok(())
}

fn vault_url() -> anyhow::Result<Option<Zeroizing<String>>> {
    Ok(SecretVaultBuilder::read_url_from_env()
        .map_err(|_| anyhow::anyhow!("VAULT_URL is not valid text"))?
        .map(Zeroizing::new))
}

fn system_clock() -> LocalClock {
    Arc::new(|| {
        std::time::UNIX_EPOCH
            .elapsed()
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .unwrap_or(0)
    })
}

fn seconds(clock: &LocalClock) -> anyhow::Result<u64> {
    let now = u64::try_from(clock()).context("this machine's clock is wrong")?;
    ensure!(now > 0, "this machine's clock cannot be read");
    Ok(now)
}

/// The authority of a signed pause or migration, until proofs decide about it.
struct Candidate {
    record: CandidateRecord,
    authority: Authority,
}

/// How the wallet's account stands on the chain when it takes orders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Presence {
    /// Funded and never initialized: the first order carries the wallet's first state.
    Uninit,
    Active,
}

/// The wallet's account as one proof showed it.
struct Installed {
    presence: Presence,
    standing: WalletStanding,
    /// The wallet's data cell, as an active account stores it.
    data: Option<Cell>,
}

/// What to say about a frozen wallet to a command that cannot go on with it.
fn frozen(frozen_hash: &str) -> String {
    format!(
        "the wallet's account is frozen for unpaid storage fees: the chain keeps only the hash \
         {frozen_hash} of its state. Nothing is prepared, signed or sent for it. An order \
         cannot restore it, because the chain takes a state from an owner-signed message only \
         for an account that was never used. Restore it first: `wallet owner restore-state` \
         checks the state that was kept against that hash and writes the file that a \
         transfer from any funded wallet carries (see 'When the account is frozen or gone' \
         in the guide)"
    )
}

/// A proven read of the wallet's own account, with the one failure that is an answer.
fn wallet_read<T>(result: anyhow::Result<T>, context: Option<&'static str>) -> anyhow::Result<T> {
    match (result, context) {
        (Ok(read), _) => Ok(read),
        (Err(error), _) if error.downcast_ref::<AccountAbsent>().is_some() => bail!("{ABSENT}"),
        (Err(error), Some(context)) => Err(error.context(context)),
        (Err(error), None) => Err(error),
    }
}

/// A data cell that somebody wrote down, before anything is known about it.
fn read_state_boc(text: &str) -> anyhow::Result<Cell> {
    ensure!(
        !text.is_empty() && text.len() <= MAX_STATE_BOC_CHARS,
        "the wallet state is empty or too large"
    );
    let bytes = STANDARD.decode(text).context("invalid wallet state encoding")?;
    read_single_root_boc(&bytes).context("invalid wallet state")
}

/// Stops a command at a named point, as a crash there would. Only tests arm it; in every
/// other build it does nothing.
#[cfg(all(test, feature = "owner-order-tests"))]
pub(super) mod crash {
    use std::sync::Mutex;

    static ARMED: Mutex<Option<&'static str>> = Mutex::new(None);

    #[derive(Debug)]
    pub struct Crash(pub &'static str);

    impl std::fmt::Display for Crash {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "stopped at {}", self.0)
        }
    }

    impl std::error::Error for Crash {}

    /// Stop the next command that reaches `point`, once.
    pub fn arm(point: &'static str) {
        *ARMED.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(point);
    }

    /// Whether an armed point is still waiting to be reached.
    pub fn armed() -> bool {
        ARMED.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_some()
    }

    /// Forget an armed point.
    pub fn reset() {
        *ARMED.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    pub fn at(point: &'static str) -> anyhow::Result<()> {
        let mut armed = ARMED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if *armed == Some(point) {
            *armed = None;
            return Err(anyhow::Error::new(Crash(point)));
        }
        Ok(())
    }

    pub fn is(error: &anyhow::Error) -> bool {
        error.downcast_ref::<Crash>().is_some()
    }
}

#[cfg(not(all(test, feature = "owner-order-tests")))]
mod crash {
    #[inline(always)]
    pub fn at(_point: &'static str) -> anyhow::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub fn is(_error: &anyhow::Error) -> bool {
        false
    }
}

/// The owner's own files, checked against each other.
struct Trusted {
    wallet: OwnerWallet,
    config: OwnerConfig,
    clock: LocalClock,
    /// The identity file. This machine rewrites it when the wallet's authority changes.
    identity_path: PathBuf,
    identity: Identity,
    /// The authority the wallet obeys, as far as this machine has seen it proven. The
    /// address comes from the initial authority, the signing keys from this one.
    current: Authority,
    candidate: Option<Candidate>,
}

fn authority_record(authority: &Authority) -> AuthorityRecord {
    AuthorityRecord {
        primary_key: hex::encode(&authority.primary_key),
        rescue_key: hex::encode(authority.rescue_key),
        policy: authority.policy as u8,
    }
}

/// One hash in its one spelling.
fn canonical_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Why an identity file does not parse, without the parser's own message: that message
/// can quote the file, and a file named by mistake may hold a secret.
fn identity_parse_error(error: &serde_json::Error) -> anyhow::Error {
    use serde_json::error::Category;
    let what = match error.classify() {
        Category::Eof => "it ends before the identity does",
        Category::Syntax => "it is not JSON",
        Category::Data => "it does not have the fields of an identity file",
        Category::Io => "it cannot be read",
    };
    anyhow::anyhow!("cannot read the identity file: {what}: {}", place(error))
}

/// An identity file that was checked in itself.
struct LoadedIdentity {
    identity: Identity,
    wallet: OwnerWallet,
    current: Authority,
    candidate: Option<Candidate>,
}

/// When a file that states another address than its birth identity produces is refused
/// for it. The file is refused either way.
#[derive(Clone, Copy, Eq, PartialEq)]
enum AddressRefusal {
    /// As soon as the address is derived, before the pools and the authorities are read.
    /// The orders stop here: they have no use for the rest of such a file.
    First,
    /// After every other check has passed, so that this refusal says that nothing else
    /// is wrong with the file.
    Last,
}

/// Read an identity file and check everything that it says about itself: its format, the
/// sizes of its keys, its pools, its authorities, and that its address is the one its
/// birth identity produces. `check_birth` sees the birth identity before anything is
/// built from it. `prepare`, `sign`, `submit`, `keep-state` and `restore-state` read their
/// identity file here, and so does `check-identity`.
fn load_identity(
    path: &Path,
    check_birth: impl FnOnce(&wallet_self_pay::Birth) -> anyhow::Result<()>,
    address_refusal: AddressRefusal,
) -> anyhow::Result<LoadedIdentity> {
    let mut identity =
        read_identity(path).map_err(|error| match error.downcast_ref::<serde_json::Error>() {
            Some(error) => identity_parse_error(error),
            None => error,
        })?;
    let (birth, derived) = identity.derivation()?;
    let mismatch = identity.address_mismatch(derived);
    if address_refusal == AddressRefusal::First
        && let Some(mismatch) = mismatch
    {
        return Err(mismatch.into());
    }
    check_birth(&birth)?;
    let wallet = OwnerWallet::new(birth, std::mem::take(&mut identity.pools))?;
    identity.pools = wallet.pools().to_vec();
    // The address follows from the initial authority alone, whatever the current one is.
    ensure!(
        mismatch.is_some() || wallet.address().to_string() == identity.address,
        "the identity file names another wallet"
    );
    let read = |record: &AuthorityRecord, what: &str| {
        wallet
            .authority(&record.primary_key, &record.rescue_key, record.policy)
            .with_context(|| format!("the {what} authority of the identity file is not valid"))
    };
    let current = match &identity.current {
        Some(record) => read(record, "current")?,
        None => wallet.birth().authority(),
    };
    let candidate = match &identity.candidate {
        Some(record) => {
            check_name(&record.operation, "the candidate's operation id")?;
            ensure!(
                canonical_hash(&record.request_hash),
                "the candidate's request hash must be 64 lowercase hex digits"
            );
            let authority = read(&record.authority, "candidate")?;
            Some(Candidate { record: record.clone(), authority })
        }
        None => None,
    };
    match mismatch {
        Some(mismatch) => Err(mismatch.into()),
        None => Ok(LoadedIdentity { identity, wallet, current, candidate }),
    }
}

/// Write one line of a result for a program to read. A reader that has gone away is an
/// ordinary failure of the command.
fn write_line(mut output: impl Write, line: &str) -> anyhow::Result<()> {
    writeln!(output, "{line}").and_then(|()| output.flush()).context("cannot write the result line")
}

/// The format of the line that `check-identity` prints.
const CHECK_SCHEMA: &str = "tos-owner-identity-check-v1";
/// The exit status of `check-identity` for a file in which every other check has passed
/// and whose stated address is not the one its birth identity produces. Every other
/// refusal has the ordinary status 1, whatever the stated address is.
pub(crate) const ADDRESS_NOT_DERIVED_EXIT: u8 = 3;
/// How much of a stated address a refusal repeats.
const SHOWN_ADDRESS_CHARS: usize = 128;

/// The refusal of `check-identity` for a file that states another address than its birth
/// identity produces.
#[derive(Debug)]
pub(crate) struct AddressNotDerived {
    derived: String,
    stated: String,
}

impl std::fmt::Display for AddressNotDerived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The stated address is whatever the file holds, of any length.
        let shown: String = self.stated.chars().take(SHOWN_ADDRESS_CHARS).collect();
        let cut = if shown.len() < self.stated.len() { "..." } else { "" };
        write!(
            f,
            "the identity file states the address \"{}{cut}\" but its wallet id, network and \
             birth keys give {}",
            plain(&shown),
            self.derived
        )
    }
}

impl std::error::Error for AddressNotDerived {}

/// One authority, by the fingerprints of its keys.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct AuthorityReport {
    primary_key_sha256: String,
    rescue_key_sha256: String,
    policy: u8,
}

impl AuthorityReport {
    fn of(authority: &Authority) -> Self {
        Self {
            primary_key_sha256: key_fingerprint(&authority.primary_key),
            rescue_key_sha256: key_fingerprint(&authority.rescue_key),
            policy: authority.policy as u8,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct PoolReport {
    name: String,
    initial_operator: String,
    /// Computed from the pool code, the wallet's derived address and the initial operator.
    address: String,
}

/// What `check-identity` prints for a file that passed, as one line of JSON. Fields are
/// only ever added.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct IdentityReport {
    report: &'static str,
    result: &'static str,
    /// The format of the identity file. It fixes the wallet version and the algorithms.
    schema: String,
    wallet_version: u8,
    algorithm: &'static str,
    rescue_algorithm: &'static str,
    global_id: i32,
    /// The network tag, 32 bytes in lowercase hex.
    namespace: String,
    workchain: i32,
    wallet_id: u32,
    /// The address that the fields above and the two birth keys produce.
    derived_address: String,
    /// The address as the file states it. On this line it equals `derived_address`.
    stated_address: String,
    /// SHA-256 of the first daily key and of the first rescue key, in lowercase hex.
    primary_key_sha256: String,
    rescue_key_sha256: String,
    /// Whether the file says that the wallet still obeys the keys it was created with.
    initial_authority: bool,
    /// The keys the file says the wallet obeys now. No proof stands behind them here.
    current_authority: AuthorityReport,
    /// Whether the file holds the authority of a change that is not decided.
    candidate: bool,
    pools: Vec<PoolReport>,
}

fn algorithm_name(profile: Profile) -> &'static str {
    match profile {
        Profile::MlDsa44 => "ML-DSA-44",
        Profile::MlDsa87 => "ML-DSA-87",
        Profile::MlDsa65 => "ML-DSA-65",
    }
}

/// Check a public identity file in itself, with the loader that every owner order trusts.
/// Nothing but that file is read, and nothing is written.
fn check_identity(cmd: &CheckIdentityCmd) -> anyhow::Result<IdentityReport> {
    let path = &cmd.quantum_identity;
    let loaded = load_identity(path, |_| Ok(()), AddressRefusal::Last);
    let LoadedIdentity { identity, wallet, current, candidate } =
        loaded.map_err(|error| match error.downcast::<AddressMismatch>() {
            Ok(AddressMismatch { derived, stated }) => {
                anyhow::Error::new(AddressNotDerived { derived, stated })
            }
            Err(error) => error.context(format!("the identity file {path:?} is refused")),
        })?;
    let birth = wallet.birth();
    let pools = wallet
        .pools()
        .iter()
        .map(|pool| {
            Ok(PoolReport {
                name: pool.name.clone(),
                initial_operator: pool.initial_operator.clone(),
                address: wallet.pool_address(&pool.name)?.to_string(),
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(IdentityReport {
        report: CHECK_SCHEMA,
        result: "ok",
        schema: identity.schema.clone(),
        wallet_version: birth.profile.state_version(),
        algorithm: algorithm_name(birth.profile),
        rescue_algorithm: "SLH-DSA-SHA2-128s",
        global_id: birth.global_id,
        namespace: hex::encode(birth.namespace),
        workchain: wallet.address().workchain_id(),
        wallet_id: birth.wallet_id,
        derived_address: wallet.address().to_string(),
        stated_address: identity.address.clone(),
        primary_key_sha256: key_fingerprint(&birth.primary_key),
        rescue_key_sha256: key_fingerprint(&birth.rescue_key),
        initial_authority: current == birth.authority(),
        current_authority: AuthorityReport::of(&current),
        candidate: candidate.is_some(),
        pools,
    })
}

impl Trusted {
    fn load(files: &TrustedFiles, clock: LocalClock) -> anyhow::Result<Self> {
        let config: OwnerConfig = read_json(&files.owner_config)?;
        ensure!(config.schema == CONFIG_SCHEMA, "unsupported owner configuration format");
        let LoadedIdentity { identity, wallet, current, candidate } = load_identity(
            &files.quantum_identity,
            |birth| {
                ensure!(
                    birth.global_id == config.global_id
                        && birth.namespace == fixed_hex(&config.namespace, "namespace")?,
                    "the identity file and the owner configuration name different networks"
                );
                Ok(())
            },
            AddressRefusal::First,
        )?;
        let identity_path = files.quantum_identity.clone();
        Ok(Self { wallet, config, clock, identity_path, identity, current, candidate })
    }

    /// Write the current authority and the candidate into the identity file.
    fn store_identity(&mut self) -> anyhow::Result<()> {
        let initial = self.current == self.wallet.birth().authority();
        self.identity.current = (!initial).then(|| authority_record(&self.current));
        self.identity.candidate = self.candidate.as_ref().map(|candidate| candidate.record.clone());
        replace_identity(&self.identity_path, &self.identity)
            .context("cannot store the identity file")
    }

    /// Keep the authority that a request will install, before the request is signed or
    /// sent. The caller has made sure that no other request of the rescue key can still
    /// execute, so an earlier candidate is dead and gives way.
    fn keep_candidate(
        &mut self,
        operation: &str,
        request_hash: &str,
        epoch: u64,
        authority: &Authority,
    ) -> anyhow::Result<()> {
        let record = CandidateRecord {
            operation: operation.to_owned(),
            request_hash: request_hash.to_owned(),
            epoch,
            authority: authority_record(authority),
        };
        if self.candidate.as_ref().is_some_and(|candidate| candidate.record == record) {
            return Ok(());
        }
        self.candidate = Some(Candidate { record, authority: authority.clone() });
        self.store_identity()
    }

    /// Forget the candidate of this request: it was decided, one way or the other.
    fn drop_candidate(&mut self, request_hash: &str) -> anyhow::Result<()> {
        if self.candidate.as_ref().is_some_and(|c| c.record.request_hash == request_hash) {
            self.candidate = None;
            self.store_identity()?;
        }
        Ok(())
    }

    /// Make `authority` the current one, after the result of this request confirmed it.
    fn install(&mut self, request_hash: &str, authority: &Authority) -> anyhow::Result<()> {
        if self.candidate.as_ref().is_some_and(|c| c.record.request_hash == request_hash) {
            self.candidate = None;
        } else if self.current == *authority {
            return Ok(());
        }
        self.current = authority.clone();
        self.store_identity()
    }

    /// Bring the identity file in line with the proven wallet, and refuse a wallet that
    /// obeys keys this file does not know.
    ///
    /// A candidate's request executes in its own epoch or never. Once a proof shows the
    /// wallet in a later epoch the candidate is decided: it becomes the current authority
    /// when the wallet holds exactly that authority, and is dropped otherwise. A later
    /// epoch alone never promotes it, because a refused migration also ends the epoch.
    /// Until then the current authority and the keys of both stay as they are.
    ///
    /// Only a state that is not older than the newest one the ledger has seen decides
    /// about a candidate: an old proof shows a wallet that may have changed since.
    fn settle(
        &mut self,
        ledger: &SigningLedger,
        state: &ProvenAccountState,
        proven: &WalletStanding,
    ) -> anyhow::Result<()> {
        let newest =
            ledger.latest().is_none_or(|latest| state.evidence().checkpoint.seqno >= latest.seqno);
        if !newest {
            ensure!(
                proven.authority == self.current,
                "this proof is older than the newest state this machine has seen, and shows \
                 the wallet with other keys than the current ones of this identity file. An \
                 old proof decides nothing; prepare a new request"
            );
            return Ok(());
        }
        let decided = self
            .candidate
            .as_ref()
            .filter(|candidate| proven.epoch > candidate.record.epoch)
            .map(|candidate| (candidate.record.operation.clone(), candidate.authority.clone()));
        if let Some((operation, authority)) = decided {
            if proven.authority == authority {
                self.current = authority;
                self.candidate = None;
                self.store_identity()?;
                eprintln!(
                    "The wallet holds the authority of the operation {operation}. The identity \
                     file names it as the current one from now on."
                );
            } else if proven.authority == self.current {
                // Whatever happened to the request, the wallet obeys the current keys now
                // and the request belongs to an epoch that is over.
                self.candidate = None;
                self.store_identity()?;
                eprintln!(
                    "The wallet is in a later epoch and holds the current authority of this \
                     identity file, not that of the operation {operation}, whose request \
                     cannot execute any more. The identity file drops that candidate. No key \
                     was removed."
                );
            } else {
                // Neither: this file cannot tell whether the candidate was installed and
                // replaced, or never installed. Nothing is dropped.
                bail!(
                    "the wallet obeys keys that are neither the current ones of this identity \
                     file nor those of the operation {operation} recorded in it. Its authority \
                     was changed again by another request, before or after that operation. \
                     Nothing is signed or sent here, and nothing was removed: all keys in the \
                     vault, the current authority and the recorded candidate stay as they are. \
                     To go on you need the identity file of the machine that made the later \
                     change, which names the wallet's present keys, and the words of those keys"
                );
            }
        }
        ensure!(
            proven.authority == self.current,
            "the wallet obeys other keys than the current ones of this identity file. Its keys \
             were replaced without this file: nothing is signed or sent for it here, and \
             nothing was removed. To go on you need the identity file that names the wallet's \
             present keys, and the words of those keys"
        );
        Ok(())
    }

    fn ledger(&self, create: bool) -> anyhow::Result<SigningLedger> {
        let birth = self.wallet.birth();
        let wallet = LedgerWallet {
            address: self.wallet.address().to_string(),
            global_id: birth.global_id,
            namespace: hex::encode(birth.namespace),
        };
        SigningLedger::open(&self.config.ledger, &wallet, create)
    }

    fn online(&self) -> anyhow::Result<ProvenGetterProvider> {
        let online = self
            .config
            .online
            .as_ref()
            .context("this command needs the 'online' section of the owner configuration")?;
        self.provider(ProofVerifierConfig {
            executable: self.config.proof.executable.clone(),
            anchor_file: self.config.proof.anchor_file.clone(),
            liteserver_config: Some(online.liteserver_config.clone()),
            material_dir: None,
            live_state_file: Some(online.live_state_file.clone()),
            live_max_age_seconds: Some(online.live_max_age_seconds),
            timeout_seconds: self.config.proof.timeout_seconds,
            min_interval_ms: 200,
        })
    }

    /// A verifier that only reads files. It has no lite server it could ask.
    fn offline(&self, material: PathBuf) -> anyhow::Result<ProvenGetterProvider> {
        self.provider(ProofVerifierConfig {
            executable: self.config.proof.executable.clone(),
            anchor_file: self.config.proof.anchor_file.clone(),
            liteserver_config: None,
            material_dir: Some(material),
            live_state_file: None,
            live_max_age_seconds: None,
            timeout_seconds: self.config.proof.timeout_seconds,
            min_interval_ms: 200,
        })
    }

    fn provider(&self, config: ProofVerifierConfig) -> anyhow::Result<ProvenGetterProvider> {
        Ok(ProvenGetterProvider::new(&config)?.with_clock(self.clock.clone()))
    }

    /// Read the wallet's own fields from its proven account. A wallet that is not deployed
    /// yet has the initial authority and no history. A frozen account shows only the hash
    /// of its last state, and takes no order.
    fn installed(&self, state: &ProvenAccountState) -> anyhow::Result<Installed> {
        let birth = self.wallet.birth();
        match state.account().status() {
            AccountStatus::AccStateUninit => {
                // The chain would take the wallet's first state here, and with it the first
                // keys. This file knows that the wallet obeyed other keys since.
                ensure!(
                    self.current == birth.authority(),
                    "the wallet's account is not initialized, and this identity file names \
                     other keys than the first ones as its current keys. The account was \
                     deleted for unpaid storage fees and funded again. Deploying it would \
                     install its FIRST keys, which its pools would obey again: nothing is \
                     prepared, signed or sent. Treat the first keys as exposed (see 'When the \
                     account is frozen or gone' in the guide)"
                );
                Ok(Installed {
                    presence: Presence::Uninit,
                    standing: WalletStanding {
                        authority: birth.authority(),
                        retired: 0,
                        epoch: 0,
                        primary_nonce: 0,
                        rescue_nonce: 0,
                        seqno: 0,
                    },
                    data: None,
                })
            }
            AccountStatus::AccStateActive => {
                ensure!(
                    state.account().get_code() == self.wallet.init().code().cloned(),
                    "unexpected deployed Quantum wallet code"
                );
                let data = state.account().get_data().context("wallet data is missing")?;
                let standing = self.standing(data.clone())?;
                Ok(Installed { presence: Presence::Active, standing, data: Some(data) })
            }
            AccountStatus::AccStateFrozen => {
                let hash = state.account().frozen_hash().context("frozen without a hash")?;
                bail!("{}", frozen(&hex::encode(hash.as_array())))
            }
            AccountStatus::AccStateNonexist => bail!("{ABSENT}"),
        }
    }

    /// The fields of a data cell of this wallet.
    fn standing(&self, data: Cell) -> anyhow::Result<WalletStanding> {
        let birth = self.wallet.birth();
        let stored = WalletState::read(data)?;
        ensure!(
            stored.version == birth.profile.state_version(),
            "unexpected self-pay wallet state version"
        );
        ensure!(
            stored.wallet_id == birth.wallet_id,
            "the installed wallet ID differs from the enrolled identity"
        );
        let authority = Authority::read(birth.profile, &stored.authority)?;
        ensure!(
            authority.global_id == birth.global_id && authority.namespace == birth.namespace,
            "the installed authority does not match the wallet domain"
        );
        Ok(WalletStanding {
            authority,
            retired: stored.retired,
            epoch: stored.epoch,
            primary_nonce: stored.primary_nonce,
            rescue_nonce: stored.rescue_nonce,
            seqno: stored.seqno,
        })
    }

    /// The data that was kept of the wallet's state with the hash `frozen_hash`: from the
    /// given file, or else from this machine's ledger. Whether it is the right one is
    /// decided by the caller, by its hash.
    fn kept_data(&self, frozen_hash: &str, file: Option<&Path>) -> anyhow::Result<Cell> {
        let text = match file {
            Some(path) => {
                let kept: StateFile = read_json(path)?;
                ensure!(kept.schema == STATE_SCHEMA, "unsupported wallet state format");
                ensure!(
                    kept.address == self.wallet.address().to_string(),
                    "the wallet state file was written for another wallet"
                );
                kept.data_boc
            }
            None => {
                let ledger = self.ledger(false).context(
                    "without --wallet-state the state is taken from this machine's ledger",
                )?;
                let kept = ledger.kept_state(frozen_hash).with_context(|| {
                    format!(
                        "this machine's ledger holds no state with the frozen hash \
                         {frozen_hash}. Give the file that `keep-state` wrote after the \
                         wallet's last order with --wallet-state, or run this command on the \
                         machine whose ledger saw that order. The wallet's first state does \
                         not restore it"
                    )
                })?;
                kept.data_boc.clone()
            }
        };
        read_state_boc(&text)
    }

    /// The wallet's data as one proof showed it, in the form the ledger and the state file
    /// keep it. Only an active account shows its data.
    fn kept_state(
        &self,
        state: &ProvenAccountState,
        installed: &Installed,
    ) -> anyhow::Result<Option<KeptState>> {
        let (Presence::Active, Some(data)) = (installed.presence, &installed.data) else {
            return Ok(None);
        };
        let init = wallet_self_pay::state_init(self.wallet.birth().profile, data.clone())?;
        Ok(Some(KeptState {
            state_hash: hex::encode(wallet_self_pay::state_hash(&init)?),
            data_boc: STANDARD.encode(write_boc(data)?),
            seqno: state.evidence().checkpoint.seqno,
            account_utime: state.evidence().account.gen_utime,
        }))
    }

    /// Keep the proven state in the ledger: it restores the account if it is ever frozen.
    fn keep_state(
        &self,
        ledger: &mut SigningLedger,
        state: &ProvenAccountState,
        installed: &Installed,
    ) -> anyhow::Result<()> {
        match self.kept_state(state, installed)? {
            Some(kept) => ledger.keep_state(kept),
            None => Ok(()),
        }
    }

    /// The wallet's proven state as the ledger keeps it.
    fn observation(
        &self,
        state: &ProvenAccountState,
        installed: &Installed,
    ) -> anyhow::Result<WalletObservation> {
        let evidence = state.evidence();
        let standing = &installed.standing;
        Ok(WalletObservation {
            seqno: evidence.checkpoint.seqno,
            root_hash: evidence.checkpoint.root_hash.clone(),
            file_hash: evidence.checkpoint.file_hash.clone(),
            account_utime: evidence.account.gen_utime,
            active: installed.presence == Presence::Active,
            authority_hash: hex::encode(standing.authority.hash()?),
            epoch: standing.epoch,
            primary_nonce: standing.primary_nonce,
            rescue_nonce: standing.rescue_nonce,
        })
    }

    /// Build the request an order needs in the proven state, and check everything about
    /// it that the state can answer. `prepare` and `sign` both do exactly this.
    fn evaluate(
        &self,
        operation: &str,
        order: &OwnerOrder,
        rescue: bool,
        deadline: u32,
        wallet: &ProvenAccountState,
        pool: Option<&ProvenAccountState>,
    ) -> anyhow::Result<Evaluated> {
        let birth = self.wallet.birth();
        let role = payment_role(rescue);
        check_chain(wallet, birth, role)?;
        let installed = self.installed(wallet)?;
        let standing = &installed.standing;
        // The wallet works by its current authority; `settle` has compared the two.
        ensure!(
            standing.authority == self.current,
            "the wallet obeys other keys than the current ones of this identity file"
        );
        let locked = standing.retired & birth.profile.retired_bit() != 0;
        match role {
            PaymentRole::Primary => {
                check_auth_policy(wallet, birth, deadline)?;
                ensure!(
                    standing.authority.policy == Policy::Ready,
                    "the daily key of this wallet is paused; only the rescue key signs (--rescue)"
                );
                ensure!(
                    !locked,
                    "the daily algorithm of this wallet is locked; only the rescue key signs \
                     (--rescue)"
                );
            }
            PaymentRole::Rescue => {}
        }
        if let OwnerOrder::Migrate { policy: 1, .. } = order {
            // The contract installs a daily key only under the network's AUTH policy. Without
            // it the migration fails after the request is used up.
            check_auth_policy(wallet, birth, deadline).context(
                "a migration to policy 1 needs the network's AUTH policy (ConfigParam 48)",
            )?;
        }
        let state = self.observation(wallet, &installed)?;
        let slot = state.slot(role.into());
        let terms = Terms {
            rescue,
            authority_hash: slot.authority_hash.clone(),
            epoch: slot.epoch,
            nonce: slot.nonce,
            deadline,
        };
        let balance: u128 =
            wallet.evidence().account.balance.parse().context("invalid proven wallet balance")?;
        let presence = installed.presence;
        let install = (presence == Presence::Uninit).then(|| self.wallet.init());
        if order.is_control() {
            let (built, request, after) =
                self.wallet.control(operation, order, &terms.parse()?, standing)?;
            let (signer, _) = signing_keys(birth.profile, role)?;
            let signature = u64::try_from(signer.signature_bytes())?;
            let reserve =
                payment_fee_reserve(wallet, deadline, &request, install, None, signature)?;
            require_payment_balance(balance, 0, reserve)?;
            let built = Built::Control {
                built: Box::new(built),
                before: Box::new(standing.clone()),
                after: Box::new(after),
            };
            let pool = None;
            return Ok(Evaluated { built, request, terms, state, balance, pool, presence });
        }
        let (built, request) = self.wallet.request(operation, order, &terms.parse()?)?;
        let pool = if order.needs_deployed_pool() {
            let pool = pool.context("this order needs a proof of the pool")?;
            wallet.require_same_checkpoint(pool)?;
            let pool = pool_state(pool.account(), &built.destination, self.wallet.address())?;
            check_against_pool(order, &pool)?;
            Some(pool)
        } else {
            None
        };
        let (signer, _) = signing_keys(birth.profile, role)?;
        let reserve = payment_fee_reserve(
            wallet,
            deadline,
            &request,
            install,
            Some((&built.payment, &built.destination)),
            u64::try_from(signer.signature_bytes())?,
        )?;
        require_payment_balance(balance, built.value, reserve)?;
        let built = Built::Order(Box::new(built));
        Ok(Evaluated { built, request, terms, state, balance, pool, presence })
    }

    /// The vault record and the public key of the current key of `role`.
    fn signing_key(&self, role: PaymentRole) -> anyhow::Result<(Role, Purpose, &[u8], &[u8])> {
        let birth = self.wallet.birth();
        let (signer, purpose) = signing_keys(birth.profile, role)?;
        Ok(match role {
            PaymentRole::Primary => {
                (signer, purpose, self.current.primary_key.as_slice(), birth.primary_key.as_slice())
            }
            PaymentRole::Rescue => {
                (signer, purpose, self.current.rescue_key.as_slice(), birth.rescue_key.as_slice())
            }
        })
    }
}

/// An order as it was rebuilt: a message of the wallet, or an operation on the wallet.
enum Built {
    Order(Box<BuiltOrder>),
    Control {
        built: Box<BuiltControl>,
        /// The wallet as it was proven, and as the operation leaves it.
        before: Box<WalletStanding>,
        after: Box<WalletStanding>,
    },
}

struct Evaluated {
    built: Built,
    request: Cell,
    terms: Terms,
    state: WalletObservation,
    balance: u128,
    pool: Option<PoolState>,
    presence: Presence,
}

fn signing_keys(profile: Profile, role: PaymentRole) -> anyhow::Result<(Role, Purpose)> {
    match (role, profile) {
        (PaymentRole::Primary, profile) => Ok((primary_role(profile), Purpose::SelfPay)),
        (PaymentRole::Rescue, Profile::MlDsa87) => Ok((Role::Rescue, Purpose::SelfPayV2Rescue)),
        (PaymentRole::Rescue, Profile::MlDsa65) => Ok((Role::Rescue, Purpose::SelfPayV3Rescue)),
        // The first wallet version signs both of its domains under one purpose.
        (PaymentRole::Rescue, Profile::MlDsa44) => Ok((Role::Rescue, Purpose::SelfPay)),
    }
}

/// The older of the two block times a wallet proof has.
fn proof_time(state: &ProvenAccountState) -> u32 {
    state.evidence().block_gen_utime.min(state.evidence().account.gen_utime)
}

fn hash_text(cell: &Cell) -> String {
    hex::encode(cell.repr_hash().as_array())
}

impl OwnerCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let url = if self.reads_public_files_only() { None } else { vault_url()? };
        self.run_with(config_path, url).await
    }

    /// Whether the command reads public files only, so that the place of the vault is
    /// none of its business.
    fn reads_public_files_only(&self) -> bool {
        match &self.action {
            OwnerAction::CheckIdentity(_) => true,
            OwnerAction::Prepare(_)
            | OwnerAction::Sign(_)
            | OwnerAction::Submit(_)
            | OwnerAction::NewKeys(_)
            | OwnerAction::ExportDailyKey(_)
            | OwnerAction::ImportDailyKey(_)
            | OwnerAction::KeepState(_)
            | OwnerAction::RestoreState(_) => false,
        }
    }

    async fn run_with(
        &self,
        config_path: &str,
        url: Option<Zeroizing<String>>,
    ) -> anyhow::Result<()> {
        if let Some(url) = url.as_ref().filter(|_| !self.reads_public_files_only()) {
            require_file_vault(url)?;
        }
        match &self.action {
            OwnerAction::CheckIdentity(cmd) => {
                let line = serde_json::to_string(&check_identity(cmd)?)?;
                write_line(std::io::stdout().lock(), &line)
            }
            OwnerAction::Prepare(cmd) => prepare(cmd, system_clock()).await,
            OwnerAction::Sign(cmd) => {
                let url = url.context("VAULT_URL is not set")?;
                sign(cmd, system_clock(), &url, confirm_at_terminal).await
            }
            OwnerAction::Submit(cmd) => {
                let app = common::app_config::AppConfig::load(Path::new(config_path))?;
                let rpc = super::utils::try_create_rpc_client(&app).await?;
                let outcome = submit(cmd, system_clock(), &rpc, Duration::from_secs(5)).await?;
                write_line(std::io::stdout().lock(), &serde_json::to_string(&outcome)?)?;
                ensure!(
                    outcome.result == OrderResult::Confirmed,
                    "the order is not confirmed: {}",
                    outcome.detail
                );
                Ok(())
            }
            OwnerAction::NewKeys(cmd) => {
                let url = url.context("VAULT_URL is not set")?;
                new_keys(cmd, &url).await
            }
            OwnerAction::ExportDailyKey(cmd) => {
                let url = url.context("VAULT_URL is not set")?;
                let exported = export_daily_key(cmd, &url, passphrase_at_terminal).await?;
                export_lines(&exported)
                    .iter()
                    .try_for_each(|line| write_line(std::io::stdout().lock(), line))
            }
            OwnerAction::ImportDailyKey(cmd) => {
                let url = url.context("VAULT_URL is not set")?;
                let imported = import_daily_key(cmd, &url, passphrase_at_terminal).await?;
                import_lines(&imported)
                    .iter()
                    .try_for_each(|line| write_line(std::io::stdout().lock(), line))
            }
            OwnerAction::KeepState(cmd) => keep_state(cmd, system_clock()).await,
            OwnerAction::RestoreState(cmd) => restore_state(cmd, system_clock()).await,
        }
    }
}

async fn new_keys(cmd: &NewKeysCmd, vault_url: &str) -> anyhow::Result<()> {
    require_file_vault(vault_url)?;
    let successor =
        create_successor(&cmd.quantum_identity, &cmd.mnemonic_backup_file, &cmd.output, vault_url)
            .await?;
    let daily = hex::decode(&successor.primary_key).context("invalid new daily key")?;
    println!("wallet {}", successor.address);
    println!("new daily key (SHA-256) {}", key_fingerprint(&daily));
    println!("new rescue key {}", successor.rescue_key);
    println!("new keys {}", cmd.output.display());
    Ok(())
}

/// Write the wallet's present state to a file. A frozen account shows only the hash of
/// its last state, so the state itself must have been kept while the account was active.
async fn keep_state(cmd: &KeepStateCmd, clock: LocalClock) -> anyhow::Result<()> {
    let trusted = Trusted::load(&cmd.files, clock)?;
    let output = unused_output(&cmd.output)?;
    let address = trusted.wallet.address();
    let provider = trusted.online()?;
    let read = provider.read_existing_account_with_config(address, &[], &ReadPolicy::Live).await;
    let wallet = wallet_read(read, None)?;
    match wallet.account().status() {
        AccountStatus::AccStateActive => {}
        AccountStatus::AccStateFrozen => bail!(
            "the wallet's account is frozen: the chain holds only the hash of its last state, \
             and there is nothing to keep. Restore it with a state that was kept before"
        ),
        AccountStatus::AccStateUninit => bail!(
            "the wallet's account is not initialized: it has no state to keep yet. Run this \
             command after the wallet's first order"
        ),
        AccountStatus::AccStateNonexist => bail!("{ABSENT}"),
    }
    let installed = trusted.installed(&wallet)?;
    let kept = trusted.kept_state(&wallet, &installed)?.context("an active wallet has data")?;
    let standing = &installed.standing;
    let file = StateFile {
        schema: STATE_SCHEMA.to_owned(),
        address: address.to_string(),
        state_hash: kept.state_hash.clone(),
        data_boc: kept.data_boc,
        block_seqno: kept.seqno,
        block_utime: kept.account_utime,
        epoch: standing.epoch,
        primary_nonce: standing.primary_nonce,
        rescue_nonce: standing.rescue_nonce,
        message_counter: standing.seqno,
    };
    write_private_atomic(&output, &serde_json::to_vec_pretty(&file)?)?;
    println!("state {}", output.display());
    println!("state_hash {}", kept.state_hash);
    println!("epoch {}", file.epoch);
    println!("daily_nonce {}", file.primary_nonce);
    println!("rescue_nonce {}", file.rescue_nonce);
    Ok(())
}

/// For a frozen wallet: write the state it was frozen with, in the form a transfer carries
/// it. The state is public and comes from wherever it was kept; it is written only after
/// this wallet's code with that data has given exactly the frozen hash of a proof. The
/// transfer needs no key of this wallet and moves nothing of it.
async fn restore_state(cmd: &RestoreStateCmd, clock: LocalClock) -> anyhow::Result<()> {
    let trusted = Trusted::load(&cmd.files, clock)?;
    let output = unused_output(&cmd.output)?;
    let address = trusted.wallet.address();
    let provider = trusted.online()?;
    let read = provider.read_existing_account_with_config(address, &[], &ReadPolicy::Live).await;
    let wallet = wallet_read(read, None)?;
    let hash = match wallet.account().status() {
        AccountStatus::AccStateFrozen => {
            let hash = wallet.account().frozen_hash().context("frozen without a hash")?;
            *hash.as_array()
        }
        AccountStatus::AccStateActive => bail!(
            "the wallet's account is active: there is nothing to restore. Leave this command \
             out and prepare the order"
        ),
        AccountStatus::AccStateUninit => bail!(
            "the wallet's account is not initialized: it was never used, or it was deleted and \
             funded again. No kept state restores it, and nothing was written (see 'When the \
             account is frozen or gone' in the guide)"
        ),
        AccountStatus::AccStateNonexist => bail!("{ABSENT}"),
    };
    let data = trusted.kept_data(&hex::encode(hash), cmd.wallet_state.as_deref())?;
    let init = wallet_self_pay::state_init(trusted.wallet.birth().profile, data.clone())?;
    let given = wallet_self_pay::state_hash(&init)?;
    ensure!(
        given == hash,
        "the given wallet state is not the one this account was frozen with: its hash is {}, \
         and the frozen account shows {}. Only the state after the wallet's last executed \
         request restores it; nothing was written",
        hex::encode(given),
        hex::encode(hash)
    );
    // The keys and counters the restored wallet will have, for the owner to compare.
    let standing = trusted.standing(data)?;
    let boc = write_boc(&init.write_to_new_cell()?.into_cell()?)?;
    write_private_atomic(&output, STANDARD.encode(boc).as_bytes())?;
    println!("state_init {}", output.display());
    println!("address {address}");
    println!("state_hash {}", hex::encode(hash));
    println!("epoch {}", standing.epoch);
    println!("daily_nonce {}", standing.primary_nonce);
    println!("rescue_nonce {}", standing.rescue_nonce);
    println!(
        "Send funds to the address from any funded wallet with this file as the state of the \
         message, for example with `wallet send --state-init-boc`. The amount must cover the \
         storage fees the account owes and its next order."
    );
    Ok(())
}

async fn prepare(cmd: &PrepareCmd, clock: LocalClock) -> anyhow::Result<()> {
    let mut trusted = Trusted::load(&cmd.files, clock)?;
    let order = order_of(&cmd.order, trusted.wallet.address())?;
    require_recipient_network(&order, &trusted.wallet)?;
    check_name(&cmd.operation, "the operation id")?;
    // The contract takes an operation on the wallet itself from the rescue key only.
    let rescue = cmd.rescue || order.is_control();
    let planned = match order.is_control() {
        true => None,
        false => Some(trusted.wallet.build(&cmd.operation, &order)?),
    };
    let output = unused_output(&cmd.output)?;
    if cmd.new_ledger {
        // Nothing is signed here, so this machine is only told what it does not know.
        eprintln!("{NEW_LEDGER_WARNING}");
    }
    let mut ledger = trusted.ledger(cmd.new_ledger)?;
    let address = trusted.wallet.address();

    // The live read establishes the newest block; the second read keeps the proof of
    // exactly that block for the machine that signs.
    let provider = trusted.online()?;
    let live = provider.read_existing_account_with_config(address, &[], &ReadPolicy::Live).await;
    let live = wallet_read(live, None)?;
    let checkpoint = live.evidence().checkpoint.clone();
    let at = ReadPolicy::Historical(checkpoint.clone());
    let parent = output.parent().context("the output names no directory")?;
    // The rescue key works without the AUTH policy; its proof is added when there is one.
    let params: &[u32] = if rescue
        && trusted
            .online()?
            .read_existing_account_with_config(address, &CONFIG_PARAMS_WITH_POLICY, &at)
            .await
            .is_err()
    {
        &CONFIG_PARAMS
    } else {
        &CONFIG_PARAMS_WITH_POLICY
    };
    let bundle = tempfile::Builder::new().prefix(".owner-request-").tempdir_in(parent)?;
    let wallet = trusted
        .online()?
        .saving_material_to(bundle.path().join(WALLET_PROOF))
        .read_existing_account_with_config(address, params, &at)
        .await;
    let wallet = wallet_read(wallet, None)?;
    let pool = match &planned {
        Some(planned) if order.needs_deployed_pool() => {
            let provider = trusted.online()?.saving_material_to(bundle.path().join(POOL_PROOF));
            let pool = provider.read_account(&planned.destination, &at).await;
            Some(pool.context("cannot prove that the pool is deployed")?)
        }
        Some(_) | None => None,
    };
    if let Some(planned) = &planned {
        check_destination(&trusted, &order, planned, &at).await?;
    }
    let recipient_reported = match &planned {
        Some(planned) => recipient_report(&trusted, &order, planned, &at).await?,
        None => None,
    };

    let deadline = new_deadline(proof_time(&wallet), cmd.valid_for)?;
    let proven = trusted.installed(&wallet)?;
    trusted.settle(&ledger, &wallet, &proven.standing)?;
    let evaluated =
        trusted.evaluate(&cmd.operation, &order, rescue, deadline, &wallet, pool.as_ref())?;
    ledger.observe(&evaluated.state)?;
    crash::at("prepare-observed")?;
    trusted.keep_state(&mut ledger, &wallet, &proven)?;
    let slot = evaluated.state.slot(payment_role(rescue).into());
    ledger.admit(&cmd.operation, &order, &slot)?;

    let request = RequestFile {
        schema: REQUEST_SCHEMA.to_owned(),
        operation: cmd.operation.clone(),
        order,
        terms: evaluated.terms.clone(),
        checkpoint: Checkpoint {
            seqno: checkpoint.seqno,
            root_hash: checkpoint.root_hash,
            file_hash: checkpoint.file_hash,
        },
        request_boc: STANDARD.encode(write_boc(&evaluated.request)?),
        recipient_reported,
    };
    // Before the request leaves: the name it was prepared under stays with it here.
    ledger.note_prepared(&cmd.operation, &hash_text(&evaluated.request), deadline)?;
    crash::at("prepare-noted")?;
    let mut file = File::create_new(bundle.path().join(REQUEST_FILE))?;
    file.write_all(&serde_json::to_vec_pretty(&request)?)?;
    file.sync_all()?;
    // Windows renames no directory with an open file in it.
    drop(file);
    unused_output(&output)?;
    std::fs::rename(bundle.path(), &output).context("cannot place the request directory")?;
    secrets_vault::private_file::sync_directory(parent)?;
    crash::at("prepare-placed")?;
    println!("request {}", output.display());
    if let Built::Order(built) = &evaluated.built
        && let Some(pool) = &built.pool
    {
        // Computed from the identity file, for a look at the pool before signing.
        println!("pool {} {}", pool.name, pool.address);
    }
    println!("request_hash {}", hash_text(&evaluated.request));
    println!("deadline {deadline}");
    Ok(())
}

/// Questions about the target that only save a wasted order. The signing machine cannot
/// ask them, and nothing depends on their answers.
async fn check_destination(
    trusted: &Trusted,
    order: &OwnerOrder,
    planned: &BuiltOrder,
    at: &ReadPolicy,
) -> anyhow::Result<()> {
    match order {
        OwnerOrder::Transfer { .. } => {
            trusted.online()?.read_account(&planned.destination, at).await.context(
                "the recipient is not proven to be an active account; a wallet that is not \
                 active yet is paid by --to-identity",
            )?;
        }
        OwnerOrder::DeployPool { .. } => {
            let read = trusted.online()?.read_account(&planned.destination, at).await;
            ensure!(read.is_err(), "this pool is already deployed; use a deposit");
        }
        // A wallet named by its identity may have no account yet: `recipient_report` asks.
        OwnerOrder::TransferToIdentity { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Withdraw { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => {}
    }
    Ok(())
}

/// Read the expected answer from the terminal. There is no option that replaces this.
fn confirm_at_terminal(expected: &str) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    ensure!(stdin.is_terminal(), "signing needs a person at a terminal");
    print!("> ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    stdin.lock().take(256).read_line(&mut line)?;
    ensure!(line.trim_end_matches(['\r', '\n']) == expected, "not confirmed; nothing was signed");
    Ok(())
}

async fn sign(
    cmd: &SignCmd,
    clock: LocalClock,
    vault_url: &str,
    mut confirm: impl FnMut(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut trusted = Trusted::load(&cmd.files, clock)?;
    ensure!(
        trusted.config.online.is_none(),
        "this owner configuration has an 'online' section; sign on the offline machine"
    );
    require_file_vault(vault_url)?;
    let output = unused_output(&cmd.output)?;
    // The verifier takes absolute paths only.
    let directory = secrets_vault::private_file::resolve(&cmd.request)
        .context("cannot open the request directory")?;
    let request: RequestFile = read_json(&directory.join(REQUEST_FILE))?;
    ensure!(request.schema == REQUEST_SCHEMA, "unsupported request format");
    check_name(&request.operation, "the operation id")?;
    let received = STANDARD.decode(&request.request_boc).context("invalid request encoding")?;
    // Before the ledger is opened or started: a request for another wallet than the trusted
    // file names gets nothing from this machine, not even a signature it made earlier.
    require_trusted_recipient(cmd, &request)?;
    if cmd.new_ledger {
        println!("\n{NEW_LEDGER_WARNING}\n");
        println!("Type '{NEW_LEDGER_ANSWER}' to start a ledger, or anything else to stop.");
        confirm(NEW_LEDGER_ANSWER)?;
    }
    let mut ledger = trusted.ledger(cmd.new_ledger)?;
    crash::at("sign-ledger-opened")?;

    let at = ReadPolicy::Historical((&request.checkpoint).into());
    let read = async |params: &[u32]| {
        let provider = trusted.offline(directory.join(WALLET_PROOF))?;
        let address = trusted.wallet.address();
        let read = provider.read_existing_account_with_config(address, params, &at).await;
        wallet_read(read, Some("the proof of the wallet does not hold"))
    };
    let wallet = if request.terms.rescue {
        // A missing or unproven AUTH policy is shown, and does not stop the rescue key.
        match read(&CONFIG_PARAMS_WITH_POLICY).await {
            Ok(wallet) => wallet,
            Err(_) => read(&CONFIG_PARAMS).await?,
        }
    } else {
        read(&CONFIG_PARAMS_WITH_POLICY).await?
    };
    let pool = if request.order.needs_deployed_pool() {
        let address = trusted.wallet.build(&request.operation, &request.order)?.destination;
        let provider = trusted.offline(directory.join(POOL_PROOF))?;
        let pool = provider.read_account(&address, &at).await;
        Some(pool.context("the proof of the pool does not hold")?)
    } else {
        None
    };
    let proven = trusted.installed(&wallet)?;
    trusted.settle(&ledger, &wallet, &proven.standing)?;
    let evaluated = trusted.evaluate(
        &request.operation,
        &request.order,
        request.terms.rescue,
        request.terms.deadline,
        &wallet,
        pool.as_ref(),
    )?;
    ensure!(
        request.terms == evaluated.terms,
        "the request is not for the wallet state its proof shows"
    );
    require_same_request(&received, &evaluated.request)?;
    // Once more with what was rebuilt, before the ledger is asked for an earlier
    // signature: the address that is paid is the one of the trusted file's wallet.
    let recipient_lines = recipient_lines(cmd, &request, &evaluated)?;

    let request_hash = hash_text(&evaluated.request);
    if let Some(record) = ledger.stored(&request_hash, &request.operation, &request.order)? {
        // The same bytes again, whatever the clock says: they add no new authority.
        let signed = signed_file(&request, record.message_boc.clone());
        write_private_atomic(&output, &serde_json::to_vec_pretty(&signed)?)?;
        println!("already signed; wrote the recorded message to {}", output.display());
        return Ok(());
    }
    let time = proof_time(&wallet);
    let now = seconds(&trusted.clock)?;
    // The key on this machine is the only one that should have moved the wallet. A state
    // that this ledger cannot account for is taken over only on the owner's word.
    let store = SecretVaultBuilder::from_url(vault_url).await.map_err(|_| {
        anyhow::anyhow!("cannot open the vault: wrong password, damaged file, or in use")
    })?;
    // This machine answers for the keys its vault holds. A request of the other key was
    // signed elsewhere when that key is kept elsewhere, and says nothing new.
    let mut held = Vec::new();
    for key in [PaymentRole::Primary, PaymentRole::Rescue] {
        let (signer, _, public, initial) = trusted.signing_key(key)?;
        let id = key_id(&trusted.wallet.address().to_string(), signer, public, initial);
        let exists = store.exists(&id).await;
        if exists.map_err(|_| anyhow::anyhow!("cannot read the vault"))? {
            held.push(key.into());
        }
    }
    let gaps = ledger.unaccounted(&evaluated.state, &held);
    if gaps.is_empty() {
        ensure!(
            !cmd.adopt_chain_state,
            "this ledger accounts for the wallet's proven state; there is nothing to adopt. \
             Leave out --adopt-chain-state"
        );
        ledger.observe_accounted(&evaluated.state, &held)?;
    } else if cmd.new_ledger {
        // The answer that started this ledger was the decision; it is recorded as one.
        for gap in &gaps {
            println!("NOTE  {gap}");
        }
        println!(
            "The new ledger starts from this state; your answer is recorded with it, for {}.\n",
            held_text(&held)
        );
        ledger.adopt_state(&evaluated.state, now, true, &held)?;
    } else if cmd.adopt_chain_state {
        println!("\n{ADOPT_WARNING}\n");
        for gap in &gaps {
            println!("  - {gap}");
        }
        println!("\nYour answer is recorded for {}.", held_text(&held));
        println!("Type '{ADOPT_ANSWER}' to go on from this state, or anything else to stop.");
        confirm(ADOPT_ANSWER)?;
        ledger.adopt_state(&evaluated.state, now, false, &held)?;
    } else {
        ledger.observe_accounted(&evaluated.state, &held)?;
    }
    crash::at("sign-observed")?;
    let role = payment_role(request.terms.rescue);
    let slot = evaluated.state.slot(role.into());
    ledger.admit(&request.operation, &request.order, &slot)?;

    check_signing_time(request.terms.deadline, time, now)?;
    if let Built::Control { built, .. } = &evaluated.built
        && let Some(successor) = &built.successor
    {
        // Before anybody is asked: keys that nobody on this machine can sign with are not
        // installed.
        prove_possession(&trusted, &store, successor).await?;
    }
    print!("{}", screen(&trusted, &request.operation, &evaluated, &wallet, &request_hash, now));
    print!("{recipient_lines}");
    for warning in open_request_warnings(&ledger, &request.order) {
        println!("WARNING  {warning}");
    }
    if request.order == OwnerOrder::Lock {
        println!("Type '{LOCK_ANSWER}' to go on with the lock, or anything else to stop.");
        confirm(LOCK_ANSWER)?;
    }
    println!("Type the operation id to sign, or anything else to stop.");
    confirm(&request.operation)?;
    // The person may have taken a while.
    check_signing_time(request.terms.deadline, time, seconds(&trusted.clock)?)?;

    let (signer_role, purpose, key) = {
        let (signer_role, purpose, key, _) = trusted.signing_key(role)?;
        (signer_role, purpose, key.to_vec())
    };
    let mut signer = {
        let (_, _, _, initial) = trusted.signing_key(role)?;
        let id = key_id(&trusted.wallet.address().to_string(), signer_role, &key, initial);
        vault::load_bound(&store, &id, signer_role, &key).await.map_err(|_| {
            anyhow::anyhow!(
                "this machine's vault does not hold the wallet's current {} key",
                if request.terms.rescue { "rescue" } else { "daily" }
            )
        })?
    };
    if let Built::Control { after, .. } = &evaluated.built
        && after.authority != trusted.current
    {
        // The key that signs is at hand, and the ledger admitted this request, so no
        // earlier one of the rescue key can still execute. The new authority is on disk
        // before a signature for it exists.
        let epoch = request.terms.epoch;
        trusted.keep_candidate(&request.operation, &request_hash, epoch, &after.authority)?;
        crash::at("sign-candidate")?;
    }
    let signature =
        signer.sign_bound(signer_role, &key, purpose, evaluated.request.repr_hash().as_array())?;
    drop(signer);
    let message = wallet_self_pay::external(
        trusted.wallet.birth().profile,
        role,
        trusted.wallet.address().clone(),
        evaluated.request,
        &signature,
        (evaluated.presence == Presence::Uninit).then(|| trusted.wallet.init().clone()),
    )?;
    let message_boc = STANDARD.encode(write_boc(&message)?);
    // The signature exists in memory only.
    crash::at("sign-signed")?;
    ledger.record(SignedRecord {
        operation: request.operation.clone(),
        order: request.order.clone(),
        slot,
        deadline: request.terms.deadline,
        request_hash,
        message_boc: message_boc.clone(),
        proven_expired: false,
        adopted: false,
        relayed: false,
        before: None,
    })?;
    crash::at("sign-recorded")?;
    write_private_atomic(
        &output,
        &serde_json::to_vec_pretty(&signed_file(&request, message_boc))?,
    )?;
    crash::at("sign-written")?;
    println!("signed {}", output.display());
    println!("message_hash {}", hash_text(&message));
    Ok(())
}

/// Have each of the two new keys sign a statement that names the wallet and the whole
/// authority to be installed. The signer checks its own public key against the expected
/// one when it is loaded, and verifies every signature with that public key before it
/// returns it: a signature that comes back is a verified proof that this machine holds
/// the private key of exactly the key the migration installs. A mistyped key of either
/// role has no private key here, and stops the migration before anything is signed.
async fn prove_possession(
    trusted: &Trusted,
    store: &SecretVault,
    successor: &Authority,
) -> anyhow::Result<()> {
    let birth = trusted.wallet.birth();
    let address = trusted.wallet.address();
    for (role, name, key, initial) in [
        (
            PaymentRole::Primary,
            "daily",
            successor.primary_key.as_slice(),
            birth.primary_key.as_slice(),
        ),
        (
            PaymentRole::Rescue,
            "rescue",
            successor.rescue_key.as_slice(),
            birth.rescue_key.as_slice(),
        ),
    ] {
        let (signer_role, purpose) = signing_keys(birth.profile, role)?;
        let statement = wallet_self_pay::possession_statement(birth, address, role, successor)?;
        let id = key_id(&address.to_string(), signer_role, key, initial);
        let mut signer = vault::load_bound(store, &id, signer_role, key).await.map_err(|_| {
            anyhow::anyhow!(
                "this machine's vault has no private key for the new {name} key. A key that \
                 cannot sign is not installed; nothing was signed"
            )
        })?;
        signer.sign_bound(signer_role, key, purpose, statement.repr_hash().as_array()).map_err(
            |_| {
                anyhow::anyhow!(
                    "the new {name} key did not make a valid signature; nothing was signed"
                )
            },
        )?;
    }
    Ok(())
}

fn signed_file(request: &RequestFile, message_boc: String) -> SignedFile {
    SignedFile {
        schema: SIGNED_SCHEMA.to_owned(),
        operation: request.operation.clone(),
        order: request.order.clone(),
        terms: request.terms.clone(),
        message_boc,
    }
}

/// What the owner approves. Every value is rebuilt or proven; the only words taken from
/// the request are the operation id and the pool name, which the identity file also has.
fn screen(
    trusted: &Trusted,
    operation: &str,
    evaluated: &Evaluated,
    wallet: &ProvenAccountState,
    request_hash: &str,
    now: u64,
) -> String {
    let terms = &evaluated.terms;
    let birth = trusted.wallet.birth();
    let mut lines = vec![("operation", operation.to_owned())];
    match &evaluated.built {
        Built::Order(built) => lines.extend(describe(built, trusted.wallet.address())),
        Built::Control { built, before, after } => {
            lines.extend(describe_control(built, before, after));
        }
    }
    lines.push(("wallet", trusted.wallet.address().to_string()));
    lines.push(("network", format!("{} {}", birth.global_id, hex::encode(birth.namespace))));
    lines.push(("key", if terms.rescue { "rescue" } else { "daily" }.to_owned()));
    if terms.rescue
        && let Some(note) = policy_note(wallet, &birth.namespace)
    {
        lines.push(("NOTE", note));
    }
    lines.push(("epoch and nonce", format!("{} {}", terms.epoch, terms.nonce)));
    lines.push((
        "deadline",
        format!(
            "{} (in {} s)",
            utc(u64::from(terms.deadline)),
            u64::from(terms.deadline).saturating_sub(now)
        ),
    ));
    let evidence = wallet.evidence();
    let time = u64::from(proof_time(wallet));
    lines.push((
        "state read at",
        format!(
            "{}, {} s ago, block {}; it may have changed since",
            utc(time),
            now.saturating_sub(time),
            evidence.checkpoint.seqno
        ),
    ));
    lines.push(("wallet balance then", tos(evaluated.balance)));
    match evaluated.presence {
        Presence::Active => {}
        Presence::Uninit => {
            lines.push(("first use", "this order also activates the wallet".to_owned()));
        }
    }
    match (&evaluated.pool, &evaluated.built) {
        (Some(pool), Built::Order(built)) => {
            lines.push(("pool balance then", tos(pool.balance)));
            lines.push(("pool operator then", pool.operator.to_string()));
            if let OwnerOrder::Withdraw { amount_nanotos, .. } = &built.order {
                lines.push(("pool can pay", tos(pool.available())));
                if u128::from(*amount_nanotos) > pool.available() {
                    lines.push(("NOTE", "the pool will pay less than requested".to_owned()));
                }
            }
        }
        (None, Built::Order(built)) => {
            if built.pool.is_some() {
                lines.push(("pool state", "not proven; expected before a deployment".to_owned()));
            }
        }
        (Some(_) | None, Built::Control { .. }) => {}
    }
    lines.push(("request hash", request_hash.to_owned()));
    let mut text = String::from("\n");
    for (name, value) in lines {
        text.push_str(&format!("{name:>20}  {value}\n"));
    }
    text.push('\n');
    text
}

/// What the owner is told before a pause, a lock or a migration when the daily key has a
/// request out whose result this machine does not know. The change is not refused: an
/// emergency pause must stay possible.
/// The keys a decision at `sign` is recorded for, as the owner reads them.
fn held_text(held: &[SlotRole]) -> &'static str {
    match (held.contains(&SlotRole::Daily), held.contains(&SlotRole::Rescue)) {
        (true, true) => "the daily and the rescue key, which this vault holds",
        (true, false) => "the daily key only: this vault does not hold the rescue key",
        (false, true) => "the rescue key only: this vault does not hold the daily key",
        (false, false) => "no key: this vault holds none of this wallet",
    }
}

fn open_request_warnings(ledger: &SigningLedger, order: &OwnerOrder) -> Vec<String> {
    if !order.is_control() {
        return Vec::new();
    }
    ledger
        .open_daily()
        .into_iter()
        .map(|operation| {
            format!(
                "the daily key's request {operation} is signed and its result is not known \
                 here. This change starts a new epoch: the request can execute until then and \
                 not after, and it may become impossible to tell from this machine which of \
                 the two happened. If you can, read its result with submit first."
            )
        })
        .collect()
}

/// What the owner should know about the AUTH policy when the rescue key signs without it.
fn policy_note(wallet: &ProvenAccountState, namespace: &[u8; 32]) -> Option<String> {
    let Some(cell) = wallet.config_param(48) else {
        return Some("the network's AUTH policy is not proven; this key does not need it".into());
    };
    let tag = SliceData::load_cell(cell.clone()).and_then(|mut policy| {
        policy.get_next_byte()?;
        policy.get_next_u256()
    });
    match tag {
        Ok(tag) if tag == *namespace => None,
        Ok(tag) => Some(format!(
            "the network's AUTH tag is {}, not this wallet's; this key does not depend on it",
            hex::encode(tag)
        )),
        Err(_) => Some("the network's AUTH policy is unreadable; this key does not need it".into()),
    }
}

/// Seconds since 1970 as a UTC date and time.
fn utc(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Civil date from a day count, with years that begin in March.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum OrderResult {
    Confirmed,
    Failed,
    /// The wallet was where the order leads before the request ran.
    Already,
    /// The deadline passed and the request was never used.
    Expired,
    /// The evidence does not decide it. Run `submit` again with the same file.
    Unknown,
    /// The wallet has not used the request and its deadline has not passed. Only an
    /// observation that sends nothing answers this.
    Open,
}

#[derive(Debug, Serialize)]
struct Outcome {
    operation: String,
    /// Absent when the request was read without its signed message.
    message_hash: Option<String>,
    result: OrderResult,
    detail: String,
    request_hash: String,
    order: &'static str,
    /// Whether the proven wallet is in another epoch, or under another authority, than
    /// the request was made for. Absent when no wallet state was read.
    authority_changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_nanotos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credited_nanotos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pool_paid_nanotos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arrived_nanotos: Option<String>,
    /// "credit-only" for a payment to a wallet named by its identity: the result rests on
    /// the credit at the recipient and not on anything the recipient executed. The four
    /// fields below come with it, also when the payment failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    settlement: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sent_nanotos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_charged_nanotos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient_executed: Option<bool>,
    /// The recipient's account right after its transaction: uninit, active, frozen or
    /// nonexist.
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient_status: Option<&'static str>,
}

/// What a signed file orders, rebuilt without a look at the chain.
enum Signed {
    Order(Box<BuiltOrder>),
    Control(Box<BuiltControl>),
}

/// A signed order as this machine built it again.
struct Rebuilt {
    built: Signed,
    request: Cell,
    /// Absent when only the request file was read: there is nothing that could be sent.
    message: Option<Cell>,
    /// The message as it is sent.
    bytes: Option<Vec<u8>>,
}

/// Rebuild the complete signed message from the order and its signature, and refuse a
/// file whose message is not exactly that.
fn check_signed(trusted: &Trusted, signed: &SignedFile) -> anyhow::Result<Rebuilt> {
    ensure!(signed.schema == SIGNED_SCHEMA, "unsupported signed order format");
    let terms = signed.terms.parse()?;
    let (built, request) = rebuild(trusted, &signed.operation, &signed.order, &terms)?;
    let bytes = STANDARD.decode(&signed.message_boc).context("invalid message encoding")?;
    let root = read_single_root_boc(&bytes)?;
    let message = Message::construct_from_cell(root)?;
    let body = message.body().cloned().context("the signed message has no body")?;
    let body: SliceData = SliceData::load_cell(body.into_cell()?)?;
    ensure!(body.remaining_references() == 2, "the signed message has another layout");
    let profile = trusted.wallet.birth().profile;
    let (role, _) = signing_keys(profile, terms.role)?;
    let signature = read_byte_chain(&body.reference(1)?, role.signature_bytes())?;
    let rebuilt = wallet_self_pay::external(
        profile,
        terms.role,
        trusted.wallet.address().clone(),
        request.clone(),
        &signature,
        message.state_init().map(|_| trusted.wallet.init().clone()),
    )?;
    ensure!(
        bytes == write_boc(&rebuilt)?,
        "the signed message is not the one this order produces; nothing was sent"
    );
    Ok(Rebuilt { built, request, message: Some(rebuilt), bytes: Some(bytes) })
}

async fn submit(
    cmd: &SubmitCmd,
    clock: LocalClock,
    rpc: &ClientJsonRpc,
    pause: Duration,
) -> anyhow::Result<Outcome> {
    let mut trusted = Trusted::load(&cmd.files, clock)?;
    if let Some(expected) = &cmd.expect_request {
        ensure!(canonical_hash(expected), "--expect-request takes 64 lowercase hex digits");
    }
    let (reach, given, rebuilt) = match (&cmd.signed, &cmd.request) {
        (Some(path), None) => {
            let signed: SignedFile = read_json(path)?;
            let rebuilt = check_signed(&trusted, &signed)?;
            let reach = if cmd.no_broadcast { Reach::Observe } else { Reach::Send };
            (reach, signed, rebuilt)
        }
        (None, Some(directory)) => {
            ensure!(cmd.no_broadcast, "--request only observes; add --no-broadcast");
            let (given, rebuilt) = check_request(&trusted, directory)?;
            (Reach::ObserveUnsigned, given, rebuilt)
        }
        (Some(_), Some(_)) => bail!("give --signed or --request, not both"),
        (None, None) => bail!("give the signed file with --signed"),
    };
    let signed = &given;
    let request_hash = hash_text(&rebuilt.request);
    if let Some(expected) = &cmd.expect_request {
        // Before the ledger is read: a file put in the place of another one decides nothing
        // and leaves no trace.
        ensure!(
            request_hash == *expected,
            "the {} holds the request {request_hash}, not the expected {expected}; nothing was \
             sent",
            reach.file()
        );
    }
    let provider = trusted.online()?;
    let pin = network_pin(&trusted, &provider)?;
    let record = SignedRecord {
        operation: signed.operation.clone(),
        order: signed.order.clone(),
        slot: contracts::signing_ledger::Slot {
            authority_hash: signed.terms.authority_hash.clone(),
            epoch: signed.terms.epoch,
            role: payment_role(signed.terms.rescue).into(),
            nonce: signed.terms.nonce,
        },
        deadline: signed.terms.deadline,
        request_hash,
        message_boc: signed.message_boc.clone(),
        proven_expired: false,
        adopted: false,
        // It comes from a file. Where this ledger signed it, the record is there already.
        relayed: true,
        before: None,
    };
    let mut run = Run { reach, sent: false, authority_changed: None, amounts: None };
    let outcome = |result, detail, run: &Run| {
        let amount = |value: u128| Some(value.to_string());
        // The receipts give amounts for a confirmed order only.
        let (requested, credited, pool_paid, arrived) = match &run.amounts {
            Some(Amounts::Credited { requested, credited }) => {
                (amount(*requested), amount(*credited), None, None)
            }
            Some(Amounts::Withdrawn { requested, pool_paid, arrived }) => {
                (amount(*requested), None, amount(*pool_paid), amount(*arrived))
            }
            Some(Amounts::CreditOnly(credit)) => {
                (amount(credit.requested), amount(credit.credited), None, None)
            }
            None => (None, None, None, None),
        };
        let credit = match &run.amounts {
            Some(Amounts::CreditOnly(credit)) => Some(credit),
            Some(Amounts::Credited { .. } | Amounts::Withdrawn { .. }) | None => None,
        };
        Outcome {
            operation: signed.operation.clone(),
            message_hash: rebuilt.message.as_ref().map(hash_text),
            result,
            detail,
            request_hash: record.request_hash.clone(),
            order: order_name(&signed.order),
            authority_changed: run.authority_changed,
            requested_nanotos: requested,
            credited_nanotos: credited,
            pool_paid_nanotos: pool_paid,
            arrived_nanotos: arrived,
            settlement: credit.map(|_| "credit-only"),
            sent_nanotos: credit.and_then(|credit| amount(credit.sent)),
            storage_charged_nanotos: credit.and_then(|credit| amount(credit.storage_charged)),
            recipient_executed: credit.map(|credit| credit.executed),
            recipient_status: credit.map(|credit| credit.status),
        }
    };
    // The ledger is asked first. It refuses a file that gives a known payment another name,
    // and it knows a request that expired, whose nonce another request may have used.
    {
        let ledger = trusted.ledger(false)?;
        let stored = ledger.stored(&record.request_hash, &record.operation, &record.order)?;
        // A request that was looked at without its signature has its expiry kept apart.
        let noted = ledger.proven_expiry(&record.request_hash, &record.operation)?.is_some();
        if stored.is_some_and(|stored| stored.proven_expired) || noted {
            let detail = expired_detail(&ledger, &record);
            drop(ledger);
            if reach != Reach::ObserveUnsigned {
                // It never executed: the authority it would have installed is no candidate.
                // A run that stopped right after the proof was stored left it behind.
                trusted.drop_candidate(&record.request_hash)?;
            }
            return Ok(outcome(OrderResult::Expired, detail, &run));
        }
        // The name the owner was shown when the request was prepared here is the name it
        // is recorded and reported under.
        ledger.require_prepared_name(&record.operation, &record.request_hash)?;
    }
    let started = Instant::now();
    let limit = Duration::from_secs(cmd.wait_seconds);
    loop {
        let mut reason = "the wallet has not used the request yet".to_owned();
        match step(&mut trusted, &provider, rpc, &pin, &rebuilt, &record, &mut run).await {
            Ok(Some((result, detail))) => return Ok(outcome(result, detail, &run)),
            Ok(None) => {}
            // Before anything was sent an error means that this file must not be sent.
            Err(error) if !run.sent || crash::is(&error) => return Err(error),
            Err(error) => reason = format!("{error:#}"),
        }
        // An observation looks once and does not wait.
        if reach != Reach::Send || started.elapsed().saturating_add(pause) >= limit {
            return Ok(outcome(
                OrderResult::Unknown,
                format!("{reason}; {}", reach.advice()),
                &run,
            ));
        }
        tokio::time::sleep(pause).await;
    }
}

fn network_pin(
    trusted: &Trusted,
    provider: &ProvenGetterProvider,
) -> anyhow::Result<RelayNetworkDomainPin> {
    let (root, file) = provider
        .zerostate_hashes()
        .context("submit needs a zerostate anchor to recognize the network")?;
    let global_id = trusted.wallet.birth().global_id;
    let pin = RelayNetworkDomainPin {
        network_id: "owner-orders".to_owned(),
        global_id,
        zero_state_root_hash: format!("sha256:{root}"),
        zero_state_file_hash: format!("sha256:{file}"),
        workchain_id: 0,
    };
    bind_submission_pin(&pin, provider.zerostate_hashes(), global_id)?;
    Ok(pin)
}

/// What a signed control operation claims, in terms of the authorities this identity
/// file knows: the one it was signed for and the one it leads to.
struct Claimed {
    before: [u8; 32],
    after: Authority,
}

fn claimed(trusted: &Trusted, control: &BuiltControl, terms: &Terms) -> anyhow::Result<Claimed> {
    let before = fixed_hex(&terms.authority_hash, "authority hash")?;
    let after = match (&control.control, &control.successor) {
        (Control::Migrate(_), Some(successor)) => successor.clone(),
        (Control::Migrate(_), None) => bail!("a migration names its new authority"),
        (Control::Pause | Control::Lock, _) => {
            // The request names its authority by hash only. This file knows that authority
            // as the current one, as the one a pause of it leads to, or as a candidate.
            let known = [Some(&trusted.current), trusted.candidate.as_ref().map(|c| &c.authority)];
            let mut found = None;
            for authority in known.into_iter().flatten() {
                for policy in [Policy::Ready, Policy::RescueOnly] {
                    let authority = authority.with_policy(policy);
                    if authority.hash()? == before {
                        found = Some(authority);
                    }
                }
            }
            let authority = found.context(
                "this identity file does not know the authority this request was signed for",
            )?;
            match control.control {
                Control::Pause => authority.with_policy(Policy::RescueOnly),
                Control::Lock | Control::Migrate(_) => authority,
            }
        }
    };
    Ok(Claimed { before, after })
}

/// One look at the chain: send the message while the wallet's nonce is free, or read the
/// result once it is used. `None` means that nothing is decided yet.
async fn step(
    trusted: &mut Trusted,
    provider: &ProvenGetterProvider,
    rpc: &ClientJsonRpc,
    pin: &RelayNetworkDomainPin,
    rebuilt: &Rebuilt,
    record: &SignedRecord,
    run: &mut Run,
) -> anyhow::Result<Option<(OrderResult, String)>> {
    let address = trusted.wallet.address().clone();
    let wallet = provider.read_existing_account_with_config(&address, &[], &ReadPolicy::Live).await;
    let wallet = wallet_read(wallet, None)?;
    let installed = trusted.installed(&wallet)?;
    let state = trusted.observation(&wallet, &installed)?;
    if run.reach != Reach::Send {
        // An observation judges by this state without taking it into the ledger. A state
        // from before the newest one the ledger has seen would show a request as unused
        // that the ledger knows the wallet has moved past. Sending refuses such a state
        // where it records it; an observation refuses it here, and gives no result.
        trusted.ledger(false)?.require_not_behind(&state)?;
    }
    run.authority_changed = Some(
        state.epoch != record.slot.epoch || state.authority_hash != record.slot.authority_hash,
    );
    let terms = Terms {
        rescue: record.slot.role == PaymentRole::Rescue.into(),
        authority_hash: record.slot.authority_hash.clone(),
        epoch: record.slot.epoch,
        nonce: record.slot.nonce,
        deadline: record.deadline,
    };
    let claim = match &rebuilt.built {
        Signed::Control(control) => Some((control, claimed(trusted, control, &terms)?)),
        Signed::Order(_) => None,
    };
    match fate(record, &state) {
        Fate::Expired => {
            // Lets the ledger release the operation for a new request. A request that is
            // already recorded keeps this proof only through `observe`: its nonce may be
            // used later, and would then say that it was executed.
            let mut ledger = trusted.ledger(false)?;
            if run.reach == Reach::ObserveUnsigned {
                // Without a signature there is no signed record to keep. Only the proof
                // of the expiry is stored, under the request's hash.
                ledger.note_expired(
                    &record.operation,
                    &record.order,
                    &record.slot,
                    record.deadline,
                    &record.request_hash,
                    &state,
                )?;
                let detail = expired_detail(&ledger, record);
                drop(ledger);
                // The proof is stored, and no result was given yet.
                crash::at("submit-expiry-noted")?;
                return Ok(Some((OrderResult::Expired, detail)));
            }
            ledger.adopt(record.clone(), &state)?;
            ledger.observe(&state)?;
            trusted.keep_state(&mut ledger, &wallet, &installed)?;
            let detail = expired_detail(&ledger, record);
            drop(ledger);
            crash::at("submit-expired")?;
            // It never executed: the authority it would have installed is no candidate.
            trusted.drop_candidate(&record.request_hash)?;
            Ok(Some((OrderResult::Expired, detail)))
        }
        Fate::Used | Fate::Superseded => {
            // Before a result is given: a file with another name for it is refused from now
            // on, and so is this file when its name belongs to another payment.
            let mut ledger = trusted.ledger(false)?;
            if run.reach != Reach::ObserveUnsigned {
                ledger.adopt(record.clone(), &state)?;
                // The state after the wallet's newest request: what restores the account if it
                // is frozen later. A look without the signed file writes nothing here.
                trusted.keep_state(&mut ledger, &wallet, &installed)?;
            }
            let before = ledger
                .stored(&record.request_hash, &record.operation, &record.order)?
                .and_then(|stored| stored.before.clone());
            drop(ledger);
            run.sent = true;
            if run.reach != Reach::ObserveUnsigned {
                // The ledger holds the request as executed, and no result was given yet.
                crash::at("submit-adopted")?;
            }
            let verdict = match (&rebuilt.built, &claim) {
                (Signed::Order(built), _) => {
                    let (verdict, amounts) =
                        receipts(trusted, provider, rpc, built, &rebuilt.request, &wallet).await?;
                    run.amounts = amounts;
                    verdict
                }
                (Signed::Control(control), Some((_, claimed))) => {
                    let transaction = ProvenTransaction::find_request_rpc(
                        &wallet,
                        &rebuilt.request,
                        HISTORY_LIMIT,
                        LOOKUP_TIMEOUT,
                        rpc,
                    )
                    .await
                    .context("the transaction of the wallet is not found")?;
                    let standing = &installed.standing;
                    let after = ProvenAfter {
                        state_hash: fixed_hex(&wallet.evidence().account.state_hash, "state hash")?,
                        authority: standing.authority.hash()?,
                        retired: standing.retired,
                        epoch: standing.epoch,
                        primary_nonce: standing.primary_nonce,
                        rescue_nonce: standing.rescue_nonce,
                        seqno: standing.seqno,
                    };
                    let claim = ControlClaim {
                        control: &control.control,
                        lock_bit: trusted.wallet.birth().profile.retired_bit(),
                        authority_before: claimed.before,
                        authority_after: claimed.after.hash()?,
                        epoch: record.slot.epoch,
                    };
                    control_verdict(&claim, before.as_ref(), transaction.transaction(), &after)?
                }
                (Signed::Control(_), None) => bail!("a control operation has its claim"),
            };
            if run.reach == Reach::ObserveUnsigned {
                // A result that was read without the signed file changes neither the
                // ledger nor the identity file.
                return Ok(Some(match verdict {
                    Verdict::Confirmed(detail) => (OrderResult::Confirmed, detail),
                    Verdict::Failed(detail) => (OrderResult::Failed, detail),
                    Verdict::Already(detail) => (OrderResult::Already, detail),
                    Verdict::Unknown(detail) => (OrderResult::Unknown, detail),
                }));
            }
            // The result is known and the identity file has not heard of it.
            crash::at("submit-judged")?;
            let (result, detail) = match verdict {
                Verdict::Confirmed(detail) => {
                    if let Some((_, claimed)) = &claim {
                        // Every criterion held for the proven state: the new authority is
                        // the current one from here on.
                        trusted.install(&record.request_hash, &claimed.after)?;
                    }
                    (OrderResult::Confirmed, detail)
                }
                Verdict::Failed(detail) => {
                    // The wallet kept its authority, so this file keeps its current one.
                    trusted.drop_candidate(&record.request_hash)?;
                    (OrderResult::Failed, detail)
                }
                Verdict::Already(detail) => {
                    trusted.drop_candidate(&record.request_hash)?;
                    (OrderResult::Already, detail)
                }
                Verdict::Unknown(detail) => {
                    if let Some((_, claimed)) = &claim
                        && trusted.candidate.is_none()
                        && claimed.after != trusted.current
                    {
                        // Somebody else sent it. The authority is kept beside the current
                        // one until a proof decides.
                        let epoch = record.slot.epoch;
                        let hash = &record.request_hash;
                        trusted.keep_candidate(&record.operation, hash, epoch, &claimed.after)?;
                    }
                    (OrderResult::Unknown, detail)
                }
            };
            crash::at("submit-settled")?;
            Ok(Some((result, detail)))
        }
        Fate::Open => {
            if run.reach != Reach::Send {
                // An observation ends here: nothing is recorded as sent, and nothing is sent.
                return Ok(Some((
                    OrderResult::Open,
                    "the wallet has not used the request and its deadline has not passed; \
                     nothing was sent"
                        .to_owned(),
                )));
            }
            if run.sent {
                return Ok(None);
            }
            let now = seconds(&trusted.clock)?;
            let mut ledger = trusted.ledger(false)?;
            ledger.observe(&state)?;
            crash::at("submit-observed")?;
            trusted.keep_state(&mut ledger, &wallet, &installed)?;
            // Nothing is sent to a wallet that obeys keys this file does not know.
            trusted.settle(&ledger, &wallet, &installed.standing)?;
            match ledger.admitted(&record.request_hash, &record.operation, &record.order)? {
                Some(stored) => ensure!(
                    stored.message_boc == record.message_boc,
                    "this request was sent with another signature; send that signed file"
                ),
                None => ledger.admit(&record.operation, &record.order, &record.slot)?,
            }
            if let Some((_, claimed)) = &claim
                && claimed.after != trusted.current
            {
                // On disk before the request is recorded or sent.
                let epoch = record.slot.epoch;
                let hash = &record.request_hash;
                trusted.keep_candidate(&record.operation, hash, epoch, &claimed.after)?;
                crash::at("submit-candidate")?;
            }
            if ledger.stored(&record.request_hash, &record.operation, &record.order)?.is_none() {
                ledger.record(record.clone())?;
            }
            crash::at("submit-recorded")?;
            if claim.is_some() {
                // The result is judged against the wallet as it is proven now.
                let before = ProvenBefore {
                    state_hash: wallet.evidence().account.state_hash.clone(),
                    seqno: installed.standing.seqno,
                    retired: installed.standing.retired,
                };
                ledger.keep_before(&record.request_hash, before)?;
                crash::at("submit-before-kept")?;
            }
            drop(ledger);
            if now < u64::from(record.deadline) {
                // An error here means that nothing was sent. The endpoint's answer decides
                // nothing: the wallet's state does.
                let bytes = rebuilt.bytes.as_ref().context("there is no signed message to send")?;
                let answer = rpc.submit_exact_boc_pinned(bytes, pin).await?;
                eprintln!("{}", serde_json::to_string(&answer)?);
                crash::at("submit-sent")?;
            }
            // After the deadline the next blocks prove whether it was used.
            run.sent = true;
            Ok(None)
        }
    }
}

async fn receipts(
    trusted: &Trusted,
    provider: &ProvenGetterProvider,
    rpc: &ClientJsonRpc,
    built: &BuiltOrder,
    request: &Cell,
    wallet: &ProvenAccountState,
) -> anyhow::Result<(Verdict, Option<Amounts>)> {
    let find = async |state: &ProvenAccountState, message: &Cell, what: &str| {
        ProvenTransaction::find_inbound_rpc(state, message, HISTORY_LIMIT, LOOKUP_TIMEOUT, rpc)
            .await
            .with_context(|| format!("the transaction of {what} is not found"))
    };
    let read = async |account: &MsgAddressInt| {
        provider.read_funded_account_with_config(account, &[], &ReadPolicy::Live).await
    };
    let transaction =
        ProvenTransaction::find_request_rpc(wallet, request, HISTORY_LIMIT, LOOKUP_TIMEOUT, rpc)
            .await
            .context("the transaction of the wallet is not found")?;
    let sent = match wallet_step(built, transaction.transaction())? {
        WalletStep::Sent(cell) => cell,
        WalletStep::NotSent(reason) => return Ok((Verdict::Failed(reason), None)),
    };
    if let OwnerOrder::TransferToIdentity { .. } = &built.order {
        // The recipient may run no code at all: only its credit is asked for.
        return credit_only_receipt(provider, rpc, built, &sent).await;
    }
    let target = read(&built.destination).await?;
    let arrival = find(&target, &sent, "the target account").await?;
    let step =
        target_step(built, trusted.wallet.address(), arrival.transaction(), target.account())?;
    let payment = match step {
        TargetStep::Done(verdict) => {
            let amounts = match &verdict {
                Verdict::Confirmed(_) => credited_amounts(built, arrival.transaction())?,
                Verdict::Failed(_) | Verdict::Already(_) | Verdict::Unknown(_) => None,
            };
            return Ok((verdict, amounts));
        }
        TargetStep::Follow(payment) => payment,
    };
    let wallet = read(trusted.wallet.address()).await?;
    let end = find(&wallet, &payment, "the wallet's receipt").await?;
    let verdict = follow_step(built, arrival.transaction(), end.transaction())?;
    let amounts = match &verdict {
        Verdict::Confirmed(_) => {
            Some(withdrawn_amounts(built, arrival.transaction(), end.transaction())?)
        }
        Verdict::Failed(_) | Verdict::Already(_) | Verdict::Unknown(_) => None,
    };
    Ok((verdict, amounts))
}

/// How far one run of `submit` goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reach {
    /// Send the signed message while the request is open, and wait for its result.
    Send,
    /// Look once at the outcome of a signed file. Nothing is sent.
    Observe,
    /// Look once at the outcome of a request without its signed file. Nothing is sent,
    /// and nothing is written but the proof of an expiry.
    ObserveUnsigned,
}

impl Reach {
    /// The file this run was given, as messages name it.
    fn file(self) -> &'static str {
        match self {
            Self::Send | Self::Observe => "signed file",
            Self::ObserveUnsigned => "request file",
        }
    }

    /// What to do after a result that the evidence did not decide. Both kinds of
    /// observation say the same, so that their result lines are the same.
    fn advice(self) -> &'static str {
        match self {
            Self::Send => "run this command again with the same signed file",
            Self::Observe | Self::ObserveUnsigned => "run this command again",
        }
    }
}

/// One run of `submit`: what it may do, and what it has learned for the result line.
struct Run {
    reach: Reach,
    /// Whether the message was sent, or the wallet is past the request.
    sent: bool,
    authority_changed: Option<bool>,
    amounts: Option<Amounts>,
}

/// The name of an order in the result line, as `prepare` takes it.
fn order_name(order: &OwnerOrder) -> &'static str {
    match order {
        OwnerOrder::DeployPool { .. } => "deploy-pool",
        OwnerOrder::Deposit { .. } => "deposit",
        OwnerOrder::Withdraw { .. } => "withdraw",
        OwnerOrder::ChangeOperator { .. } => "change-operator",
        OwnerOrder::Transfer { .. } | OwnerOrder::TransferToIdentity { .. } => "transfer",
        OwnerOrder::Pause => "pause",
        OwnerOrder::Lock => "lock",
        OwnerOrder::Migrate { .. } => "migrate",
    }
}

/// Rebuild what an order turns into under its terms, from this machine's own identity
/// file. A signed file and a request file are both checked against the result.
fn rebuild(
    trusted: &Trusted,
    operation: &str,
    order: &OwnerOrder,
    terms: &RequestTerms,
) -> anyhow::Result<(Signed, Cell)> {
    if order.is_control() {
        let (built, request) = trusted.wallet.control_request(operation, order, terms)?;
        Ok((Signed::Control(Box::new(built)), request))
    } else {
        let (built, request) = trusted.wallet.request(operation, order, terms)?;
        Ok((Signed::Order(Box::new(built)), request))
    }
}

/// Read the request file of a request directory for an observation without the signed
/// order. The deadline, the nonce and the order written in the file count only after the
/// request rebuilt from them is, byte for byte, the request the file stores: a file with
/// an edited field names no request. The proofs beside the file and its checkpoint are
/// not read; the outcome is judged by a new proof.
fn check_request(trusted: &Trusted, directory: &Path) -> anyhow::Result<(SignedFile, Rebuilt)> {
    let file: RequestFile = read_json(&directory.join(REQUEST_FILE))?;
    ensure!(file.schema == REQUEST_SCHEMA, "unsupported request format");
    check_name(&file.operation, "the operation id")?;
    let terms = file.terms.parse()?;
    let (built, request) = rebuild(trusted, &file.operation, &file.order, &terms)?;
    let stored = STANDARD.decode(&file.request_boc).context("invalid request encoding")?;
    ensure!(
        stored == write_boc(&request)?,
        "the request file is not the request its terms produce; nothing was recorded"
    );
    // The same fields as a signed file has, without a message: none exists here.
    let given = SignedFile {
        schema: SIGNED_SCHEMA.to_owned(),
        operation: file.operation,
        order: file.order,
        terms: file.terms,
        message_boc: String::new(),
    };
    Ok((given, Rebuilt { built, request, message: None, bytes: None }))
}

/// What the online machine saw of the account of a wallet that is paid by its identity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecipientReport {
    Active,
    /// Uninitialized, or no account at all.
    NotActive,
}

/// The parts of a wallet's public identity file that its address follows from. The
/// sections that change during the wallet's life say nothing about the address and are
/// not read; anything else in the file is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientFile {
    schema: String,
    address: String,
    global_id: i32,
    namespace: String,
    wallet_id: u32,
    primary_key: String,
    rescue_key: String,
    #[serde(default, rename = "name")]
    _name: serde::de::IgnoredAny,
    #[serde(default, rename = "pools")]
    _pools: serde::de::IgnoredAny,
    #[serde(default, rename = "current")]
    _current: serde::de::IgnoredAny,
    #[serde(default, rename = "candidate")]
    _candidate: serde::de::IgnoredAny,
}

/// Read the birth identity of a wallet to pay from its public identity file, and refuse a
/// file whose address is not the one that identity produces.
fn read_recipient(path: &Path) -> anyhow::Result<RecipientBirth> {
    let file: RecipientFile = read_json(path)?;
    let recipient = RecipientBirth {
        version: schema_profile(&file.schema)?.state_version(),
        global_id: file.global_id,
        namespace: file.namespace,
        wallet_id: file.wallet_id,
        primary_key: file.primary_key,
        rescue_key: file.rescue_key,
    };
    let address = recipient
        .address()
        .with_context(|| format!("{path:?} is not the identity file of a wallet"))?;
    ensure!(
        address.to_string() == file.address,
        "the identity file does not give the address its birth identity produces"
    );
    Ok(recipient)
}

/// A wallet of another network has another address there, and this wallet cannot pay it.
fn require_recipient_network(order: &OwnerOrder, wallet: &OwnerWallet) -> anyhow::Result<()> {
    if let OwnerOrder::TransferToIdentity { recipient, .. } = order {
        let (ours, theirs) = (wallet.birth(), recipient.birth()?);
        ensure!(
            theirs.global_id == ours.global_id && theirs.namespace == ours.namespace,
            "the identity file belongs to another network"
        );
    }
    Ok(())
}

/// For a payment to an identity: prove the state of the recipient's account at the
/// request's block. No account and an uninitialized account are both expected for a new
/// wallet. A frozen account takes the money and keeps it out of reach, so it is refused.
async fn recipient_report(
    trusted: &Trusted,
    order: &OwnerOrder,
    planned: &BuiltOrder,
    at: &ReadPolicy,
) -> anyhow::Result<Option<RecipientReport>> {
    let amount = match order {
        OwnerOrder::TransferToIdentity { amount_nanotos, .. } => *amount_nanotos,
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Withdraw { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => return Ok(None),
    };
    let presence = trusted
        .online()?
        .read_account_presence(&planned.destination, at)
        .await
        .context("the state of the recipient's account is not proven; nothing was prepared")?;
    let state = match presence {
        ProvenPresence::Absent => return Ok(Some(RecipientReport::NotActive)),
        ProvenPresence::Present(state) => state,
    };
    match state.account().status() {
        AccountStatus::AccStateActive => {
            require_above_storage_debt(state.account(), amount)?;
            Ok(Some(RecipientReport::Active))
        }
        AccountStatus::AccStateUninit => {
            require_above_storage_debt(state.account(), amount)?;
            Ok(Some(RecipientReport::NotActive))
        }
        AccountStatus::AccStateFrozen => bail!(
            "the recipient's account is frozen: a payment would be credited to it and stay \
             out of reach. Nothing was prepared; have the recipient's owner restore the account"
        ),
        AccountStatus::AccStateNonexist => {
            bail!("the proof of the recipient's account describes no account")
        }
    }
}

/// What a payment to an account with a storage debt must exceed that debt by. The same
/// 1 TOS that a pool keeps: it leaves the account a balance after the debt and after the
/// storage fee that has accrued since the account last paid, which the proven state does
/// not state as a debt yet.
const STORAGE_DEBT_MARGIN_NANOTOS: u64 = contracts::owner_orders::POOL_RESERVE_NANOTOS;

/// Refuse a payment that the recipient's proven storage debt would consume. The storage
/// phase takes the debt right after the credit; an account that is left empty is deleted
/// in that transaction, and a deleted account has no history that could show the receipt.
fn require_above_storage_debt(recipient: &chain_block::Account, amount: u64) -> anyhow::Result<()> {
    let debt = recipient.due_payment().map_or(0, |debt| debt.as_u128());
    if debt == 0 {
        return Ok(());
    }
    let least = debt
        .checked_add(u128::from(STORAGE_DEBT_MARGIN_NANOTOS))
        .context("the recipient's storage debt is out of range")?;
    ensure!(
        u128::from(amount) >= least,
        "the recipient owes {debt} nanotos of storage; a payment of {amount} nanotos would be \
         consumed by that debt and the account could be deleted. Send at least {least} \
         nanotos. Nothing was prepared"
    );
    Ok(())
}

/// The lines about the recipient that follow the screen of a payment to an identity, and
/// the comparison with the recipient's identity file that this machine trusts.
///
/// What can be said from the request and the trusted file alone, before anything is read
/// or opened: the request names the wallet that the trusted file names, and the option
/// belongs to this kind of order.
fn require_trusted_recipient(cmd: &SignCmd, request: &RequestFile) -> anyhow::Result<()> {
    match &request.order {
        OwnerOrder::TransferToIdentity { recipient, .. } => {
            if let Some(path) = &cmd.recipient_identity {
                let named =
                    read_recipient(path).context("the trusted recipient file is not usable")?;
                ensure!(
                    named == *recipient,
                    "the request pays another wallet than the trusted recipient file names"
                );
            }
        }
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Withdraw { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => ensure!(
            cmd.recipient_identity.is_none(),
            "--recipient-identity belongs to a transfer made with --to-identity; this request \
             is not one. Nothing was signed"
        ),
    }
    Ok(())
}

/// The address on the screen was computed from the identity in the request. That proves
/// that the address belongs to that identity, not that the identity is the one the owner
/// means: somebody may have put another wallet's whole identity into the request. Only a
/// reference from elsewhere tells, and the trusted file is such a reference.
fn recipient_lines(
    cmd: &SignCmd,
    request: &RequestFile,
    evaluated: &Evaluated,
) -> anyhow::Result<String> {
    let (recipient, built) = match (&request.order, &evaluated.built) {
        (OwnerOrder::TransferToIdentity { recipient, .. }, Built::Order(built)) => {
            (recipient, built)
        }
        (
            OwnerOrder::TransferToIdentity { .. }
            | OwnerOrder::DeployPool { .. }
            | OwnerOrder::Deposit { .. }
            | OwnerOrder::Withdraw { .. }
            | OwnerOrder::ChangeOperator { .. }
            | OwnerOrder::Transfer { .. }
            | OwnerOrder::Pause
            | OwnerOrder::Lock
            | OwnerOrder::Migrate { .. },
            Built::Order(_) | Built::Control { .. },
        ) => {
            ensure!(
                cmd.recipient_identity.is_none(),
                "--recipient-identity belongs to a transfer made with --to-identity; this \
                 request is not one. Nothing was signed"
            );
            ensure!(
                request.recipient_reported.is_none(),
                "the request reports the state of a recipient, but it is not a payment to an \
                 identity; nothing was signed"
            );
            return Ok(String::new());
        }
    };
    let report = request.recipient_reported.context(
        "the request does not say what the online machine saw of the recipient; prepare it again",
    )?;
    let mut lines = vec![(
        "recipient state",
        match report {
            RecipientReport::NotActive => {
                "the online machine reports the recipient as not active yet (not verified on \
                 this machine)"
                    .to_owned()
            }
            RecipientReport::Active => "the online machine reports the recipient as active (not \
                                        verified on this machine)"
                .to_owned(),
        },
    )];
    match &cmd.recipient_identity {
        Some(path) => {
            let named = read_recipient(path).context("the trusted recipient file is not usable")?;
            ensure!(
                named == *recipient && named.address()? == built.destination,
                "the request pays another wallet than the trusted recipient file names"
            );
            lines.push((
                "recipient check",
                format!(
                    "recipient matches the trusted file {}",
                    plain(&path.display().to_string())
                ),
            ));
        }
        None => lines.push((
            "WARNING",
            "no trusted recipient file was given: compare the address with a reference you \
             obtained yourself"
                .to_owned(),
        )),
    }
    let mut text = String::new();
    for (name, value) in lines {
        text.push_str(&format!("{name:>20}  {value}\n"));
    }
    text.push('\n');
    Ok(text)
}

/// The result of a payment to a wallet named by its identity: the recipient's transaction
/// that took in the very message the wallet sent, and what that transaction credited.
async fn credit_only_receipt(
    provider: &ProvenGetterProvider,
    rpc: &ClientJsonRpc,
    built: &BuiltOrder,
    sent: &Cell,
) -> anyhow::Result<(Verdict, Option<Amounts>)> {
    let recipient =
        match provider.read_account_presence(&built.destination, &ReadPolicy::Live).await? {
            ProvenPresence::Present(state) => state,
            // An account that was deleted has no history to start from.
            ProvenPresence::Absent => bail!(
                "the recipient has no account now, so the transaction that received the \
                 payment cannot be found"
            ),
        };
    let arrival =
        ProvenTransaction::find_inbound_rpc(&recipient, sent, HISTORY_LIMIT, LOOKUP_TIMEOUT, rpc)
            .await
            .context("the transaction of the recipient is not found")?;
    let (verdict, amounts) = credit_only_step(built, sent, arrival.transaction())?;
    Ok((verdict, Some(Amounts::CreditOnly(amounts))))
}

#[path = "wallet_owner_daily_key.rs"]
mod daily_key;

#[cfg(all(test, feature = "owner-order-tests"))]
#[path = "wallet_owner_cmd_tests.rs"]
mod tests;
