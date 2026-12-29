// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The orders a pool owner's Quantum self-pay wallet may sign.
//!
//! An order names what the owner wants in a few checked fields. [`OwnerWallet::request`]
//! builds the complete signing request from those fields and from facts the caller holds
//! itself: the enrolled identity and the fixed pool code. Nothing is ever taken over
//! from a request made on another machine; such a request is only compared with the rebuilt
//! one, byte for byte.
//!
//! Three orders act on the wallet itself and send nothing: a pause, a lock and a
//! migration to new keys. The wallet contract takes them from the rescue key only.

use crate::nominator::{self, NOMINATOR_POOL_WORKCHAIN, NominatorWrapperImpl, opcodes};
use crate::wallet_self_pay::{
    self, Authority, Birth, Control, PaymentRole, Policy, Profile, key_fingerprint,
};
use anyhow::{Context, bail, ensure};
use chain_block::{
    Account, AccountStatus, Cell, CurrencyCollection, Deserializable, InternalMessageHeader,
    Message, MsgAddressInt, OutAction, OutActions, Serializable, SliceData, StateInit, write_boc,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The wallet pays the fees separately and skips a transfer that fails. Its contract
/// refuses every action without the second flag.
pub const WALLET_SEND_MODE: u8 = 3;
/// What the pool contract always keeps back from a withdrawal.
pub const POOL_RESERVE_NANOTOS: u64 = 1_000_000_000;
/// Values attached to an order that only pays for its execution. The rest of the value
/// returns with a withdrawal and stays in the pool otherwise.
pub const DEFAULT_WITHDRAW_ATTACH: u64 = 500_000_000;
pub const DEFAULT_CHANGE_ATTACH: u64 = 200_000_000;
const MIN_ATTACH: u64 = 100_000_000;
/// More than this is a typing error, not a fee.
const MAX_ATTACH: u64 = 10_000_000_000;

/// The longest validity the wallet contract accepts.
pub const MAX_VALIDITY_SECONDS: u32 = 3_600;
pub const MIN_VALIDITY_SECONDS: u32 = 600;
pub const DEFAULT_VALIDITY_SECONDS: u32 = 1_800;
/// Less than this leaves no time to carry the signature to the online machine.
pub const MIN_REMAINING_SECONDS: u32 = 300;
/// How far a proven block may be ahead of the local clock.
pub const MAX_CLOCK_SKEW_SECONDS: u32 = 60;

/// One order. Accounts are written as `workchain:64 lowercase hex digits`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerOrder {
    DeployPool {
        pool: String,
        amount_nanotos: u64,
    },
    Deposit {
        pool: String,
        amount_nanotos: u64,
    },
    Withdraw {
        pool: String,
        amount_nanotos: u64,
        attach_nanotos: u64,
    },
    ChangeOperator {
        pool: String,
        new_operator: String,
        attach_nanotos: u64,
    },
    Transfer {
        recipient: String,
        amount_nanotos: u64,
    },
    /// Pay a wallet that is named by its birth identity instead of a typed address. The
    /// address is computed from the identity wherever the order is rebuilt, and the
    /// payment does not come back.
    TransferToIdentity {
        recipient: RecipientBirth,
        amount_nanotos: u64,
    },
    /// Switch the daily key off and keep both keys. A later migration switches a daily
    /// key on again.
    Pause,
    /// Disable the daily algorithm of this wallet for good.
    Lock,
    /// Replace both keys at the same address. The keys are in lowercase hex.
    Migrate {
        primary_key: String,
        rescue_key: String,
        policy: u8,
    },
}

impl OwnerOrder {
    pub fn title(&self) -> &'static str {
        match self {
            Self::DeployPool { .. } => "deploy a pool with its first deposit",
            Self::Deposit { .. } => "deposit into the pool",
            Self::Withdraw { .. } => "withdraw from the pool",
            Self::ChangeOperator { .. } => "change the pool's operator",
            Self::Transfer { recipient, .. } if recipient.starts_with("-1:") => {
                "transfer to the masterchain (workchain -1)"
            }
            Self::Transfer { .. } => "transfer in workchain 0",
            Self::TransferToIdentity { .. } => {
                "transfer to a wallet named by its birth identity (workchain 0)"
            }
            Self::Pause => "pause the daily key",
            Self::Lock => "LOCK the daily algorithm of this wallet, for good",
            Self::Migrate { .. } => "replace both keys of this wallet (migration)",
        }
    }

    pub fn pool(&self) -> Option<&str> {
        match self {
            Self::DeployPool { pool, .. }
            | Self::Deposit { pool, .. }
            | Self::Withdraw { pool, .. }
            | Self::ChangeOperator { pool, .. } => Some(pool),
            Self::Transfer { .. }
            | Self::TransferToIdentity { .. }
            | Self::Pause
            | Self::Lock
            | Self::Migrate { .. } => None,
        }
    }

    /// Whether the pool must already exist, and so must be proven before signing.
    pub fn needs_deployed_pool(&self) -> bool {
        match self {
            Self::DeployPool { .. }
            | Self::Transfer { .. }
            | Self::TransferToIdentity { .. }
            | Self::Pause
            | Self::Lock
            | Self::Migrate { .. } => false,
            Self::Deposit { .. } | Self::Withdraw { .. } | Self::ChangeOperator { .. } => true,
        }
    }

    /// Whether the order acts on the wallet itself instead of sending a message.
    pub fn is_control(&self) -> bool {
        match self {
            Self::Pause | Self::Lock | Self::Migrate { .. } => true,
            Self::DeployPool { .. }
            | Self::Deposit { .. }
            | Self::Withdraw { .. }
            | Self::ChangeOperator { .. }
            | Self::Transfer { .. }
            | Self::TransferToIdentity { .. } => false,
        }
    }
}

/// A pool of this owner. Its address follows from the fixed code, this wallet as the
/// initial owner, and the initial operator; it never changes afterwards.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolRecord {
    pub name: String,
    pub initial_operator: String,
}

/// Names that are shown to the owner or typed by him. The alphabet leaves no room for
/// terminal control characters, look-alikes or line breaks.
pub fn check_name(name: &str, what: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "{what} must have 1 to 64 letters, digits, '.', '_' or '-'"
    );
    Ok(())
}

/// An account in its one canonical spelling, on the expected workchain and not zero.
pub fn parse_account(text: &str, workchain: i32, what: &str) -> anyhow::Result<MsgAddressInt> {
    let (prefix, digits) = text
        .split_once(':')
        .with_context(|| format!("{what} must be written as {workchain}:<64 hex digits>"))?;
    ensure!(
        prefix == workchain.to_string()
            && digits.len() == 64
            && digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{what} must be written as {workchain}:<64 lowercase hex digits>"
    );
    let mut id = [0; 32];
    hex::decode_to_slice(digits, &mut id)?;
    ensure!(id != [0; 32], "{what} is the zero account");
    MsgAddressInt::with_params(workchain, id)
}

/// The query id of every body this operation sends.
pub fn query_id(operation: &str) -> u64 {
    let digest: [u8; 32] = Sha256::digest(operation.as_bytes()).into();
    digest.iter().take(8).fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

/// What the owner's machine knows without asking anybody.
pub struct OwnerWallet {
    birth: Birth,
    init: StateInit,
    address: MsgAddressInt,
    pools: Vec<PoolRecord>,
}

/// The wallet state a request is signed for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestTerms {
    pub role: PaymentRole,
    pub authority_hash: [u8; 32],
    pub epoch: u64,
    pub nonce: u64,
    pub deadline: u32,
}

/// Everything an order turned into. The display and the receipts read this, never a
/// request made elsewhere.
pub struct BuiltOrder {
    pub order: OwnerOrder,
    /// The wallet's one outgoing message.
    pub payment: Message,
    pub destination: MsgAddressInt,
    pub value: u64,
    pub pool: Option<BuiltPool>,
}

pub struct BuiltPool {
    pub name: String,
    pub address: MsgAddressInt,
    pub initial_operator: MsgAddressInt,
}

/// The fields of a wallet that a control operation reads or changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletStanding {
    pub authority: Authority,
    /// The disabled algorithms, one bit each.
    pub retired: u16,
    pub epoch: u64,
    pub primary_nonce: u64,
    pub rescue_nonce: u64,
    pub seqno: u32,
}

/// A control operation as it was rebuilt from its order.
#[derive(Clone, Debug)]
pub struct BuiltControl {
    pub order: OwnerOrder,
    pub control: Control,
    /// The authority a migration installs.
    pub successor: Option<Authority>,
}

/// What a control operation starts from: the wallet as the sending machine proved it in
/// the request's epoch. The result of the operation cannot be read without it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenBefore {
    /// Hash of the whole account as it was proven, in lowercase hex.
    pub state_hash: String,
    pub seqno: u32,
    /// The disabled algorithms. They change only together with the epoch.
    pub retired: u16,
}

/// A refusal that is not an error of the order: the wallet is where the order leads.
pub const ALREADY: &str = "already in that state";

impl OwnerWallet {
    pub fn new(birth: Birth, pools: Vec<PoolRecord>) -> anyhow::Result<Self> {
        let init = birth.build()?;
        let address = wallet_self_pay::address(&init)?;
        for (index, pool) in pools.iter().enumerate() {
            check_name(&pool.name, "the pool name")?;
            ensure!(
                pools.iter().take(index).all(|other| other.name != pool.name),
                "the identity file names the pool {} twice",
                pool.name
            );
            parse_account(&pool.initial_operator, -1, "the initial operator")?;
        }
        Ok(Self { birth, init, address, pools })
    }

    pub fn birth(&self) -> &Birth {
        &self.birth
    }

    pub fn init(&self) -> &StateInit {
        &self.init
    }

    pub fn address(&self) -> &MsgAddressInt {
        &self.address
    }

    pub fn pools(&self) -> &[PoolRecord] {
        &self.pools
    }

    /// The address of a pool of the identity file: it follows from the pool code, this
    /// wallet's address and the pool's initial operator.
    pub fn pool_address(&self, name: &str) -> anyhow::Result<MsgAddressInt> {
        Ok(self.pool(name)?.0.address)
    }

    fn pool(&self, name: &str) -> anyhow::Result<(BuiltPool, StateInit)> {
        let record = self
            .pools
            .iter()
            .find(|pool| pool.name == name)
            .with_context(|| format!("the identity file has no pool named {name:?}"))?;
        let initial_operator = parse_account(&record.initial_operator, -1, "the initial operator")?;
        let init = NominatorWrapperImpl::build_state_init(&self.address, &initial_operator)?;
        let address = NominatorWrapperImpl::calculate_address(
            NOMINATOR_POOL_WORKCHAIN,
            &self.address,
            &initial_operator,
        )?;
        Ok((BuiltPool { name: record.name.clone(), address, initial_operator }, init))
    }

    /// Rebuild a control operation and its complete signing request. Nothing here reads
    /// the wallet's state: the request names the authority it is for by its hash.
    pub fn control_request(
        &self,
        operation: &str,
        order: &OwnerOrder,
        terms: &RequestTerms,
    ) -> anyhow::Result<(BuiltControl, Cell)> {
        check_name(operation, "the operation id")?;
        ensure!(
            terms.role == PaymentRole::Rescue,
            "the wallet takes a pause, a lock or a migration from the rescue key only"
        );
        let (control, successor) = match order {
            OwnerOrder::Pause => (Control::Pause, None),
            OwnerOrder::Lock => (Control::Lock, None),
            OwnerOrder::Migrate { primary_key, rescue_key, policy } => {
                let successor = self.authority(primary_key, rescue_key, *policy)?;
                (Control::Migrate(successor.cell()?), Some(successor))
            }
            OwnerOrder::DeployPool { .. }
            | OwnerOrder::Deposit { .. }
            | OwnerOrder::Withdraw { .. }
            | OwnerOrder::ChangeOperator { .. }
            | OwnerOrder::Transfer { .. }
            | OwnerOrder::TransferToIdentity { .. } => anyhow::bail!("this order sends a message"),
        };
        let request = wallet_self_pay::control(
            &self.birth,
            terms.role,
            &self.address,
            &terms.authority_hash,
            terms.epoch,
            terms.nonce,
            terms.deadline,
            &control,
        )?;
        Ok((BuiltControl { order: order.clone(), control, successor }, request))
    }

    /// An authority of this wallet's version and network from its written form. Each key
    /// has one spelling, and neither is empty.
    pub fn authority(
        &self,
        primary_key: &str,
        rescue_key: &str,
        policy: u8,
    ) -> anyhow::Result<Authority> {
        let lowercase =
            |text: &str| text.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
        ensure!(
            lowercase(primary_key) && lowercase(rescue_key),
            "the new keys must be written in lowercase hex"
        );
        let mut rescue = [0; 32];
        hex::decode_to_slice(rescue_key, &mut rescue)
            .context("the new rescue key must be 32 bytes in hex")?;
        ensure!(
            rescue != [0; 32],
            "the new rescue key is all zero. Nobody can sign for it: the wallet would have no \
             rescue key, for good"
        );
        let successor = Authority {
            profile: self.birth.profile,
            global_id: self.birth.global_id,
            namespace: self.birth.namespace,
            primary_key: hex::decode(primary_key).context("the new daily key is not hex")?,
            rescue_key: rescue,
            policy: Policy::from_number(policy)?,
        };
        successor.cell().context("the new authority is not valid")?;
        Ok(successor)
    }

    /// Rebuild a control operation for the wallet as it was proven, and say what the wallet
    /// must look like right after it. An order that would change nothing, or that the
    /// contract is known to refuse, is not signed: it would only use up the epoch.
    pub fn control(
        &self,
        operation: &str,
        order: &OwnerOrder,
        terms: &RequestTerms,
        before: &WalletStanding,
    ) -> anyhow::Result<(BuiltControl, Cell, WalletStanding)> {
        let (built, request) = self.control_request(operation, order, terms)?;
        ensure!(
            terms.authority_hash == before.authority.hash()?
                && terms.epoch == before.epoch
                && terms.nonce == before.rescue_nonce,
            "the request is not for the wallet state its proof shows"
        );
        let locked = before.retired & self.birth.profile.retired_bit() != 0;
        let mut after = WalletStanding {
            epoch: before.epoch.checked_add(1).context("the wallet's epoch is exhausted")?,
            primary_nonce: 0,
            rescue_nonce: 0,
            ..before.clone()
        };
        match &built.control {
            Control::Pause => {
                ensure!(
                    before.authority.policy == Policy::Ready,
                    "the daily key of this wallet is paused: {ALREADY}"
                );
                after.authority = before.authority.with_policy(Policy::RescueOnly);
                after.seqno =
                    before.seqno.checked_add(1).context("the wallet's counter is exhausted")?;
            }
            Control::Lock => {
                ensure!(!locked, "the daily algorithm of this wallet is locked: {ALREADY}");
                after.retired |= self.birth.profile.retired_bit();
            }
            Control::Migrate(_) => {
                let successor =
                    built.successor.clone().context("a migration names its new authority")?;
                ensure!(
                    successor != before.authority,
                    "the wallet has exactly these keys and this policy: {ALREADY}"
                );
                ensure!(
                    successor.policy == Policy::RescueOnly || !locked,
                    "the daily algorithm of this wallet is locked for good. A migration to \
                     policy 1 would fail and change nothing; only policy 2 can be installed"
                );
                after.authority = successor;
                after.seqno = 0;
            }
        }
        Ok((built, request, after))
    }

    /// Build the wallet's one message for `order`.
    pub fn build(&self, operation: &str, order: &OwnerOrder) -> anyhow::Result<BuiltOrder> {
        check_name(operation, "the operation id")?;
        let query = query_id(operation);
        match order {
            OwnerOrder::Pause | OwnerOrder::Lock | OwnerOrder::Migrate { .. } => {
                anyhow::bail!("a control operation sends no message")
            }
            OwnerOrder::DeployPool { pool, amount_nanotos } => {
                let (pool, init) = self.pool(pool)?;
                require_amount(*amount_nanotos)?;
                // The contract keeps 1 TOS for good, so less than that never comes back.
                ensure!(
                    *amount_nanotos > POOL_RESERVE_NANOTOS,
                    "the first deposit must exceed the pool's reserve of 1 TOS"
                );
                let mut built =
                    self.message(order, pool.address.clone(), *amount_nanotos, None, false)?;
                built.payment.set_state_init(init);
                built.pool = Some(pool);
                Ok(built)
            }
            OwnerOrder::Deposit { pool, amount_nanotos } => {
                let (pool, _) = self.pool(pool)?;
                require_amount(*amount_nanotos)?;
                self.pool_message(order, pool, *amount_nanotos, None)
            }
            OwnerOrder::Withdraw { pool, amount_nanotos, attach_nanotos } => {
                let (pool, _) = self.pool(pool)?;
                require_amount(*amount_nanotos)?;
                require_attach(*attach_nanotos)?;
                let body = nominator::withdraw(query, *amount_nanotos)?;
                self.pool_message(order, pool, *attach_nanotos, Some(body))
            }
            OwnerOrder::ChangeOperator { pool, new_operator, attach_nanotos } => {
                let (pool, _) = self.pool(pool)?;
                require_attach(*attach_nanotos)?;
                let operator = parse_account(new_operator, -1, "the new operator")?;
                ensure!(operator != pool.address, "the pool cannot be its own operator");
                let body = nominator::change_validator(query, &operator)?;
                self.pool_message(order, pool, *attach_nanotos, Some(body))
            }
            OwnerOrder::Transfer { recipient, amount_nanotos } => {
                require_amount(*amount_nanotos)?;
                let recipient = parse_recipient(recipient)?;
                ensure!(recipient != self.address, "the wallet cannot pay itself");
                self.message(order, recipient, *amount_nanotos, None, true)
            }
            OwnerOrder::TransferToIdentity { recipient, amount_nanotos } => {
                require_amount(*amount_nanotos)?;
                let birth = recipient.birth()?;
                ensure!(
                    birth.global_id == self.birth.global_id
                        && birth.namespace == self.birth.namespace,
                    "the recipient's birth identity belongs to another network"
                );
                // Never a typed address: the one this identity produces, computed here.
                let recipient = wallet_self_pay::address(&birth.build()?)?;
                ensure!(recipient != self.address, "the wallet cannot pay itself");
                // The wallet may have no code yet, so nothing could send the value back.
                self.message(order, recipient, *amount_nanotos, None, false)
            }
        }
    }

    fn pool_message(
        &self,
        order: &OwnerOrder,
        pool: BuiltPool,
        value: u64,
        body: Option<Cell>,
    ) -> anyhow::Result<BuiltOrder> {
        let mut built = self.message(order, pool.address.clone(), value, body, true)?;
        built.pool = Some(pool);
        Ok(built)
    }

    fn message(
        &self,
        order: &OwnerOrder,
        destination: MsgAddressInt,
        value: u64,
        body: Option<Cell>,
        bounce: bool,
    ) -> anyhow::Result<BuiltOrder> {
        let mut payment =
            Message::with_int_header(InternalMessageHeader::with_addresses_and_bounce(
                self.address.clone(),
                destination.clone(),
                CurrencyCollection::with_coins(value),
                bounce,
            ));
        if let Some(body) = body {
            payment.set_body(SliceData::load_cell(body)?);
        }
        Ok(BuiltOrder { order: order.clone(), payment, destination, value, pool: None })
    }

    /// Rebuild the complete signing request. The signature is only ever made over the
    /// hash of the cell returned here.
    pub fn request(
        &self,
        operation: &str,
        order: &OwnerOrder,
        terms: &RequestTerms,
    ) -> anyhow::Result<(BuiltOrder, Cell)> {
        let built = self.build(operation, order)?;
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(WALLET_SEND_MODE, built.payment.clone()));
        let request = wallet_self_pay::execute(
            &self.birth,
            terms.role,
            &self.address,
            &terms.authority_hash,
            terms.epoch,
            terms.nonce,
            terms.deadline,
            actions.write_to_new_cell()?.into_cell()?,
        )?;
        Ok((built, request))
    }
}

/// The comparison that decides whether a received request is signed: its bytes must be
/// the ones the rebuilt request encodes to. A changed field, one more action, another
/// flag or a trailing byte all end here.
pub fn require_same_request(received: &[u8], rebuilt: &Cell) -> anyhow::Result<()> {
    ensure!(
        received == write_boc(rebuilt)?.as_slice(),
        "the request is not the one this order produces; nothing was signed"
    );
    Ok(())
}

fn require_amount(amount: u64) -> anyhow::Result<()> {
    ensure!(amount > 0, "the amount must be greater than zero");
    Ok(())
}

fn require_attach(value: u64) -> anyhow::Result<()> {
    ensure!(
        (MIN_ATTACH..=MAX_ATTACH).contains(&value),
        "the attached value must be between {MIN_ATTACH} and {MAX_ATTACH} nanotos"
    );
    Ok(())
}

/// What a pool's proven account says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolState {
    pub operator: MsgAddressInt,
    pub balance: u128,
}

impl PoolState {
    /// The most a withdrawal can pay now; storage fees until then lower it a little.
    pub fn available(&self) -> u128 {
        self.balance.saturating_sub(u128::from(POOL_RESERVE_NANOTOS))
    }
}

/// Read a pool's account, and refuse one that is not an active pool with the fixed code
/// and this owner.
pub fn pool_state(
    account: &Account,
    pool: &MsgAddressInt,
    owner: &MsgAddressInt,
) -> anyhow::Result<PoolState> {
    ensure!(account.get_addr() == Some(pool), "the proven account is not this pool");
    ensure!(account.status() == AccountStatus::AccStateActive, "the pool is not active");
    let expected = NominatorWrapperImpl::build_state_init(owner, owner)?;
    ensure!(
        account.get_code_hash() == expected.code.map(|code| code.repr_hash()),
        "the account does not run the fixed pool code"
    );
    let mut data = SliceData::load_cell(account.get_data().context("the pool has no data")?)?;
    let stored_owner = MsgAddressInt::construct_from(&mut data)?;
    let operator = MsgAddressInt::construct_from(&mut data)?;
    ensure!(data.is_empty_cell(), "unexpected pool data");
    ensure!(stored_owner == *owner, "the pool belongs to another owner");
    let balance = account.get_balance().context("the pool has no balance")?.coins.as_u128();
    Ok(PoolState { operator, balance })
}

/// Checks of an order against the pool as it was proven.
pub fn check_against_pool(order: &OwnerOrder, pool: &PoolState) -> anyhow::Result<()> {
    match order {
        OwnerOrder::Withdraw { .. } => ensure!(
            pool.available() > 0,
            "the pool holds {} nanotos, nothing above its reserve of 1 TOS",
            pool.balance
        ),
        OwnerOrder::ChangeOperator { new_operator, .. } => ensure!(
            pool.operator.to_string() != *new_operator,
            "the pool already has this operator"
        ),
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::TransferToIdentity { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => {}
    }
    Ok(())
}

pub fn tos(nanotos: u128) -> String {
    let (whole, part) = (nanotos / 1_000_000_000, nanotos % 1_000_000_000);
    format!("{whole}.{part:09} TOS ({nanotos} nanotos)")
}

/// Everything about the order that the owner approves, from the rebuilt message only.
pub fn describe(built: &BuiltOrder, wallet: &MsgAddressInt) -> Vec<(&'static str, String)> {
    let mut lines = vec![("order", built.order.title().to_owned())];
    let bounce = built.payment.int_header().is_some_and(|header| header.bounce);
    if let Some(pool) = &built.pool {
        lines.push(("pool", format!("{} {}", pool.name, pool.address)));
    }
    match &built.order {
        OwnerOrder::DeployPool { .. } => {
            lines.push(("initial owner", format!("{wallet} (this wallet)")));
            if let Some(pool) = &built.pool {
                lines.push(("initial operator", pool.initial_operator.to_string()));
            }
        }
        OwnerOrder::Deposit { .. } => {}
        OwnerOrder::Withdraw { amount_nanotos, .. } => {
            lines.push(("requested amount", tos(u128::from(*amount_nanotos))));
            lines.push(("paid to", format!("{wallet} (this wallet)")));
        }
        OwnerOrder::ChangeOperator { new_operator, .. } => {
            lines.push(("new operator", new_operator.clone()));
        }
        OwnerOrder::Transfer { .. } => lines.push(("recipient", built.destination.to_string())),
        OwnerOrder::TransferToIdentity { recipient, .. } => {
            lines.push(("recipient", built.destination.to_string()));
            describe_recipient(&mut lines, recipient);
        }
        OwnerOrder::Pause | OwnerOrder::Lock | OwnerOrder::Migrate { .. } => {}
    }
    lines.push((
        "wallet sends",
        format!(
            "{} to {}, mode {WALLET_SEND_MODE}, {}",
            tos(u128::from(built.value)),
            built.destination,
            if bounce { "bounceable" } else { "not bounceable" }
        ),
    ));
    if let Some(operation) = pool_operation(&built.order) {
        lines.push(("pool operation", format!("{operation:#x}")));
    }
    lines
}

fn pool_operation(order: &OwnerOrder) -> Option<u32> {
    match order {
        OwnerOrder::Withdraw { .. } => Some(opcodes::WITHDRAW),
        OwnerOrder::ChangeOperator { .. } => Some(opcodes::CHANGE_VALIDATOR_ADDRESS),
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::TransferToIdentity { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => None,
    }
}

fn describe_authority(lines: &mut Vec<(&'static str, String)>, authority: &Authority) {
    lines.push(("daily key (SHA-256)", key_fingerprint(&authority.primary_key)));
    lines.push(("rescue key", hex::encode(authority.rescue_key)));
    lines.push((
        "policy",
        match authority.policy {
            Policy::Ready => "1: the daily key signs payments".to_owned(),
            Policy::RescueOnly => "2: only the rescue key signs".to_owned(),
        },
    ));
}

/// Everything about a control operation that the owner approves: the wallet as it was
/// proven, and as it will be if the operation does what it says.
pub fn describe_control(
    built: &BuiltControl,
    before: &WalletStanding,
    after: &WalletStanding,
) -> Vec<(&'static str, String)> {
    let mut lines = vec![("order", built.order.title().to_owned())];
    lines.push(("NOW", "the wallet as it was proven".to_owned()));
    describe_authority(&mut lines, &before.authority);
    lines.push(("disabled algorithms", format!("{:#06x}", before.retired)));
    lines.push(("AFTERWARDS", "if the wallet executes this request".to_owned()));
    describe_authority(&mut lines, &after.authority);
    lines.push(("disabled algorithms", format!("{:#06x}", after.retired)));
    match &built.control {
        Control::Pause => lines.push((
            "NOTE",
            "the daily key stops working. Only a migration switches a daily key on again"
                .to_owned(),
        )),
        Control::Lock => lines.push((
            "WARNING",
            "this cannot be undone. No daily key of this algorithm will ever work in this \
             wallet again, also not after a migration. The rescue key remains"
                .to_owned(),
        )),
        Control::Migrate(_) => lines.push((
            "WARNING",
            "from then on only the new keys work. A wrong new rescue key is the loss of \
             rescue for good"
                .to_owned(),
        )),
    }
    lines
}

/// The deadline and clock rules of the signing machine.
pub fn check_signing_time(deadline: u32, proof_time: u32, now: u64) -> anyhow::Result<()> {
    ensure!(
        u64::from(proof_time) <= now.saturating_add(u64::from(MAX_CLOCK_SKEW_SECONDS)),
        "the proof is newer than this machine's clock; set the clock"
    );
    ensure!(
        deadline.checked_sub(proof_time).is_some_and(|validity| validity <= MAX_VALIDITY_SECONDS),
        "the deadline is more than {MAX_VALIDITY_SECONDS} s after the proven state"
    );
    let remaining = u64::from(deadline).saturating_sub(now);
    ensure!(
        remaining >= u64::from(MIN_REMAINING_SECONDS),
        "less than {MIN_REMAINING_SECONDS} s are left before the deadline; prepare a new request"
    );
    ensure!(
        remaining <= u64::from(MAX_VALIDITY_SECONDS),
        "the deadline is more than {MAX_VALIDITY_SECONDS} s away; check this machine's clock"
    );
    Ok(())
}

/// The deadline of a new request, counted from the proven state and not from a clock.
pub fn new_deadline(proof_time: u32, validity: u32) -> anyhow::Result<u32> {
    ensure!(
        (MIN_VALIDITY_SECONDS..=MAX_VALIDITY_SECONDS).contains(&validity),
        "the validity must be between {MIN_VALIDITY_SECONDS} and {MAX_VALIDITY_SECONDS} s"
    );
    proof_time.checked_add(validity).context("the deadline overflows")
}

/// The birth identity of a wallet that is paid: everything its address follows from, and
/// nothing else. The keys are the ones the wallet was created with; the keys it obeys now
/// may be others. Each value has one spelling, so that one recipient makes one order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientBirth {
    /// The wallet version, which fixes the code and the daily algorithm: 1, 2 or 3.
    pub version: u8,
    pub global_id: i32,
    /// 32 bytes in lowercase hex.
    pub namespace: String,
    pub wallet_id: u32,
    /// The first daily key, in lowercase hex.
    pub primary_key: String,
    /// The first rescue key, 32 bytes in lowercase hex.
    pub rescue_key: String,
}

impl RecipientBirth {
    pub fn of(birth: &Birth) -> Self {
        Self {
            version: birth.profile.state_version(),
            global_id: birth.global_id,
            namespace: hex::encode(birth.namespace),
            wallet_id: birth.wallet_id,
            primary_key: hex::encode(&birth.primary_key),
            rescue_key: hex::encode(birth.rescue_key),
        }
    }

    /// The identity in the form the wallet code is built from. Sizes are checked before
    /// anything is decoded.
    pub fn birth(&self) -> anyhow::Result<Birth> {
        let profile = [Profile::MlDsa44, Profile::MlDsa87, Profile::MlDsa65]
            .into_iter()
            .find(|profile| profile.state_version() == self.version)
            .context("the recipient's wallet version is not 1, 2 or 3")?;
        let lowercase =
            |text: &str| text.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
        let key_digits = profile
            .primary_key_bytes()
            .checked_mul(2)
            .context("the size of the recipient's daily key overflows")?;
        ensure!(
            self.namespace.len() == 64
                && self.rescue_key.len() == 64
                && self.primary_key.len() == key_digits
                && lowercase(&self.namespace)
                && lowercase(&self.rescue_key)
                && lowercase(&self.primary_key),
            "the recipient's namespace and birth keys must be in lowercase hex, of the sizes \
             of its wallet version"
        );
        let mut namespace = [0; 32];
        hex::decode_to_slice(&self.namespace, &mut namespace)?;
        let mut rescue_key = [0; 32];
        hex::decode_to_slice(&self.rescue_key, &mut rescue_key)?;
        Ok(Birth {
            profile,
            global_id: self.global_id,
            namespace,
            wallet_id: self.wallet_id,
            primary_key: hex::decode(&self.primary_key)?,
            rescue_key,
        })
    }

    /// The address this identity produces. It is the only address such a wallet can have.
    pub fn address(&self) -> anyhow::Result<MsgAddressInt> {
        let init = self.birth()?.build().context("the recipient's birth identity is not valid")?;
        wallet_self_pay::address(&init)
    }
}

/// A typed recipient: an account of workchain 0 or of the masterchain, in its one spelling.
pub fn parse_recipient(text: &str) -> anyhow::Result<MsgAddressInt> {
    match text.split_once(':') {
        Some(("0", _)) => parse_account(text, 0, "the recipient"),
        Some(("-1", _)) => parse_account(text, -1, "the recipient"),
        Some(_) | None => bail!(
            "the recipient must be written as 0:<64 lowercase hex digits> or -1:<64 lowercase \
             hex digits>; no other workchain is paid"
        ),
    }
}

/// What the owner compares for a wallet that is paid by its birth identity.
fn describe_recipient(lines: &mut Vec<(&'static str, String)>, recipient: &RecipientBirth) {
    match recipient.birth() {
        Ok(birth) => {
            lines
                .push(("recipient birth daily key (SHA-256)", key_fingerprint(&birth.primary_key)));
            lines.push(("recipient birth rescue key", hex::encode(birth.rescue_key)));
        }
        // An order that was built has a readable identity; nothing is shown as if it were.
        Err(_) => lines.push(("recipient birth keys", "not readable".to_owned())),
    }
    lines.push((
        "NOTE",
        "these are the keys the address was created from; after a key change the wallet obeys \
         other keys"
            .to_owned(),
    ));
    lines.push(("WARNING", "not bounceable: this payment will not come back".to_owned()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: u8) -> MsgAddressInt {
        MsgAddressInt::with_params(-1, [id; 32]).unwrap()
    }

    fn wallet(pools: Vec<PoolRecord>) -> anyhow::Result<OwnerWallet> {
        let birth = Birth {
            profile: Profile::MlDsa87,
            global_id: 42,
            namespace: [0x42; 32],
            wallet_id: 7,
            primary_key: vec![1; 2592],
            rescue_key: [3; 32],
        };
        OwnerWallet::new(birth, pools)
    }

    fn pool() -> PoolRecord {
        PoolRecord { name: "main".to_owned(), initial_operator: account(0x0a).to_string() }
    }

    fn terms(_: &OwnerWallet, before: &WalletStanding, role: PaymentRole) -> RequestTerms {
        RequestTerms {
            role,
            authority_hash: before.authority.hash().unwrap(),
            epoch: before.epoch,
            nonce: before.rescue_nonce,
            deadline: 2_000,
        }
    }

    fn standing(wallet: &OwnerWallet) -> WalletStanding {
        WalletStanding {
            authority: wallet.birth().authority(),
            retired: 0,
            epoch: 4,
            primary_nonce: 2,
            rescue_nonce: 6,
            seqno: 9,
        }
    }

    fn migrate(policy: u8) -> OwnerOrder {
        OwnerOrder::Migrate { primary_key: "05".repeat(2592), rescue_key: "06".repeat(32), policy }
    }

    #[test]
    fn a_control_operation_says_what_the_wallet_looks_like_afterwards() {
        let ours = wallet(vec![]).unwrap();
        let before = standing(&ours);
        let rescue = terms(&ours, &before, PaymentRole::Rescue);
        let bit = Profile::MlDsa87.retired_bit();

        let (_, _, after) = ours.control("one", &OwnerOrder::Pause, &rescue, &before).unwrap();
        assert_eq!(after.authority, before.authority.with_policy(Policy::RescueOnly));
        assert_eq!((after.epoch, after.primary_nonce, after.rescue_nonce), (5, 0, 0));
        assert_eq!((after.seqno, after.retired), (10, 0));

        let (_, _, after) = ours.control("one", &OwnerOrder::Lock, &rescue, &before).unwrap();
        assert_eq!(after.authority, before.authority);
        assert_eq!((after.epoch, after.seqno, after.retired), (5, 9, bit));

        for policy in [1, 2] {
            let (built, _, after) =
                ours.control("one", &migrate(policy), &rescue, &before).unwrap();
            assert_eq!(Some(&after.authority), built.successor.as_ref());
            assert_eq!(after.authority.policy as u8, policy);
            assert_eq!(after.authority.rescue_key, [6; 32]);
            assert_eq!((after.epoch, after.seqno, after.retired), (5, 0, 0));
            // The installed cell reads back as the same authority.
            let cell = after.authority.cell().unwrap();
            assert_eq!(Authority::read(Profile::MlDsa87, &cell).unwrap(), after.authority);
        }
    }

    #[test]
    fn a_control_operation_that_cannot_work_is_not_built() {
        let ours = wallet(vec![]).unwrap();
        let before = standing(&ours);
        let rescue = terms(&ours, &before, PaymentRole::Rescue);
        let refused = |order: &OwnerOrder, terms: &RequestTerms, before: &WalletStanding| {
            format!("{:#}", ours.control("one", order, terms, before).err().expect("it was built"))
        };
        // Only the rescue key.
        let daily = terms(&ours, &before, PaymentRole::Primary);
        for order in [OwnerOrder::Pause, OwnerOrder::Lock, migrate(1)] {
            assert!(refused(&order, &daily, &before).contains("from the rescue key only"));
        }
        // Not for another state than the proven one.
        for change in [
            (|terms: &mut RequestTerms| terms.epoch += 1) as fn(&mut RequestTerms),
            |terms| terms.nonce += 1,
            |terms| terms.authority_hash[0] ^= 1,
        ] {
            let mut other = terms(&ours, &before, PaymentRole::Rescue);
            change(&mut other);
            assert!(refused(&OwnerOrder::Pause, &other, &before).contains("its proof shows"));
        }
        // New keys in one spelling, of the right size, and a rescue key that exists.
        let keys = |primary: String, rescue: String| OwnerOrder::Migrate {
            primary_key: primary,
            rescue_key: rescue,
            policy: 1,
        };
        let good = ("05".repeat(2592), "06".repeat(32));
        for (order, reason) in [
            (keys(good.0.clone(), "00".repeat(32)), "all zero"),
            (keys(good.0.clone(), "06".repeat(31)), "32 bytes"),
            (keys(good.0.clone(), "0A".repeat(32)), "lowercase hex"),
            (keys("0A".repeat(2592), good.1.clone()), "lowercase hex"),
            (keys("05".repeat(2591), good.1.clone()), "not valid"),
            (keys(String::new(), good.1.clone()), "not valid"),
            (migrate(0), "policy"),
            (migrate(3), "policy"),
        ] {
            let error = refused(&order, &rescue, &before);
            assert!(error.contains(reason), "{reason}: {error}");
        }
        // What would change nothing.
        let paused = WalletStanding {
            authority: before.authority.with_policy(Policy::RescueOnly),
            ..before.clone()
        };
        let paused_terms = terms(&ours, &paused, PaymentRole::Rescue);
        assert!(refused(&OwnerOrder::Pause, &paused_terms, &paused).contains(ALREADY));
        let locked = WalletStanding { retired: Profile::MlDsa87.retired_bit(), ..before.clone() };
        assert!(refused(&OwnerOrder::Lock, &rescue, &locked).contains(ALREADY));
        let same = |policy: u8| OwnerOrder::Migrate {
            primary_key: hex::encode(&before.authority.primary_key),
            rescue_key: hex::encode(before.authority.rescue_key),
            policy,
        };
        assert!(refused(&same(1), &rescue, &before).contains(ALREADY));
        // The same keys with the other policy are a change.
        ours.control("one", &same(2), &rescue, &before).unwrap();
        // A locked wallet takes policy 2 only.
        assert!(refused(&migrate(1), &rescue, &locked).contains("only policy 2"));
        ours.control("one", &migrate(2), &rescue, &locked).unwrap();
        // An order that sends a message is no control operation, and the reverse.
        let pay =
            OwnerOrder::Transfer { recipient: format!("0:{}", "02".repeat(32)), amount_nanotos: 1 };
        assert!(refused(&pay, &rescue, &before).contains("sends a message"));
        assert!(ours.build("one", &OwnerOrder::Pause).is_err());
    }

    #[test]
    fn a_pool_address_depends_on_both_initial_roles() {
        let deposit = OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: 1 };
        let ours = wallet(vec![pool()]).unwrap();
        let built = ours.build("one", &deposit).unwrap();
        let init = NominatorWrapperImpl::build_state_init(ours.address(), &account(0x0a)).unwrap();
        let expected =
            MsgAddressInt::with_params(-1, init.serialize().unwrap().repr_hash()).unwrap();
        assert_eq!(built.destination, expected);
        let other = PoolRecord { initial_operator: account(0x0b).to_string(), ..pool() };
        let theirs = wallet(vec![other]).unwrap().build("one", &deposit).unwrap();
        assert_ne!(theirs.destination, expected);
    }

    #[test]
    fn trusted_files_with_unclear_entries_are_refused() {
        assert!(wallet(vec![pool(), pool()]).is_err(), "two pools of one name");
        for name in ["", "a b", "a\n", "\u{430}", &"x".repeat(65)] {
            let record = PoolRecord { name: name.to_owned(), ..pool() };
            assert!(wallet(vec![record]).is_err(), "{name:?}");
        }
        let hex = "0a".repeat(32);
        for text in [
            format!("0:{hex}"),
            format!("-1:{}", "0A".repeat(32)),
            format!("-1:{}", "00".repeat(32)),
            format!("-1:{hex}0"),
            format!(" -1:{hex}"),
            hex.clone(),
        ] {
            let record = PoolRecord { initial_operator: text.clone(), ..pool() };
            assert!(wallet(vec![record]).is_err(), "{text}");
        }
    }

    #[test]
    fn values_outside_their_limits_are_refused() {
        let ours = wallet(vec![pool()]).unwrap();
        let main = || "main".to_owned();
        let pool_address = ours
            .build("one", &OwnerOrder::Deposit { pool: main(), amount_nanotos: 1 })
            .unwrap()
            .destination
            .to_string();
        let operator = || account(0x0b).to_string();
        let withdraw = |amount_nanotos, attach_nanotos| OwnerOrder::Withdraw {
            pool: main(),
            amount_nanotos,
            attach_nanotos,
        };
        let change = |new_operator: String, attach_nanotos| OwnerOrder::ChangeOperator {
            pool: main(),
            new_operator,
            attach_nanotos,
        };
        let transfer =
            |recipient: String, amount_nanotos| OwnerOrder::Transfer { recipient, amount_nanotos };
        let friend = || format!("0:{}", "0c".repeat(32));
        for order in [
            withdraw(1, MIN_ATTACH),
            withdraw(u64::MAX, MAX_ATTACH),
            change(operator(), MIN_ATTACH),
            transfer(friend(), 1),
            transfer(operator(), 1),
        ] {
            assert!(ours.build("one", &order).is_ok(), "{order:?}");
        }
        for order in [
            OwnerOrder::Deposit { pool: main(), amount_nanotos: 0 },
            OwnerOrder::DeployPool { pool: main(), amount_nanotos: 0 },
            OwnerOrder::DeployPool { pool: main(), amount_nanotos: POOL_RESERVE_NANOTOS },
            withdraw(0, MIN_ATTACH),
            withdraw(1, MIN_ATTACH - 1),
            withdraw(1, MAX_ATTACH + 1),
            change(operator(), 0),
            change(pool_address.clone(), MIN_ATTACH),
            change(friend(), MIN_ATTACH),
            transfer(friend(), 0),
            transfer(format!("1:{}", "0c".repeat(32)), 1),
            transfer(ours.address().to_string(), 1),
        ] {
            assert!(ours.build("one", &order).is_err(), "{order:?}");
        }
    }

    #[test]
    fn every_wallet_version_takes_orders_of_both_keys() {
        for (profile, key_bytes, magic) in [
            (Profile::MlDsa44, 1312, *b"QSP1"),
            (Profile::MlDsa87, 2592, *b"QSP2"),
            (Profile::MlDsa65, 1952, *b"QSP3"),
        ] {
            let birth = Birth {
                profile,
                global_id: 42,
                namespace: [0x42; 32],
                wallet_id: 7,
                primary_key: vec![1; key_bytes],
                rescue_key: [3; 32],
            };
            let ours = OwnerWallet::new(birth, vec![pool()]).unwrap();
            let order = OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: 1 };
            let before = WalletStanding {
                authority: ours.birth().authority(),
                retired: 0,
                epoch: 0,
                primary_nonce: 0,
                rescue_nonce: 0,
                seqno: 0,
            };
            for role in [PaymentRole::Primary, PaymentRole::Rescue] {
                let terms = terms(&ours, &before, role);
                let (_, request) = ours.request("one", &order, &terms).unwrap();
                let mut fields = SliceData::load_cell(request).unwrap();
                assert_eq!(fields.get_next_u32().unwrap(), u32::from_be_bytes(magic));
            }
            // The wallet itself is changed by the rescue key of every version.
            let rescue = terms(&ours, &before, PaymentRole::Rescue);
            let (_, _, after) = ours.control("one", &OwnerOrder::Lock, &rescue, &before).unwrap();
            assert_eq!(after.retired, profile.retired_bit());
            ours.control("one", &OwnerOrder::Pause, &rescue, &before).unwrap();
        }
    }

    #[test]
    fn a_withdrawal_needs_something_above_the_reserve() {
        let order =
            OwnerOrder::Withdraw { pool: "main".to_owned(), amount_nanotos: 1, attach_nanotos: 1 };
        let reserve = u128::from(POOL_RESERVE_NANOTOS);
        for (balance, allowed) in [(0, false), (reserve, false), (reserve + 1, true)] {
            let pool = PoolState { operator: account(0x0a), balance };
            assert_eq!(check_against_pool(&order, &pool).is_ok(), allowed, "{balance}");
        }
    }

    /// The request of a payment to a typed address in workchain 0, byte for byte as this
    /// tool built it before it learned other kinds of recipients. A request that was
    /// prepared earlier must be rebuilt to the same bytes, or `sign` refuses it.
    #[test]
    fn a_typed_transfer_in_workchain_0_keeps_its_request_bytes() {
        let frozen = [
            (
                Profile::MlDsa44,
                1312,
                "b5ee9c720101050100ee0001ff515350310000002a424242424242424242424242424242424242424242424242424242424242424280095ad4e842926f786e503d7e3a31b3b5c958c611dedf690c8ebf97bf215e599d29ff7da6d8bd08d87fce73dc90c0a1a43e2f1932a0dc1f49d50fca3dd05f07894020000000000000008000000000000000400000fa00100101084558454302020a0ec3c86d030304000000ad680095ad4e842926f786e503d7e3a31b3b5c958c611dedf690c8ebf97bf215e599d30000808080808080808080808080808080808080808080808080808080808080809404a817c8000000000000000000000000000040",
            ),
            (
                Profile::MlDsa87,
                2592,
                "b5ee9c720101050100ee0001ff515350320000002a4242424242424242424242424242424242424242424242424242424242424242801efbe46e1b7b828893714b6a603b7c7de45e45bc9f9a4c236996adf30f9bcd0975321d2a1501c68abbad686735ecf4a34ace8f2d479a5f3d2f5d7c300397b1aac020000000000000008000000000000000400000fa00100101084558454302020a0ec3c86d030304000000ad6801efbe46e1b7b828893714b6a603b7c7de45e45bc9f9a4c236996adf30f9bcd0970000808080808080808080808080808080808080808080808080808080808080809404a817c8000000000000000000000000000040",
            ),
            (
                Profile::MlDsa65,
                1952,
                "b5ee9c720101050100ee0001ff515350330000002a4242424242424242424242424242424242424242424242424242424242424242801a82e9f0f5aaa92c6e8da9f6e617a079d80ec480eb657087509c2c209cf1b7b4d42515c334d77ec0061ba26de737e0849b0b37a24ff2c15ec84a6d564d603dc9a020000000000000008000000000000000400000fa00100101084558454302020a0ec3c86d030304000000ad6801a82e9f0f5aaa92c6e8da9f6e617a079d80ec480eb657087509c2c209cf1b7b4d0000808080808080808080808080808080808080808080808080808080808080809404a817c8000000000000000000000000000040",
            ),
        ];
        for (profile, key_bytes, bytes) in frozen {
            let birth = Birth {
                profile,
                global_id: 42,
                namespace: [0x42; 32],
                wallet_id: 7,
                primary_key: vec![1; key_bytes],
                rescue_key: [3; 32],
            };
            let ours = OwnerWallet::new(birth, vec![pool()]).unwrap();
            let order = OwnerOrder::Transfer {
                recipient: format!("0:{}", "02".repeat(32)),
                amount_nanotos: 5_000_000_000,
            };
            let terms = RequestTerms {
                role: PaymentRole::Primary,
                authority_hash: ours.birth().authority().hash().unwrap(),
                epoch: 4,
                nonce: 2,
                deadline: 2_000,
            };
            let (_, request) = ours.request("pay-1", &order, &terms).unwrap();
            assert_eq!(hex::encode(write_boc(&request).unwrap()), bytes, "{profile:?}");
        }
    }

    #[test]
    fn only_a_deployment_carries_code_and_does_not_come_back() {
        let ours = wallet(vec![pool()]).unwrap();
        let main = || "main".to_owned();
        let orders = [
            OwnerOrder::DeployPool { pool: main(), amount_nanotos: 5_000_000_000 },
            OwnerOrder::Deposit { pool: main(), amount_nanotos: 1 },
            OwnerOrder::Withdraw { pool: main(), amount_nanotos: 1, attach_nanotos: MIN_ATTACH },
            OwnerOrder::ChangeOperator {
                pool: main(),
                new_operator: account(0x0b).to_string(),
                attach_nanotos: MIN_ATTACH,
            },
            OwnerOrder::Transfer { recipient: format!("0:{}", "0c".repeat(32)), amount_nanotos: 1 },
        ];
        for (index, order) in orders.iter().enumerate() {
            let payment = ours.build("one", order).unwrap().payment;
            let header = payment.int_header().unwrap();
            assert_eq!(header.bounce, index != 0, "{order:?}");
            assert_eq!(payment.state_init().is_some(), index == 0, "{order:?}");
            assert_eq!(header.dst.workchain_id(), if index == 4 { 0 } else { -1 });
        }
    }

    #[test]
    fn signing_time_has_both_limits() {
        // Proof at 10,000 and a deadline of 13,600.
        assert!(check_signing_time(13_600, 10_000, 13_300).is_ok());
        assert!(check_signing_time(13_600, 10_000, 13_301).is_err(), "299 s left");
        assert!(check_signing_time(13_600, 10_000, 14_000).is_err(), "deadline passed");
        assert!(check_signing_time(13_601, 10_000, 13_000).is_err(), "3,601 s after the proof");
        assert!(check_signing_time(9_999, 10_000, 9_000).is_err(), "deadline before the proof");
        assert!(check_signing_time(13_500, 10_000, 9_940).is_ok(), "clock 60 s behind");
        assert!(check_signing_time(13_500, 10_000, 9_939).is_err(), "clock 61 s behind");
        assert!(check_signing_time(13_600, 10_000, 9_999).is_err(), "3,601 s away");
        assert_eq!(new_deadline(10_000, 1_800).unwrap(), 11_800);
        assert!(new_deadline(u32::MAX, 1_800).is_err());
    }

    /// A wallet to pay, of each version, on the payer's network.
    fn recipients() -> Vec<Birth> {
        [Profile::MlDsa44, Profile::MlDsa87, Profile::MlDsa65]
            .into_iter()
            .map(|profile| Birth {
                profile,
                global_id: 42,
                namespace: [0x42; 32],
                wallet_id: 9,
                primary_key: vec![7; profile.primary_key_bytes()],
                rescue_key: [8; 32],
            })
            .collect()
    }

    fn to_identity(recipient: RecipientBirth) -> OwnerOrder {
        OwnerOrder::TransferToIdentity { recipient, amount_nanotos: 5 }
    }

    #[test]
    fn a_wallet_is_paid_at_the_address_its_birth_identity_produces() {
        let ours = wallet(vec![]).unwrap();
        for birth in recipients() {
            let expected = wallet_self_pay::address(&birth.build().unwrap()).unwrap();
            let recipient = RecipientBirth::of(&birth);
            assert_eq!(recipient.address().unwrap(), expected);
            let order = to_identity(recipient.clone());
            let built = ours.build("one", &order).unwrap();
            assert_eq!(built.destination, expected);
            assert_eq!(built.destination.workchain_id(), 0);
            let header = built.payment.int_header().unwrap();
            assert_eq!(header.dst, expected);
            // Nothing could send the value back from a wallet without code.
            assert!(!header.bounce);
            assert!(built.payment.state_init().is_none() && built.payment.body().is_none());
            assert_eq!(built.value, 5);
            assert!(order.title().contains("birth identity"));
            // Each of the six items is part of the address.
            let other_key = recipient.primary_key.replacen("07", "09", 1);
            for changed in [
                RecipientBirth { wallet_id: 10, ..recipient.clone() },
                RecipientBirth { primary_key: other_key, ..recipient.clone() },
                RecipientBirth { rescue_key: "09".repeat(32), ..recipient.clone() },
            ] {
                let moved = ours.build("one", &to_identity(changed)).unwrap().destination;
                assert_ne!(moved, expected);
            }
            for version in (1..=3).filter(|version| *version != recipient.version) {
                let changed = RecipientBirth { version, ..recipient.clone() };
                // Another version has another code and, mostly, another key size.
                assert!(
                    ours.build("one", &to_identity(changed))
                        .map_or(true, |built| { built.destination != expected })
                );
            }
            // The network is part of the address too, and another network is not paid.
            for changed in [
                RecipientBirth { global_id: 43, ..recipient.clone() },
                RecipientBirth { namespace: "43".repeat(32), ..recipient.clone() },
            ] {
                assert_ne!(changed.address().unwrap(), expected);
                let refused = ours.build("one", &to_identity(changed)).err().unwrap();
                assert!(refused.to_string().contains("another network"), "{refused}");
            }
        }
    }

    #[test]
    fn a_birth_identity_has_one_spelling_and_is_never_this_wallet() {
        let ours = wallet(vec![]).unwrap();
        let good = RecipientBirth::of(&recipients().remove(1));
        assert!(ours.build("one", &to_identity(good.clone())).is_ok());
        let refused = |recipient: RecipientBirth, amount_nanotos: u64| {
            let order = OwnerOrder::TransferToIdentity { recipient, amount_nanotos };
            format!("{:#}", ours.build("one", &order).err().expect("it was built"))
        };
        assert!(refused(good.clone(), 0).contains("greater than zero"));
        assert!(refused(RecipientBirth::of(ours.birth()), 5).contains("cannot pay itself"));
        for version in [0, 4, 255] {
            let error = refused(RecipientBirth { version, ..good.clone() }, 5);
            assert!(error.contains("not 1, 2 or 3"), "{error}");
        }
        for changed in [
            RecipientBirth { namespace: "4A".repeat(32), ..good.clone() },
            RecipientBirth { namespace: "42".repeat(31), ..good.clone() },
            RecipientBirth { rescue_key: "0B".repeat(32), ..good.clone() },
            RecipientBirth { rescue_key: "08".repeat(33), ..good.clone() },
            RecipientBirth {
                primary_key: good.primary_key.to_uppercase().replace('0', "A"),
                ..good.clone()
            },
            RecipientBirth { primary_key: format!("{}07", good.primary_key), ..good.clone() },
            RecipientBirth { primary_key: String::new(), ..good.clone() },
        ] {
            let error = refused(changed, 5);
            assert!(error.contains("lowercase hex, of the sizes"), "{error}");
        }
        // Keys nobody can hold are no identity.
        for changed in [
            RecipientBirth { rescue_key: "00".repeat(32), ..good.clone() },
            RecipientBirth { primary_key: "00".repeat(2592), ..good.clone() },
            RecipientBirth { namespace: "00".repeat(32), ..good.clone() },
        ] {
            assert!(ours.build("one", &to_identity(changed)).is_err());
        }
        // The file format refuses a field it does not know, such as a typed address.
        let mut text = serde_json::to_value(to_identity(good)).unwrap();
        text["transfer_to_identity"]["recipient"]["address"] = "0:00".into();
        assert!(serde_json::from_value::<OwnerOrder>(text).is_err());
    }

    #[test]
    fn a_typed_recipient_is_in_workchain_0_or_the_masterchain_and_bounceable() {
        let ours = wallet(vec![]).unwrap();
        let pay = |recipient: String| OwnerOrder::Transfer { recipient, amount_nanotos: 5 };
        for (workchain, title) in [(0, "in workchain 0"), (-1, "masterchain (workchain -1)")] {
            let order = pay(format!("{workchain}:{}", "0c".repeat(32)));
            let built = ours.build("one", &order).unwrap();
            assert_eq!(built.destination.workchain_id(), workchain);
            assert!(built.payment.int_header().unwrap().bounce);
            assert!(order.title().contains(title), "{}", order.title());
            let lines = describe(&built, ours.address());
            assert!(lines.iter().any(|(name, text)| *name == "order" && text.contains(title)));
            assert!(lines.iter().any(|(_, text)| text.ends_with(", bounceable")));
        }
        for text in [
            format!("1:{}", "0c".repeat(32)),
            format!("2:{}", "0c".repeat(32)),
            format!("-2:{}", "0c".repeat(32)),
            format!("-1:{}", "0C".repeat(32)),
            format!("-1:{}", "00".repeat(32)),
            format!("+0:{}", "0c".repeat(32)),
            "0c".repeat(32),
        ] {
            assert!(ours.build("one", &pay(text.clone())).is_err(), "{text}");
        }
    }

    #[test]
    fn the_screen_of_a_payment_to_an_identity_names_the_birth_keys() {
        let ours = wallet(vec![]).unwrap();
        let birth = recipients().remove(2);
        let built = ours.build("one", &to_identity(RecipientBirth::of(&birth))).unwrap();
        let lines = describe(&built, ours.address());
        let line = |name: &str| {
            let found: Vec<_> = lines.iter().filter(|(label, _)| *label == name).collect();
            assert_eq!(found.len(), 1, "{name}");
            found[0].1.clone()
        };
        assert_eq!(line("recipient"), built.destination.to_string());
        assert_eq!(
            line("recipient birth daily key (SHA-256)"),
            key_fingerprint(&birth.primary_key)
        );
        assert_eq!(line("recipient birth rescue key"), "08".repeat(32));
        assert_eq!(
            line("NOTE"),
            "these are the keys the address was created from; after a key change the wallet \
             obeys other keys"
        );
        assert_eq!(line("WARNING"), "not bounceable: this payment will not come back");
        assert!(line("wallet sends").ends_with(", not bounceable"));
    }
}
