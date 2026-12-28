// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The orders a pool owner's Quantum self-pay wallet may sign.
//!
//! An order names what the owner wants in a few checked fields. [`OwnerWallet::request`]
//! builds the complete signing request from those fields and from facts the caller holds
//! itself: the enrolled identity, the fixed pool code and the configured registry. Nothing
//! is ever taken over from a request made on another machine; such a request is only
//! compared with the rebuilt one, byte for byte.

use crate::nominator::{self, NOMINATOR_POOL_WORKCHAIN, NominatorWrapperImpl, opcodes};
use crate::wallet_self_pay::{self, Birth, PaymentRole};
use anyhow::{Context, ensure};
use chain_block::{
    Account, AccountStatus, BuilderData, Cell, CurrencyCollection, Deserializable, IBitstring,
    InternalMessageHeader, Message, MsgAddressInt, OutAction, OutActions, Serializable, SliceData,
    StateInit, write_boc,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

/// The wallet pays the fees separately and skips a transfer that fails. Its contract
/// refuses every action without the second flag.
pub const WALLET_SEND_MODE: u8 = 3;
/// The registration carries what is left of the attached value, so the pool's own
/// balance never pays for it.
pub const REGISTRATION_SEND_MODE: u8 = 64;
pub const REGISTER_OPCODE: u32 = 0x5245_4731;
const REGISTRY_DATA_TAG: u8 = 1;
/// What the pool contract always keeps back from a withdrawal.
pub const POOL_RESERVE_NANOTOS: u64 = 1_000_000_000;
/// Values attached to an order that only pays for its execution. The rest of the value
/// returns with a withdrawal and stays in the pool otherwise.
pub const DEFAULT_WITHDRAW_ATTACH: u64 = 500_000_000;
pub const DEFAULT_CHANGE_ATTACH: u64 = 200_000_000;
pub const DEFAULT_REGISTER_ATTACH: u64 = 500_000_000;
const MIN_ATTACH: u64 = 100_000_000;
/// A registration can open a row in a full table, which costs up to 0.2505 TOS there,
/// and passes through the pool first.
const MIN_REGISTER_ATTACH: u64 = 400_000_000;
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
    DeployPool { pool: String, amount_nanotos: u64 },
    Deposit { pool: String, amount_nanotos: u64 },
    Withdraw { pool: String, amount_nanotos: u64, attach_nanotos: u64 },
    ChangeOperator { pool: String, new_operator: String, attach_nanotos: u64 },
    Register { pool: String, operator: String, address: Option<SocketAddrV4>, attach_nanotos: u64 },
    Transfer { recipient: String, amount_nanotos: u64 },
}

impl OwnerOrder {
    pub fn title(&self) -> &'static str {
        match self {
            Self::DeployPool { .. } => "deploy a pool with its first deposit",
            Self::Deposit { .. } => "deposit into the pool",
            Self::Withdraw { .. } => "withdraw from the pool",
            Self::ChangeOperator { .. } => "change the pool's operator",
            Self::Register { .. } => "authorize an operator in the validator registry",
            Self::Transfer { .. } => "transfer in workchain 0",
        }
    }

    pub fn pool(&self) -> Option<&str> {
        match self {
            Self::DeployPool { pool, .. }
            | Self::Deposit { pool, .. }
            | Self::Withdraw { pool, .. }
            | Self::ChangeOperator { pool, .. }
            | Self::Register { pool, .. } => Some(pool),
            Self::Transfer { .. } => None,
        }
    }

    /// Whether the pool must already exist, and so must be proven before signing.
    pub fn needs_deployed_pool(&self) -> bool {
        match self {
            Self::DeployPool { .. } | Self::Transfer { .. } => false,
            Self::Deposit { .. }
            | Self::Withdraw { .. }
            | Self::ChangeOperator { .. }
            | Self::Register { .. } => true,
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
    registry: Option<MsgAddressInt>,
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
    pub registration: Option<BuiltRegistration>,
}

pub struct BuiltPool {
    pub name: String,
    pub address: MsgAddressInt,
    pub initial_operator: MsgAddressInt,
}

/// The message the pool sends on, wrapped in the pool's send-raw-message operation.
pub struct BuiltRegistration {
    pub registry: MsgAddressInt,
    pub operator: MsgAddressInt,
    pub address: Option<SocketAddrV4>,
    pub message: Cell,
    pub body: Cell,
}

impl OwnerWallet {
    pub fn new(
        birth: Birth,
        pools: Vec<PoolRecord>,
        registry: Option<&str>,
    ) -> anyhow::Result<Self> {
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
        let registry =
            registry.map(|text| parse_account(text, -1, "the validator registry")).transpose()?;
        Ok(Self { birth, init, address, pools, registry })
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

    /// Build the wallet's one message for `order`.
    pub fn build(&self, operation: &str, order: &OwnerOrder) -> anyhow::Result<BuiltOrder> {
        check_name(operation, "the operation id")?;
        let query = query_id(operation);
        match order {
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
                require_attach(*attach_nanotos, MIN_ATTACH)?;
                let body = nominator::withdraw(query, *amount_nanotos)?;
                self.pool_message(order, pool, *attach_nanotos, Some(body))
            }
            OwnerOrder::ChangeOperator { pool, new_operator, attach_nanotos } => {
                let (pool, _) = self.pool(pool)?;
                require_attach(*attach_nanotos, MIN_ATTACH)?;
                let operator = parse_account(new_operator, -1, "the new operator")?;
                ensure!(operator != pool.address, "the pool cannot be its own operator");
                let body = nominator::change_validator(query, &operator)?;
                self.pool_message(order, pool, *attach_nanotos, Some(body))
            }
            OwnerOrder::Register { pool, operator, address, attach_nanotos } => {
                let (pool, _) = self.pool(pool)?;
                require_attach(*attach_nanotos, MIN_REGISTER_ATTACH)?;
                let operator = parse_account(operator, -1, "the operator")?;
                ensure!(operator != pool.address, "the pool cannot be its own operator");
                let registry = self
                    .registry
                    .clone()
                    .context("the owner configuration names no validator registry")?;
                let body = registration_body(query, &pool.address, &operator, *address)?;
                let message = registration_message(&registry, body.clone())?;
                let wrapped = nominator::raw_msg(query, REGISTRATION_SEND_MODE, message.clone())?;
                let mut built = self.pool_message(order, pool, *attach_nanotos, Some(wrapped))?;
                built.registration = Some(BuiltRegistration {
                    registry,
                    operator,
                    address: *address,
                    message,
                    body,
                });
                Ok(built)
            }
            OwnerOrder::Transfer { recipient, amount_nanotos } => {
                require_amount(*amount_nanotos)?;
                let recipient = parse_account(recipient, 0, "the recipient")?;
                ensure!(recipient != self.address, "the wallet cannot pay itself");
                self.message(order, recipient, *amount_nanotos, None, true)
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
        Ok(BuiltOrder {
            order: order.clone(),
            payment,
            destination,
            value,
            pool: None,
            registration: None,
        })
    }

    /// Rebuild the complete signing request. The signature is only ever made over the
    /// hash of the cell returned here.
    pub fn request(
        &self,
        operation: &str,
        order: &OwnerOrder,
        terms: &RequestTerms,
    ) -> anyhow::Result<(BuiltOrder, Cell)> {
        ensure!(
            terms.role == PaymentRole::Primary || self.birth.profile.supports_rescue_payment(),
            "this wallet version cannot sign an order with the rescue key"
        );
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

fn require_attach(value: u64, minimum: u64) -> anyhow::Result<()> {
    ensure!(
        (minimum..=MAX_ATTACH).contains(&value),
        "the attached value must be between {minimum} and {MAX_ATTACH} nanotos"
    );
    Ok(())
}

/// The registry's message layout. An operator without an address is written as zeros.
pub fn registration_body(
    query: u64,
    validator_id: &MsgAddressInt,
    operator: &MsgAddressInt,
    address: Option<SocketAddrV4>,
) -> anyhow::Result<Cell> {
    let (ip, port) = match address {
        Some(address) => {
            let ip = address.ip();
            ensure!(
                address.port() != 0
                    && !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_broadcast(),
                "the address {address} cannot be reached by other validators"
            );
            (*ip, address.port())
        }
        None => (Ipv4Addr::UNSPECIFIED, 0),
    };
    let mut body = BuilderData::new();
    body.append_u32(REGISTER_OPCODE)?;
    body.append_u64(query)?;
    for account in [validator_id, operator] {
        ensure!(account.workchain_id() == -1, "the registry holds masterchain accounts only");
        body.append_raw(&account.address().get_bytestring(0), 256)?;
    }
    body.append_u32(u32::from(ip))?;
    body.append_u16(port)?;
    body.into_cell()
}

/// The complete message the pool sends: bounceable, no value of its own, no StateInit and
/// no other currency, with the source left for the chain to fill in.
fn registration_message(registry: &MsgAddressInt, body: Cell) -> anyhow::Result<Cell> {
    let mut message = BuilderData::new();
    message.append_bits(0b0110, 4)?; // internal, no instant routing, bounce, not bounced
    message.append_bits(0b00, 2)?; // no source
    registry.write_to(&mut message)?;
    message.append_bits(0, 4)?; // value
    message.append_bit_zero()?; // no other currencies
    message.append_bits(0, 4)?; // extra flags
    message.append_bits(0, 4)?; // forwarding fee
    message.append_u64(0)?; // logical time
    message.append_u32(0)?; // creation time
    message.append_bit_zero()?; // no StateInit
    message.append_bit_one()?; // the body is a reference
    message.checked_append_reference(body)?;
    message.into_cell()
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
        | OwnerOrder::Register { .. }
        | OwnerOrder::Transfer { .. } => {}
    }
    Ok(())
}

/// One row of the validator registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryRow {
    pub address: Option<SocketAddrV4>,
    pub operator: [u8; 32],
}

/// The row of `validator_id` in the registry's data, if it has one.
pub fn registry_row(
    data: Cell,
    validator_id: &MsgAddressInt,
) -> anyhow::Result<Option<RegistryRow>> {
    let mut data = SliceData::load_cell(data)?;
    ensure!(data.get_next_byte()? == REGISTRY_DATA_TAG, "unknown registry data version");
    let _salt = data.get_next_u32()?;
    let _count = data.get_next_u16()?;
    let rows = chain_block::HashmapE::with_hashmap(256, data.get_next_dictionary()?);
    ensure!(data.is_empty_cell(), "unexpected registry data");
    let Some(mut row) = rows.get(validator_id.address().clone())? else {
        return Ok(None);
    };
    let ip = Ipv4Addr::from(row.get_next_u32()?);
    let port = row.get_next_u16()?;
    let operator = row.get_next_u256()?;
    ensure!(row.is_empty_cell(), "unexpected registry row");
    let address = (port != 0).then(|| SocketAddrV4::new(ip, port));
    Ok(Some(RegistryRow { address, operator }))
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
        OwnerOrder::Register { .. } => {
            if let Some(inner) = &built.registration {
                lines.push(("validator id", format!("{} (the pool)", built.destination)));
                lines.push(("operator", inner.operator.to_string()));
                match inner.address {
                    Some(address) => {
                        lines.push(("ip", address.ip().to_string()));
                        lines.push(("port", address.port().to_string()));
                    }
                    None => lines.push(("ip and port", "none; the operator sets them".to_owned())),
                }
            }
        }
        OwnerOrder::Transfer { .. } => lines.push(("recipient", built.destination.to_string())),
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
    if let Some(inner) = &built.registration {
        lines.push((
            "pool sends on",
            format!(
                "0 of its own value to {}, mode {REGISTRATION_SEND_MODE}, bounceable",
                inner.registry
            ),
        ));
    }
    if let Some(operation) = pool_operation(&built.order) {
        lines.push(("pool operation", format!("{operation:#x}")));
    }
    lines
}

fn pool_operation(order: &OwnerOrder) -> Option<u32> {
    match order {
        OwnerOrder::Withdraw { .. } => Some(opcodes::WITHDRAW),
        OwnerOrder::ChangeOperator { .. } => Some(opcodes::CHANGE_VALIDATOR_ADDRESS),
        OwnerOrder::Register { .. } => Some(opcodes::SEND_RAW_MSG),
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Transfer { .. } => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_self_pay::Profile;

    fn account(id: u8) -> MsgAddressInt {
        MsgAddressInt::with_params(-1, [id; 32]).unwrap()
    }

    fn wallet(registry: Option<&str>, pools: Vec<PoolRecord>) -> anyhow::Result<OwnerWallet> {
        let birth = Birth {
            profile: Profile::MlDsa87,
            global_id: 42,
            namespace: [0x42; 32],
            wallet_id: 7,
            primary_key: vec![1; 2592],
            rescue_key: [3; 32],
        };
        OwnerWallet::new(birth, pools, registry)
    }

    fn pool() -> PoolRecord {
        PoolRecord { name: "main".to_owned(), initial_operator: account(0x0a).to_string() }
    }

    /// Both hashes come from the scripts that ship with the registry contract, for salt 0,
    /// query id 7, staking account 55 00.., operator 66 00.. and 203.0.113.7:30303.
    #[test]
    fn a_registration_matches_the_registry_scripts() {
        let id = |first: u8| {
            let mut id = [0; 32];
            id[0] = first;
            MsgAddressInt::with_params(-1, id).unwrap()
        };
        let address = Some("203.0.113.7:30303".parse().unwrap());
        let body = registration_body(7, &id(0x55), &id(0x66), address).unwrap();
        assert_eq!(body.bit_length(), 656);
        assert_eq!(
            body.repr_hash().to_hex_string(),
            "da2c6a0a8561d2907c6bb2da7d9fa799368bc0066ab9477f32dc277fba0d4045"
        );
        let registry = "-1:2e234bc2454284b725a7cb54ca8cb0a42431eb113726cd05b268fd207b341dd3";
        let message = registration_message(&registry.parse().unwrap(), body).unwrap();
        assert_eq!(
            message.repr_hash().to_hex_string(),
            "b4cb5ed1efa6274bafdc06804466009f71af0a7d4212b084f2053326db3cd803"
        );
    }

    #[test]
    fn a_pool_address_depends_on_both_initial_roles() {
        let deposit = OwnerOrder::Deposit { pool: "main".to_owned(), amount_nanotos: 1 };
        let ours = wallet(None, vec![pool()]).unwrap();
        let built = ours.build("one", &deposit).unwrap();
        let init = NominatorWrapperImpl::build_state_init(ours.address(), &account(0x0a)).unwrap();
        let expected =
            MsgAddressInt::with_params(-1, init.serialize().unwrap().repr_hash()).unwrap();
        assert_eq!(built.destination, expected);
        let other = PoolRecord { initial_operator: account(0x0b).to_string(), ..pool() };
        let theirs = wallet(None, vec![other]).unwrap().build("one", &deposit).unwrap();
        assert_ne!(theirs.destination, expected);
    }

    #[test]
    fn trusted_files_with_unclear_entries_are_refused() {
        assert!(wallet(None, vec![pool(), pool()]).is_err(), "two pools of one name");
        for name in ["", "a b", "a\n", "\u{430}", &"x".repeat(65)] {
            let record = PoolRecord { name: name.to_owned(), ..pool() };
            assert!(wallet(None, vec![record]).is_err(), "{name:?}");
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
            assert!(wallet(None, vec![record]).is_err(), "{text}");
            assert!(wallet(Some(&text), vec![pool()]).is_err(), "{text}");
        }
    }

    #[test]
    fn values_outside_their_limits_are_refused() {
        let ours = wallet(Some(&account(0x2e).to_string()), vec![pool()]).unwrap();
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
        let register = |operator: String, address: Option<&str>, attach_nanotos| {
            let address = address.map(|text| text.parse().unwrap());
            OwnerOrder::Register { pool: main(), operator, address, attach_nanotos }
        };
        let transfer =
            |recipient: String, amount_nanotos| OwnerOrder::Transfer { recipient, amount_nanotos };
        let friend = || format!("0:{}", "0c".repeat(32));
        for order in [
            withdraw(1, MIN_ATTACH),
            withdraw(u64::MAX, MAX_ATTACH),
            change(operator(), MIN_ATTACH),
            register(operator(), None, MIN_REGISTER_ATTACH),
            register(operator(), Some("10.0.0.1:1"), MIN_REGISTER_ATTACH),
            transfer(friend(), 1),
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
            register(operator(), None, MIN_REGISTER_ATTACH - 1),
            register(pool_address, None, MIN_REGISTER_ATTACH),
            register(operator(), Some("0.0.0.0:1"), MIN_REGISTER_ATTACH),
            register(operator(), Some("1.2.3.4:0"), MIN_REGISTER_ATTACH),
            register(operator(), Some("127.0.0.1:5"), MIN_REGISTER_ATTACH),
            transfer(friend(), 0),
            transfer(operator(), 1),
            transfer(ours.address().to_string(), 1),
        ] {
            assert!(ours.build("one", &order).is_err(), "{order:?}");
        }
        let unregistered = wallet(None, vec![pool()]).unwrap();
        assert!(unregistered.build("one", &register(operator(), None, MAX_ATTACH)).is_err());
    }

    #[test]
    fn only_a_deployment_carries_code_and_does_not_come_back() {
        let ours = wallet(Some(&account(0x2e).to_string()), vec![pool()]).unwrap();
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
            OwnerOrder::Register {
                pool: main(),
                operator: account(0x0b).to_string(),
                address: None,
                attach_nanotos: MIN_REGISTER_ATTACH,
            },
            OwnerOrder::Transfer { recipient: format!("0:{}", "0c".repeat(32)), amount_nanotos: 1 },
        ];
        for (index, order) in orders.iter().enumerate() {
            let payment = ours.build("one", order).unwrap().payment;
            let header = payment.int_header().unwrap();
            assert_eq!(header.bounce, index != 0, "{order:?}");
            assert_eq!(payment.state_init().is_some(), index == 0, "{order:?}");
            assert_eq!(header.dst.workchain_id(), if index == 5 { 0 } else { -1 });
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
}
