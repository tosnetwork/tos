// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Wire encoding for the basechain Quantum self-pay wallet profiles.

use crate::agent_account_auth::{byte_chain, read_byte_chain};
use anyhow::ensure;
use chain_block::{
    BuilderData, Cell, CellType, ExternalInboundMessageHeader, IBitstring, Message, MsgAddressExt,
    MsgAddressInt, Serializable, SliceData, StateInit,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    MlDsa44,
    MlDsa87,
    MlDsa65,
}

impl Profile {
    pub fn state_version(self) -> u8 {
        match self {
            Self::MlDsa44 => 1,
            Self::MlDsa87 => 2,
            Self::MlDsa65 => 3,
        }
    }

    pub fn min_global_version(self) -> u32 {
        match self {
            Self::MlDsa44 => 16,
            Self::MlDsa87 => chain_block::MLDSA87_MIN_VERSION,
            Self::MlDsa65 => chain_block::MLDSA65_MIN_VERSION,
        }
    }

    pub fn suite(self) -> u8 {
        match self {
            Self::MlDsa44 => chain_block::MLDSA44_ALGORITHM_ID as u8,
            Self::MlDsa87 => chain_block::MLDSA87_ALGORITHM_ID as u8,
            Self::MlDsa65 => chain_block::MLDSA65_ALGORITHM_ID as u8,
        }
    }

    /// Whether `self-pay-send --rescue` pays from this wallet version. The owner orders
    /// sign with the rescue key of every version.
    pub fn supports_rescue_payment(self) -> bool {
        matches!(self, Self::MlDsa87 | Self::MlDsa65)
    }

    /// The bit of the wallet's disabled algorithms that a lock sets for its daily key.
    pub fn retired_bit(self) -> u16 {
        1 << self.suite()
    }

    pub fn primary_key_bytes(self) -> usize {
        self.key_and_signature_bytes().0
    }

    fn key_and_signature_bytes(self) -> (usize, usize) {
        chain_block::consensus_suite_lengths(u16::from(self.suite()))
            .expect("wallet profile uses a supported ML-DSA suite")
    }

    pub fn code(self) -> anyhow::Result<Cell> {
        let (bytes, expected): (&[u8], &str) = match self {
            Self::MlDsa44 => (
                include_bytes!("../assets/quantum-self-pay-v1.boc"),
                "4f4d4d55622992eeee9b4db05c2b447ca05d9c49e6ad5d027c7f9b16d759b93b",
            ),
            Self::MlDsa87 => (
                include_bytes!("../assets/quantum-self-pay-v2.boc"),
                "65c533161d94f7f4816f9c3f554e1533a82d907c55dd2a252ac98b58dd51267c",
            ),
            Self::MlDsa65 => (
                include_bytes!("../assets/quantum-self-pay-v3.boc"),
                "f51ba3f47d6bf7a6ca8087b281c31b2363361def54ec3c7bb8c01675fe9dc0a3",
            ),
        };
        let code = chain_block::read_single_root_boc(bytes)?;
        ensure!(
            code.level() == 0
                && code.cell_type() == CellType::Ordinary
                && hex::encode(code.repr_hash().as_array()) == expected,
            "unexpected Quantum self-pay code hash"
        );
        Ok(code)
    }
}

pub struct Birth {
    pub profile: Profile,
    pub global_id: i32,
    pub namespace: [u8; 32],
    pub wallet_id: u32,
    pub primary_key: Vec<u8>,
    pub rescue_key: [u8; 32],
}

/// Whether the daily key of an authority is in use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Policy {
    /// Policy 1: the daily key signs payments, the rescue key signs everything.
    Ready = 1,
    /// Policy 2: only the rescue key signs.
    RescueOnly = 2,
}

impl Policy {
    pub fn from_number(number: u8) -> anyhow::Result<Self> {
        match number {
            1 => Ok(Self::Ready),
            2 => Ok(Self::RescueOnly),
            0 | 3.. => anyhow::bail!("the policy of an authority is 1 or 2"),
        }
    }
}

/// The keys a wallet obeys. The wallet stores exactly this, and every signed request
/// names its hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    pub profile: Profile,
    pub global_id: i32,
    pub namespace: [u8; 32],
    pub primary_key: Vec<u8>,
    pub rescue_key: [u8; 32],
    pub policy: Policy,
}

impl Authority {
    /// The stored form. The contract checks only the length of the daily key when it
    /// installs an authority, so an empty key of either role is refused here.
    pub fn cell(&self) -> anyhow::Result<Cell> {
        ensure!(self.namespace != [0; 32], "an explicit AUTH namespace is required");
        ensure!(
            self.primary_key.len() == self.profile.primary_key_bytes()
                && self.primary_key.iter().any(|byte| *byte != 0),
            "invalid PRIMARY key for the Quantum self-pay profile"
        );
        ensure!(self.rescue_key != [0; 32], "empty SLH-DSA recovery key");
        let mut authority = BuilderData::new();
        authority.append_u8(self.profile.state_version())?;
        authority.append_u32(self.global_id as u32)?;
        authority.append_raw(&self.namespace, 256)?;
        authority.append_u8(self.profile.suite())?;
        authority.checked_append_reference(byte_chain(&self.primary_key)?)?;
        authority.append_raw(&self.rescue_key, 256)?;
        authority.append_u8(self.policy as u8)?;
        authority.into_cell()
    }

    pub fn hash(&self) -> anyhow::Result<[u8; 32]> {
        Ok(*self.cell()?.repr_hash().as_array())
    }

    /// Read an authority a wallet of `profile` has installed. Anything that [`Self::cell`]
    /// would not write is refused.
    pub fn read(profile: Profile, cell: &Cell) -> anyhow::Result<Self> {
        ensure!(
            cell.cell_type() == CellType::Ordinary && cell.level() == 0,
            "the installed authority is not an ordinary cell"
        );
        let mut fields = SliceData::load_cell(cell.clone())?;
        ensure!(
            fields.get_next_byte()? == profile.state_version(),
            "the installed authority has another version"
        );
        let global_id = fields.get_next_i32()?;
        let namespace = fields.get_next_u256()?;
        ensure!(
            fields.get_next_byte()? == profile.suite(),
            "the installed authority names another daily algorithm"
        );
        let primary_key =
            read_byte_chain(&fields.checked_drain_reference()?, profile.primary_key_bytes())?;
        let rescue_key = fields.get_next_u256()?;
        let policy = Policy::from_number(fields.get_next_byte()?)?;
        ensure!(fields.is_empty_cell(), "unexpected fields in the installed authority");
        let authority = Self { profile, global_id, namespace, primary_key, rescue_key, policy };
        ensure!(
            authority.cell()?.repr_hash() == cell.repr_hash(),
            "the installed authority is not in its canonical form"
        );
        Ok(authority)
    }

    pub fn with_policy(&self, policy: Policy) -> Self {
        Self { policy, ..self.clone() }
    }
}

/// A short name of a public key, for a person to compare.
pub fn key_fingerprint(key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(key))
}

impl Birth {
    /// The authority the wallet is created with. It fixes the address.
    pub fn authority(&self) -> Authority {
        Authority {
            profile: self.profile,
            global_id: self.global_id,
            namespace: self.namespace,
            primary_key: self.primary_key.clone(),
            rescue_key: self.rescue_key,
            policy: Policy::Ready,
        }
    }

    pub fn build(&self) -> anyhow::Result<StateInit> {
        let code = self.profile.code()?;
        let authority = self.authority().cell()?;
        let mut data = BuilderData::new();
        data.append_u8(self.profile.state_version())?;
        data.append_u32(0)?; // seqno
        data.append_u32(self.wallet_id)?;
        data.append_u16(0)?; // retired flags
        data.append_u64(0)?; // authority epoch
        data.append_u64(0)?; // primary nonce
        data.append_u64(0)?; // rescue nonce
        data.checked_append_reference(authority)?;
        Ok(StateInit::with_code_and_data(code, data.into_cell()?))
    }
}

/// The complete state of a wallet of `profile` whose stored data is `data`: the fixed
/// code of the profile and that data, and nothing else. This is the state an account is
/// frozen with, and the only one that restores it. The chain takes it from an internal
/// message; an external message may carry only the state that gives the address.
pub fn state_init(profile: Profile, data: Cell) -> anyhow::Result<StateInit> {
    ensure!(
        data.cell_type() == CellType::Ordinary && data.level() == 0,
        "the wallet's data is not an ordinary cell"
    );
    Ok(StateInit::with_code_and_data(profile.code()?, data))
}

/// The hash by which a frozen account names its last state.
pub fn state_hash(init: &StateInit) -> anyhow::Result<[u8; 32]> {
    Ok(*init.write_to_new_cell()?.into_cell()?.repr_hash().as_array())
}

pub fn address(init: &StateInit) -> anyhow::Result<MsgAddressInt> {
    let cell = init.write_to_new_cell()?.into_cell()?;
    Ok(MsgAddressInt::with_params(0, cell.repr_hash())?)
}

/// The stored fields of an active wallet. Its message counter `seqno` is not part of a
/// signed request.
pub struct WalletState {
    pub version: u8,
    pub seqno: u32,
    pub wallet_id: u32,
    pub retired: u16,
    pub epoch: u64,
    pub primary_nonce: u64,
    pub rescue_nonce: u64,
    pub authority: Cell,
}

impl WalletState {
    pub fn read(data: Cell) -> anyhow::Result<Self> {
        let mut state = SliceData::load_cell(data)?;
        let version = state.get_next_byte()?;
        let state_fields = Self {
            version,
            seqno: state.get_next_u32()?,
            wallet_id: state.get_next_u32()?,
            retired: state.get_next_u16()?,
            epoch: state.get_next_u64()?,
            primary_nonce: state.get_next_u64()?,
            rescue_nonce: state.get_next_u64()?,
            authority: state.checked_drain_reference()?,
        };
        ensure!(state.is_empty_cell(), "unexpected self-pay wallet state fields");
        Ok(state_fields)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PaymentRole {
    Primary = 1,
    Rescue = 2,
}

/// An operation on the wallet itself. The contract takes all three from the rescue key
/// only, whatever the policy of the installed authority is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Control {
    /// `configure`: keep both keys and set policy 2.
    Pause,
    /// `lock`: disable the daily algorithm of this wallet version for good.
    Lock,
    /// `migrate`: install this authority at the same address.
    Migrate(Cell),
}

/// Build the exact request to hash and sign under the selected payment role.
pub fn execute(
    birth: &Birth,
    role: PaymentRole,
    wallet: &MsgAddressInt,
    authority_hash: &[u8; 32],
    epoch: u64,
    nonce: u64,
    deadline: u32,
    actions: Cell,
) -> anyhow::Result<Cell> {
    let mut payload = BuilderData::new();
    payload.append_u32(0x45584543)?;
    payload.checked_append_reference(actions)?;
    request(birth, role, wallet, authority_hash, epoch, nonce, deadline, 0, payload.into_cell()?)
}

/// Build the exact request of a control operation. The wallet takes one from the rescue
/// role only; the role is part of the request and of the signature domain.
#[allow(clippy::too_many_arguments)]
pub fn control(
    birth: &Birth,
    role: PaymentRole,
    wallet: &MsgAddressInt,
    authority_hash: &[u8; 32],
    epoch: u64,
    nonce: u64,
    deadline: u32,
    control: &Control,
) -> anyhow::Result<Cell> {
    let mut payload = BuilderData::new();
    let kind = match control {
        Control::Pause => {
            payload.append_u32(0x434f4e46)?;
            payload.append_bits(2, 2)?; // the only mode of this wallet
            1
        }
        Control::Lock => {
            payload.append_u32(0x4c4f434b)?;
            payload.append_u8(birth.profile.suite())?;
            3
        }
        Control::Migrate(successor) => {
            payload.append_u32(0x4d494752)?;
            payload.checked_append_reference(successor.clone())?;
            4
        }
    };
    request(birth, role, wallet, authority_hash, epoch, nonce, deadline, kind, payload.into_cell()?)
}

/// What a holder of a new key signs to show that the key works, before a migration
/// installs it. The statement names the wallet and the whole authority to be installed,
/// so a signature made for one set of keys says nothing about another. It is signed in
/// the wallet's own signature domain of that key; the wallet takes no request that does
/// not begin with its request magic, so it can never be used as one.
pub fn possession_statement(
    birth: &Birth,
    wallet: &MsgAddressInt,
    role: PaymentRole,
    successor: &Authority,
) -> anyhow::Result<Cell> {
    ensure!(
        successor.profile == birth.profile
            && successor.global_id == birth.global_id
            && successor.namespace == birth.namespace,
        "the new authority is for another wallet version or network"
    );
    let mut statement = BuilderData::new();
    statement.append_u32(u32::from_be_bytes(*b"QPOS"))?;
    statement.append_u32(birth.global_id as u32)?;
    statement.append_raw(&birth.namespace, 256)?;
    wallet.write_to(&mut statement)?;
    statement.append_u8(role as u8)?;
    statement.append_raw(&successor.hash()?, 256)?;
    statement.into_cell()
}

#[allow(clippy::too_many_arguments)]
fn request(
    birth: &Birth,
    role: PaymentRole,
    wallet: &MsgAddressInt,
    authority_hash: &[u8; 32],
    epoch: u64,
    nonce: u64,
    deadline: u32,
    kind: u8,
    payload: Cell,
) -> anyhow::Result<Cell> {
    ensure!(wallet.workchain_id() == 0, "Quantum self-pay requires basechain");
    let mut request = BuilderData::new();
    request.append_u32(u32::from_be_bytes([
        b'Q',
        b'S',
        b'P',
        b'0' + birth.profile.state_version(),
    ]))?;
    request.append_u32(birth.global_id as u32)?;
    request.append_raw(&birth.namespace, 256)?;
    wallet.write_to(&mut request)?;
    request.append_raw(authority_hash, 256)?;
    request.append_u8(role as u8)?;
    request.append_u64(epoch)?;
    request.append_u64(nonce)?;
    request.append_u32(deadline)?;
    request.append_u8(kind)?;
    request.checked_append_reference(payload)?;
    request.into_cell()
}

pub fn external(
    profile: Profile,
    role: PaymentRole,
    destination: MsgAddressInt,
    request: Cell,
    signature: &[u8],
    birth: Option<StateInit>,
) -> anyhow::Result<Cell> {
    let signature_bytes = match role {
        PaymentRole::Primary => profile.key_and_signature_bytes().1,
        PaymentRole::Rescue => 7856,
    };
    ensure!(signature.len() == signature_bytes, "invalid self-pay signature size");
    let mut body = BuilderData::new();
    body.checked_append_reference(request)?;
    body.checked_append_reference(byte_chain(signature)?)?;
    let mut message = Message::with_ext_in_header_and_body(
        ExternalInboundMessageHeader::new(MsgAddressExt::AddrNone, destination.clone()),
        SliceData::load_builder(body)?,
    );
    if let Some(init) = birth {
        ensure!(address(&init)? == destination, "StateInit does not match destination");
        message.set_state_init(init);
    }
    let (builder, _, _) = message.serialize_as_is()?;
    builder.into_cell()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use serde_json::Value;

    fn decode(value: &Value) -> Cell {
        let bytes =
            base64::engine::general_purpose::STANDARD.decode(value.as_str().unwrap()).unwrap();
        chain_block::read_single_root_boc(bytes).unwrap()
    }

    #[test]
    fn birth_matches_the_published_self_pay_identities() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../test/wallet-quantum/fixtures/public-self-pay-accounts.json"
        ))
        .unwrap();
        let code = decode(&fixture["wallet_code"]);
        assert_eq!(Profile::MlDsa44.code().unwrap(), code);
        for name in ["active", "prefunded", "absent"] {
            let account = &fixture["accounts"][name];
            let birth = Birth {
                profile: Profile::MlDsa44,
                global_id: fixture["global_id"].as_i64().unwrap().try_into().unwrap(),
                namespace: hex::decode(fixture["namespace"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                wallet_id: account["wallet_id"].as_u64().unwrap().try_into().unwrap(),
                primary_key: hex::decode(fixture["primary_key"].as_str().unwrap()).unwrap(),
                rescue_key: hex::decode(fixture["rescue_key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            };
            let init = birth.build().unwrap();
            assert_eq!(address(&init).unwrap().to_string(), account["address"].as_str().unwrap());
            assert_eq!(
                init.write_to_new_cell().unwrap().into_cell().unwrap(),
                decode(&account["state_init_boc"])
            );
        }
    }

    #[test]
    fn a_state_is_named_by_the_hash_a_frozen_account_keeps() {
        let birth = Birth {
            profile: Profile::MlDsa65,
            global_id: 42,
            namespace: [0x42; 32],
            wallet_id: 7,
            primary_key: vec![1; Profile::MlDsa65.key_and_signature_bytes().0],
            rescue_key: [3; 32],
        };
        let first = birth.build().unwrap();
        let destination = address(&first).unwrap();
        // The first state is the code with the first data, and so is every later one.
        assert_eq!(state_init(birth.profile, first.data().cloned().unwrap()).unwrap(), first);
        let mut data = BuilderData::new();
        data.append_u32(77).unwrap();
        let later = state_init(birth.profile, data.into_cell().unwrap()).unwrap();
        assert_ne!(state_hash(&later).unwrap(), state_hash(&first).unwrap());

        // The hash is the one the chain keeps of an account it freezes.
        let balance = chain_block::CurrencyCollection::with_coins(1);
        let mut account =
            chain_block::Account::active(destination.clone(), balance, 0, 0, later.clone(), 0)
                .unwrap();
        account.try_freeze_for_transaction().unwrap();
        assert_eq!(account.frozen_hash().unwrap().as_array(), &state_hash(&later).unwrap());

        // An owner-signed message carries only the state that gives the address: the chain
        // takes no other from an external message.
        let request = BuilderData::new().into_cell().unwrap();
        let signature = vec![0; birth.profile.key_and_signature_bytes().1];
        let role = PaymentRole::Primary;
        let refused = external(
            birth.profile,
            role,
            destination.clone(),
            request.clone(),
            &signature,
            Some(later),
        );
        assert!(refused.unwrap_err().to_string().contains("does not match destination"));
        external(birth.profile, role, destination, request, &signature, Some(first)).unwrap();
    }
}
