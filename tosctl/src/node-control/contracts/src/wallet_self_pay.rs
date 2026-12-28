// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Wire encoding for the basechain Quantum self-pay wallet profiles.

use crate::agent_account_auth::byte_chain;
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

    pub fn supports_rescue_payment(self) -> bool {
        matches!(self, Self::MlDsa87 | Self::MlDsa65)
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

impl Birth {
    pub fn build(&self) -> anyhow::Result<StateInit> {
        let code = self.profile.code()?;
        ensure!(self.namespace != [0; 32], "an explicit AUTH namespace is required");
        let (key_bytes, _) = self.profile.key_and_signature_bytes();
        ensure!(
            self.primary_key.len() == key_bytes && self.primary_key.iter().any(|byte| *byte != 0),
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
        authority.append_u8(1)?; // READY.
        let mut data = BuilderData::new();
        data.append_u8(self.profile.state_version())?;
        data.append_u32(0)?; // seqno
        data.append_u32(self.wallet_id)?;
        data.append_u16(0)?; // retired flags
        data.append_u64(0)?; // authority epoch
        data.append_u64(0)?; // primary nonce
        data.append_u64(0)?; // rescue nonce
        data.checked_append_reference(authority.into_cell()?)?;
        Ok(StateInit::with_code_and_data(code, data.into_cell()?))
    }
}

pub fn address(init: &StateInit) -> anyhow::Result<MsgAddressInt> {
    let cell = init.write_to_new_cell()?.into_cell()?;
    Ok(MsgAddressInt::with_params(0, cell.repr_hash())?)
}

/// The stored fields of an active wallet. Its message counter is not part of a signed
/// request and is not returned.
pub struct WalletState {
    pub version: u8,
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
        let _seqno = state.get_next_u32()?;
        let state_fields = Self {
            version,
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
    ensure!(wallet.workchain_id() == 0, "Quantum self-pay requires basechain");
    let mut payload = BuilderData::new();
    payload.append_u32(0x45584543)?;
    payload.checked_append_reference(actions)?;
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
    request.append_u8(0)?; // execute
    request.checked_append_reference(payload.into_cell()?)?;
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
}
