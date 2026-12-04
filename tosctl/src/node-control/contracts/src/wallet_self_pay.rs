// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Wire encoding for the basechain Quantum self-pay V1 wallet.

use crate::agent_account_auth::byte_chain;
use anyhow::ensure;
use chain_block::{
    BuilderData, Cell, CellType, ExternalInboundMessageHeader, IBitstring, Message, MsgAddressExt,
    MsgAddressInt, Serializable, SliceData, StateInit,
};

pub const CODE_HASH: &str = "4f4d4d55622992eeee9b4db05c2b447ca05d9c49e6ad5d027c7f9b16d759b93b";

pub fn code() -> anyhow::Result<Cell> {
    chain_block::read_single_root_boc(include_bytes!("../assets/quantum-self-pay-v1.boc"))
}

pub struct Birth {
    pub global_id: i32,
    pub namespace: [u8; 32],
    pub wallet_id: u32,
    pub primary_key: [u8; 1312],
    pub rescue_key: [u8; 32],
}

impl Birth {
    pub fn build(&self, code: Cell) -> anyhow::Result<StateInit> {
        ensure!(
            code.level() == 0
                && code.cell_type() == CellType::Ordinary
                && hex::encode(code.repr_hash().as_array()) == CODE_HASH,
            "unexpected Quantum self-pay V1 code hash"
        );
        ensure!(self.namespace != [0; 32], "an explicit AUTH namespace is required");
        ensure!(self.primary_key != [0; 1312], "empty ML-DSA-44 key");
        ensure!(self.rescue_key != [0; 32], "empty SLH-DSA recovery key");

        let mut authority = BuilderData::new();
        authority.append_u8(1)?;
        authority.append_u32(self.global_id as u32)?;
        authority.append_raw(&self.namespace, 256)?;
        authority.append_u8(1)?; // ML-DSA-44 daily suite.
        authority.checked_append_reference(byte_chain(&self.primary_key)?)?;
        authority.append_raw(&self.rescue_key, 256)?;
        authority.append_u8(1)?; // READY.
        let mut data = BuilderData::new();
        data.append_u8(1)?;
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

/// Build the exact request to hash and sign under the self-pay PRIMARY context.
pub fn primary_execute(
    global_id: i32,
    namespace: &[u8; 32],
    wallet: &MsgAddressInt,
    authority_hash: &[u8; 32],
    epoch: u64,
    nonce: u64,
    deadline: u32,
    actions: Cell,
) -> anyhow::Result<Cell> {
    ensure!(wallet.workchain_id() == 0, "Quantum self-pay V1 requires basechain");
    let mut payload = BuilderData::new();
    payload.append_u32(0x45584543)?;
    payload.checked_append_reference(actions)?;
    let mut request = BuilderData::new();
    request.append_u32(0x51535031)?;
    request.append_u32(global_id as u32)?;
    request.append_raw(namespace, 256)?;
    wallet.write_to(&mut request)?;
    request.append_raw(authority_hash, 256)?;
    request.append_u8(1)?; // PRIMARY
    request.append_u64(epoch)?;
    request.append_u64(nonce)?;
    request.append_u32(deadline)?;
    request.append_u8(0)?; // execute
    request.checked_append_reference(payload.into_cell()?)?;
    request.into_cell()
}

pub fn primary_external(
    destination: MsgAddressInt,
    request: Cell,
    signature: &[u8; 2420],
    birth: Option<StateInit>,
) -> anyhow::Result<Cell> {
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
        assert_eq!(super::code().unwrap(), code);
        for name in ["active", "prefunded", "absent"] {
            let account = &fixture["accounts"][name];
            let birth = Birth {
                global_id: fixture["global_id"].as_i64().unwrap().try_into().unwrap(),
                namespace: hex::decode(fixture["namespace"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                wallet_id: account["wallet_id"].as_u64().unwrap().try_into().unwrap(),
                primary_key: hex::decode(fixture["primary_key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                rescue_key: hex::decode(fixture["rescue_key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            };
            let init = birth.build(code.clone()).unwrap();
            assert_eq!(address(&init).unwrap().to_string(), account["address"].as_str().unwrap());
            assert_eq!(
                init.write_to_new_cell().unwrap().into_cell().unwrap(),
                decode(&account["state_init_boc"])
            );
        }
    }
}
