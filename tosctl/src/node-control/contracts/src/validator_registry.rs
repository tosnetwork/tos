// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The validator registry (`crypto/smartcont/validator-registry.fc`): the addresses it can
//! have, its rows and the message that writes one. See `doc/validator-registry.md`.

use anyhow::{Context, ensure};
use chain_block::{
    BuilderData, Cell, HashmapE, IBitstring, MsgAddressInt, SliceData, read_single_root_boc,
};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

pub const REGISTER_OPCODE: u32 = 0x5245_4731;
/// Representation hash and depth of the compiled contract. They are in
/// `crypto/smartcont/validator-registry-vectors.json`, and a test compares them.
pub const CODE_HASH: [u8; 32] = [
    0x48, 0x24, 0x29, 0x2a, 0xd8, 0x6e, 0xe7, 0x85, 0x60, 0x9e, 0x64, 0xd8, 0xdf, 0x0a, 0x2a, 0x81,
    0xd3, 0x58, 0xc3, 0x25, 0x31, 0xa1, 0x22, 0x1b, 0xc4, 0xa2, 0x83, 0xe0, 0x77, 0x1a, 0x04, 0x00,
];
pub const CODE_DEPTH: u16 = 11;
/// The deployments this release knows. A replacement gets the next salt.
pub const KNOWN_SALTS: [u32; 1] = [0];
const DATA_TAG: u8 = 2;
const MASTERCHAIN: i32 = -1;

/// The address of the deployment with `salt`: code and empty tables are fixed, so nothing on
/// the chain has to be trusted for it.
pub fn registry_address(salt: u32) -> anyhow::Result<MsgAddressInt> {
    let mut data = BuilderData::new();
    data.append_u8(DATA_TAG)?;
    data.append_u32(salt)?;
    data.append_u16(0)?;
    data.append_bit_zero()?; // no rows
    data.append_bit_zero()?; // no relays
    let data = data.into_cell()?;
    // The representation of a StateInit with code and data only: two references, 5 bits 00110.
    let mut state = vec![2u8, 1, 0x34];
    state.extend_from_slice(&CODE_DEPTH.to_be_bytes());
    state.extend_from_slice(&data.repr_depth().to_be_bytes());
    state.extend_from_slice(&CODE_HASH);
    state.extend_from_slice(data.repr_hash().as_slice());
    let id: [u8; 32] = Sha256::digest(&state).into();
    MsgAddressInt::with_params(MASTERCHAIN, id)
}

/// The deployment that configuration parameter 46 names, when this release knows it. The
/// caller sends only to the address returned, never to the one it was told.
pub fn known_registry(named: &[u8; 32]) -> anyhow::Result<MsgAddressInt> {
    for salt in KNOWN_SALTS {
        let address = registry_address(salt)?;
        if address.address().get_bytestring(0) == named {
            return Ok(address);
        }
    }
    anyhow::bail!(
        "configuration parameter 46 names -1:{}, which is not a validator registry this release \
         knows; nothing is sent there",
        hex::encode(named)
    )
}

/// The table of an account at [`registry_address`], after checking that it runs the contract.
pub fn registry_data(code_boc: &[u8], data_boc: &[u8]) -> anyhow::Result<Cell> {
    let code = read_single_root_boc(code_boc).context("the code of the validator registry")?;
    ensure!(code.repr_hash().as_slice() == &CODE_HASH, "the validator registry has another code");
    read_single_root_boc(data_boc).context("the data of the validator registry")
}

/// One row of the table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistryRow {
    /// Empty when only an operator was named.
    pub address: Option<SocketAddrV4>,
    pub operator: [u8; 32],
}

/// The row of a staking account in the registry's data, if it has one.
pub fn registry_row(
    data: Cell,
    validator_id: &MsgAddressInt,
) -> anyhow::Result<Option<RegistryRow>> {
    let mut data = SliceData::load_cell(data)?;
    ensure!(data.get_next_byte()? == DATA_TAG, "unknown version of the validator registry");
    let _salt = data.get_next_u32()?;
    let _count = data.get_next_u16()?;
    let rows = HashmapE::with_hashmap(256, data.get_next_dictionary()?);
    let _relays = data.get_next_dictionary()?;
    ensure!(data.is_empty_cell(), "unexpected data after the validator registry");
    let Some(mut row) = rows.get(validator_id.address().clone())? else {
        return Ok(None);
    };
    let ip = Ipv4Addr::from(row.get_next_u32()?);
    let port = row.get_next_u16()?;
    let operator = row.get_next_u256()?;
    ensure!(row.is_empty_cell(), "unexpected data after a row of the validator registry");
    let address =
        if ip.is_unspecified() && port == 0 { None } else { Some(SocketAddrV4::new(ip, port)) };
    Ok(Some(RegistryRow { address, operator }))
}

/// The body that writes one row. Without an address it is written as zeros. The contract
/// decides who may send it.
pub fn registration_body(
    query_id: u64,
    validator_id: &MsgAddressInt,
    operator: &MsgAddressInt,
    address: Option<SocketAddrV4>,
) -> anyhow::Result<Cell> {
    let (ip, port) = match address {
        Some(address) => {
            let ip = address.ip();
            ensure!(
                address.port() != 0 && !ip.is_unspecified(),
                "the registry refuses {address}: an address needs both an IP address and a port"
            );
            (*ip, address.port())
        }
        None => (Ipv4Addr::UNSPECIFIED, 0),
    };
    let mut body = BuilderData::new();
    body.append_u32(REGISTER_OPCODE)?;
    body.append_u64(query_id)?;
    for account in [validator_id, operator] {
        ensure!(
            account.workchain_id() == MASTERCHAIN,
            "the validator registry holds masterchain accounts only, not {account}"
        );
        body.append_raw(&account.address().get_bytestring(0), 256)?;
    }
    body.append_u32(u32::from(ip))?;
    body.append_u16(port)?;
    body.into_cell()
}

/// What a refusal by the contract means to the operator.
pub fn refusal(code: i32) -> &'static str {
    match code {
        9 => "the message has an unexpected shape",
        100 => "the registry does not know this operation",
        102 => "an address needs both an IP address and a port, or neither",
        103 | 105 => "the registry or a validator set has an unknown version",
        110 => "this wallet may not write the row: the owner has named another operator",
        113 => "the staking account is not in the current or the next validator set",
        114 => "the table is full",
        115 => "the sender is not on the masterchain",
        116 => "an operator can only name itself",
        120 | 121 => "the attached value is too low",
        _ => "the registry gave no known reason",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{HashmapType, write_boc};

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../../../crypto/smartcont/validator-registry-vectors.json"
        ))
        .expect("vectors")
    }

    fn account(byte: u8) -> MsgAddressInt {
        let mut id = [0; 32];
        id[0] = byte;
        MsgAddressInt::with_params(-1, id).expect("account")
    }

    /// The table of salt 0 with the given rows.
    fn table(rows: &[(u8, u8, Ipv4Addr, u16)]) -> Cell {
        let mut map = HashmapE::with_bit_len(256);
        for (validator, operator, ip, port) in rows {
            let mut row = BuilderData::new();
            row.append_u32(u32::from(*ip)).expect("ip");
            row.append_u16(*port).expect("port");
            row.append_raw(&account(*operator).address().get_bytestring(0), 256).expect("operator");
            map.set_builder(account(*validator).address().clone(), &row).expect("row");
        }
        let mut data = BuilderData::new();
        data.append_u8(DATA_TAG).expect("tag");
        data.append_u32(0).expect("salt");
        data.append_u16(u16::try_from(rows.len()).expect("count")).expect("count");
        data.append_bit_bool(!rows.is_empty()).expect("root");
        if let Some(root) = map.data() {
            data.checked_append_reference(root.clone()).expect("rows");
        }
        // Relays are there and are not looked at. A made-up cell shows both.
        data.append_bit_one().expect("relays");
        data.checked_append_reference(Cell::default()).expect("relays");
        data.into_cell().expect("table")
    }

    #[test]
    fn addresses_follow_from_the_compiled_contract() {
        let vectors = vectors();
        assert_eq!(vectors["code_hash"], hex::encode(CODE_HASH));
        assert_eq!(vectors["code_depth"], CODE_DEPTH);
        for state in vectors["initial_states"].as_array().expect("states") {
            let salt = u32::try_from(state["salt"].as_u64().expect("salt")).expect("salt");
            let address = registry_address(salt).expect("address");
            assert_eq!(state["address"], hex::encode(address.address().get_bytestring(0)));
        }
    }

    #[test]
    fn only_a_known_deployment_is_accepted() {
        let vectors = vectors();
        let id = |value: &serde_json::Value| -> [u8; 32] {
            hex::decode(value.as_str().expect("hex")).expect("hex").try_into().expect("32 bytes")
        };
        let known = id(&vectors["initial_states"][0]["address"]);
        assert_eq!(known_registry(&known).expect("known"), registry_address(0).expect("address"));
        // The same code with rows already in it, a salt of the future, and nothing at all.
        for other in [
            id(&vectors["prefilled_state"]["address"]),
            id(&vectors["initial_states"][1]["address"]),
            [0; 32],
        ] {
            let refused = known_registry(&other).expect_err("must be refused").to_string();
            assert!(refused.contains("not a validator registry"), "{refused}");
        }
    }

    #[test]
    fn the_message_is_the_one_the_contract_was_tested_with() {
        let vector = &vectors()["register"];
        let body = registration_body(
            7,
            &account(0x55),
            &account(0x66),
            Some("203.0.113.7:30303".parse().expect("address")),
        )
        .expect("body");
        assert_eq!(vector["body_hash"], hex::encode(body.repr_hash().as_slice()));
        assert_eq!(vector["bits"], body.bit_length());
    }

    #[test]
    fn a_message_without_an_address_carries_zeros() {
        let body = registration_body(1, &account(1), &account(2), None).expect("body");
        let mut body = SliceData::load_cell(body).expect("slice");
        body.move_by(32 + 64 + 512).expect("header");
        assert_eq!(body.get_next_u32().expect("ip"), 0);
        assert_eq!(body.get_next_u16().expect("port"), 0);
        assert!(body.is_empty_cell());
    }

    #[test]
    fn a_message_nobody_can_use_is_not_built() {
        for address in ["0.0.0.0:1", "8.8.8.8:0"] {
            let address = Some(address.parse().expect("address"));
            assert!(registration_body(1, &account(1), &account(2), address).is_err());
        }
        let other_chain = MsgAddressInt::with_params(0, [3; 32]).expect("account");
        assert!(registration_body(1, &other_chain, &account(2), None).is_err());
        assert!(registration_body(1, &account(1), &other_chain, None).is_err());
    }

    #[test]
    fn rows_are_read_as_the_contract_writes_them() {
        let data = table(&[
            (1, 11, Ipv4Addr::new(203, 0, 113, 7), 30303),
            (2, 12, Ipv4Addr::UNSPECIFIED, 0),
        ]);
        let row = registry_row(data.clone(), &account(1)).expect("row").expect("present");
        assert_eq!(row.address, Some("203.0.113.7:30303".parse().expect("address")));
        assert_eq!(row.operator[0], 11);
        let row = registry_row(data.clone(), &account(2)).expect("row").expect("present");
        assert_eq!((row.address, row.operator[0]), (None, 12));
        assert_eq!(registry_row(data, &account(3)).expect("row"), None);
        assert_eq!(registry_row(table(&[]), &account(1)).expect("row"), None);
    }

    #[test]
    fn malformed_data_is_an_error() {
        let mut data = BuilderData::new();
        data.append_u8(DATA_TAG - 1).expect("tag");
        assert!(registry_row(data.into_cell().expect("cell"), &account(1)).is_err());
        assert!(registry_row(Cell::default(), &account(1)).is_err());
        let mut long = BuilderData::from_cell(&table(&[])).expect("table");
        long.append_u8(0).expect("rest");
        assert!(registry_row(long.into_cell().expect("cell"), &account(1)).is_err());
    }

    #[test]
    fn another_code_is_refused() {
        let boc = write_boc(&table(&[])).expect("boc");
        let error = registry_data(&boc, &boc).expect_err("must be refused").to_string();
        assert!(error.contains("another code"), "{error}");
    }
}
