// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The validator registry (`crypto/smartcont/validator-registry.fc`): the addresses it can
//! have, its rows and the message that writes one. See `doc/validator-registry.md`.

use anyhow::{Context, ensure};
use chain_block::{
    BuilderData, Cell, HashmapE, HashmapType, IBitstring, MLDSA44_ALGORITHM_ID,
    MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID, MsgAddressInt, PqConsensusKey, SliceData, UInt256,
    pq_bytes::{pack_pq_bytes, unpack_pq_bytes},
    pq_elector::{CONFIG_PQ_VOTE_OP, config_vote_preimage},
    read_single_root_boc, write_boc,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddrV4},
};

pub const REGISTER_OPCODE: u32 = 0x5245_4731;
const SUBMIT_RELAY_CHANGE_OPCODE: u32 = 0x5245_4733;
const SET_RELAY_ADDRESS_OPCODE: u32 = 0x5245_4734;
const RELAY_CHANGE_TAG: u32 = 0x5245_4c31;
/// Only the file of a signature has it; the contract never sees it.
const RELAY_SIGNATURE_TAG: u32 = 0x5245_4c53;
/// A relay change can be carried out until this many seconds after it was written.
pub const RELAY_CHANGE_LIFETIME: u32 = 7 * 86400;
pub const MAX_RELAYS: usize = 16;
/// With the removed ones, whose rows stay until older files have expired.
pub const MAX_RELAY_ROWS: usize = 32;
/// The domain of a vote for a configuration proposal, which this signature shares.
const VOTE_CONTEXT: &[u8] = b"TOS-VALIDATOR-CONFIG-VOTE-v1";
/// The longest signature of a consensus suite, that of ML-DSA-87.
const MAX_SIGNATURE_BYTES: usize = 4627;
/// Representation hash and depth of the compiled contract. They are in
/// `crypto/smartcont/validator-registry-vectors.json`, and a test compares them.
pub const CODE_HASH: [u8; 32] = [
    0x33, 0x39, 0x68, 0x80, 0x7e, 0x12, 0xed, 0x8c, 0xd7, 0x9c, 0xb0, 0x3d, 0x4b, 0x90, 0x01, 0x33,
    0xaa, 0x6d, 0x45, 0xc2, 0x54, 0xe6, 0xe0, 0x40, 0x80, 0x5d, 0x5d, 0xa4, 0xd0, 0x0f, 0xd9, 0xf7,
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

/// Every deployment this release knows, with its salt, the newest last.
pub fn known_deployments() -> anyhow::Result<Vec<(u32, MsgAddressInt)>> {
    KNOWN_SALTS.iter().map(|salt| Ok((*salt, registry_address(*salt)?))).collect()
}

/// The deployment that configuration parameter 46 names, when this release knows it. The
/// caller sends only to the address returned, never to the one it was told.
pub fn known_registry(named: &[u8; 32]) -> anyhow::Result<MsgAddressInt> {
    for (_, address) in known_deployments()? {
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

/// The salt in the registry's data, which has to be of the version this release knows.
pub fn registry_salt(data: Cell) -> anyhow::Result<u32> {
    Ok(tables(data)?.0)
}

/// The registry's data: the salt, the rows of the validators, and the relays.
fn tables(data: Cell) -> anyhow::Result<(u32, HashmapE, HashmapE)> {
    let mut data = SliceData::load_cell(data)?;
    ensure!(data.get_next_byte()? == DATA_TAG, "unknown version of the validator registry");
    let salt = data.get_next_u32()?;
    let _count = data.get_next_u16()?;
    let rows = HashmapE::with_hashmap(256, data.get_next_dictionary()?);
    let relays = HashmapE::with_hashmap(256, data.get_next_dictionary()?);
    ensure!(data.is_empty_cell(), "unexpected data after the validator registry");
    Ok((salt, rows, relays))
}

fn next_address(slice: &mut SliceData) -> anyhow::Result<Option<SocketAddrV4>> {
    let ip = Ipv4Addr::from(slice.get_next_u32()?);
    let port = slice.get_next_u16()?;
    Ok((!ip.is_unspecified() || port != 0).then(|| SocketAddrV4::new(ip, port)))
}

/// Without an address it is written as zeros.
fn append_address(cell: &mut BuilderData, address: Option<SocketAddrV4>) -> anyhow::Result<()> {
    if let Some(address) = address {
        ensure!(
            address.port() != 0 && !address.ip().is_unspecified(),
            "the registry refuses {address}: an address needs both an IP address and a port"
        );
    }
    cell.append_u32(address.map_or(0, |address| u32::from(*address.ip())))?;
    cell.append_u16(address.map_or(0, |address| address.port()))?;
    Ok(())
}

/// The row of a staking account in the registry's data, if it has one.
pub fn registry_row(
    data: Cell,
    validator_id: &MsgAddressInt,
) -> anyhow::Result<Option<RegistryRow>> {
    let (_, rows, _) = tables(data)?;
    let Some(mut row) = rows.get(validator_id.address().clone())? else {
        return Ok(None);
    };
    let address = next_address(&mut row)?;
    let operator = row.get_next_u256()?;
    ensure!(row.is_empty_cell(), "unexpected data after a row of the validator registry");
    Ok(Some(RegistryRow { address, operator }))
}

/// The body that writes one row. The contract decides who may send it.
pub fn registration_body(
    query_id: u64,
    validator_id: &MsgAddressInt,
    operator: &MsgAddressInt,
    address: Option<SocketAddrV4>,
) -> anyhow::Result<Cell> {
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
    append_address(&mut body, address)?;
    body.into_cell()
}

/// One relay in the list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayRow {
    pub address: Option<SocketAddrV4>,
    /// Empty for a relay that was removed. Its row stays until older files have expired.
    pub operator: Option<[u8; 32]>,
    /// When the change was written that the validators signed last.
    pub changed_at: u32,
}

/// The list of relays in the registry's data, by ADNL id.
pub fn relay_rows(data: Cell) -> anyhow::Result<BTreeMap<[u8; 32], RelayRow>> {
    let (_, _, relays) = tables(data)?;
    let mut rows = BTreeMap::new();
    relays.iterate_slices(|mut key, mut row| {
        let address = next_address(&mut row)?;
        let operator = Some(row.get_next_u256()?).filter(|operator| operator != &[0; 32]);
        let changed_at = row.get_next_u32()?;
        ensure!(row.is_empty_cell(), "unexpected data after a relay in the validator registry");
        rows.insert(key.get_next_u256()?, RelayRow { address, operator, changed_at });
        Ok(true)
    })?;
    Ok(rows)
}

/// The file that validators sign to change one relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayChange {
    pub registry: [u8; 32],
    pub created_at: u32,
    pub adnl_id: [u8; 32],
    /// Empty to remove the relay.
    pub operator: Option<[u8; 32]>,
    pub address: Option<SocketAddrV4>,
}

impl RelayChange {
    pub fn to_cell(&self) -> anyhow::Result<Cell> {
        ensure!(self.adnl_id != [0; 32], "a relay change needs the ADNL id of the relay");
        ensure!(self.operator != Some([0; 32]), "the operator of a relay cannot be zero");
        ensure!(
            self.operator.is_some() || self.address.is_none(),
            "a relay change without an operator removes the relay and cannot give an address"
        );
        let mut cell = BuilderData::new();
        cell.append_u32(RELAY_CHANGE_TAG)?;
        cell.append_raw(&self.registry, 256)?;
        cell.append_u32(self.created_at)?;
        cell.append_raw(&self.adnl_id, 256)?;
        cell.append_raw(&self.operator.unwrap_or_default(), 256)?;
        append_address(&mut cell, self.address)?;
        cell.into_cell()
    }

    pub fn to_boc(&self) -> anyhow::Result<Vec<u8>> {
        write_boc(&self.to_cell()?)
    }

    /// Reads a file. What is not exactly a relay change is refused, so the hash that is
    /// signed is that of the content that is shown.
    pub fn from_boc(boc: &[u8]) -> anyhow::Result<Self> {
        let cell = read_single_root_boc(boc).context("not a relay change")?;
        let mut slice = SliceData::load_cell(cell.clone())?;
        ensure!(
            slice.get_next_u32().ok() == Some(RELAY_CHANGE_TAG),
            "not a relay change: the file has another content"
        );
        let mut read = || -> anyhow::Result<Self> {
            Ok(Self {
                registry: slice.get_next_u256()?,
                created_at: slice.get_next_u32()?,
                adnl_id: slice.get_next_u256()?,
                operator: Some(slice.get_next_u256()?).filter(|operator| operator != &[0; 32]),
                address: next_address(&mut slice)?,
            })
        };
        let change = read().context("the relay change is cut off")?;
        ensure!(
            change.to_cell()?.repr_hash() == cell.repr_hash(),
            "the relay change contains more than this release knows"
        );
        Ok(change)
    }

    pub fn hash(&self) -> anyhow::Result<UInt256> {
        Ok(self.to_cell()?.repr_hash())
    }
}

/// The signature of one validator for a relay change, with what else was signed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelaySignature {
    pub change: UInt256,
    pub validator_id: UInt256,
    /// The validator set at that time and the position in it.
    pub signed_set: UInt256,
    pub signed_idx: u16,
    pub signature: Vec<u8>,
}

impl RelaySignature {
    /// Takes the signature out of the vote that a node makes for the hash of a change.
    pub fn from_vote(
        vote: &[u8],
        validator_id: UInt256,
        signed_set: UInt256,
    ) -> anyhow::Result<Self> {
        let mut vote = SliceData::load_cell(read_single_root_boc(vote)?)?;
        ensure!(vote.get_next_u32()? == CONFIG_PQ_VOTE_OP, "the node's answer is not a vote");
        let _query_id = vote.get_next_u64()?;
        let signed_idx = vote.get_next_u16()?;
        let change = vote.get_next_u256()?.into();
        let signature = unpack_pq_bytes(&vote.checked_drain_reference()?, MAX_SIGNATURE_BYTES)?;
        Ok(Self { change, validator_id, signed_set, signed_idx, signature })
    }

    pub fn to_boc(&self) -> anyhow::Result<Vec<u8>> {
        let mut cell = BuilderData::new();
        cell.append_u32(RELAY_SIGNATURE_TAG)?;
        cell.append_raw(self.change.as_slice(), 256)?;
        cell.append_raw(self.validator_id.as_slice(), 256)?;
        cell.append_raw(self.signed_set.as_slice(), 256)?;
        cell.append_u16(self.signed_idx)?;
        cell.checked_append_reference(pack_pq_bytes(&self.signature, MAX_SIGNATURE_BYTES)?)?;
        write_boc(&cell.into_cell()?)
    }

    pub fn from_boc(boc: &[u8]) -> anyhow::Result<Self> {
        let mut slice = SliceData::load_cell(read_single_root_boc(boc)?)?;
        ensure!(slice.get_next_u32()? == RELAY_SIGNATURE_TAG, "not a signature for a relay change");
        let signature = Self {
            change: slice.get_next_u256()?.into(),
            validator_id: slice.get_next_u256()?.into(),
            signed_set: slice.get_next_u256()?.into(),
            signed_idx: slice.get_next_u16()?,
            signature: unpack_pq_bytes(&slice.checked_drain_reference()?, MAX_SIGNATURE_BYTES)?,
        };
        ensure!(slice.is_empty_cell(), "unexpected data after the signature");
        Ok(signature)
    }

    /// Whether it is right under the key the validator has now, as the contract checks it.
    pub fn is_right(&self, network: i32, key: &PqConsensusKey) -> bool {
        let signed = config_vote_preimage(
            network,
            &self.signed_set,
            &self.validator_id,
            self.signed_idx,
            &self.change,
        );
        macro_rules! verify {
            ($suite:ident) => {{
                use fips204::traits::{SerDes, Verifier};
                match (key.public_key.as_slice().try_into(), self.signature.as_slice().try_into()) {
                    (Ok(key), Ok(signature)) => fips204::$suite::PublicKey::try_from_bytes(key)
                        .is_ok_and(|key| key.verify(&signed, &signature, VOTE_CONTEXT)),
                    _ => false,
                }
            }};
        }
        match key.algorithm_id {
            MLDSA44_ALGORITHM_ID => verify!(ml_dsa_44),
            MLDSA65_ALGORITHM_ID => verify!(ml_dsa_65),
            MLDSA87_ALGORITHM_ID => verify!(ml_dsa_87),
            _ => false,
        }
    }
}

/// The body that submits a change with signatures by the present position of the validators.
pub fn relay_submission_body(
    query_id: u64,
    change: &RelayChange,
    signatures: &BTreeMap<u16, RelaySignature>,
) -> anyhow::Result<Cell> {
    let mut entries = HashmapE::with_bit_len(16);
    for (position, signature) in signatures {
        let mut entry = BuilderData::new();
        entry.append_raw(signature.signed_set.as_slice(), 256)?;
        entry.append_u16(signature.signed_idx)?;
        let bytes = pack_pq_bytes(&signature.signature, MAX_SIGNATURE_BYTES)?;
        entry.checked_append_reference(bytes)?;
        let mut key = BuilderData::new();
        key.append_u16(*position)?;
        entries.set_builder(SliceData::load_builder(key)?, &entry)?;
    }
    let mut body = BuilderData::new();
    body.append_u32(SUBMIT_RELAY_CHANGE_OPCODE)?;
    body.append_u64(query_id)?;
    body.checked_append_reference(change.to_cell()?)?;
    body.append_bit_bool(entries.data().is_some())?;
    if let Some(root) = entries.data() {
        body.checked_append_reference(root.clone())?;
    }
    body.into_cell()
}

/// The body with which the operator of a relay changes its address.
pub fn relay_address_body(
    query_id: u64,
    adnl_id: &[u8; 32],
    address: Option<SocketAddrV4>,
) -> anyhow::Result<Cell> {
    let mut body = BuilderData::new();
    body.append_u32(SET_RELAY_ADDRESS_OPCODE)?;
    body.append_u64(query_id)?;
    body.append_raw(adnl_id, 256)?;
    append_address(&mut body, address)?;
    body.into_cell()
}

/// What a refusal by the contract means to the operator.
pub fn refusal(code: i32) -> &'static str {
    match code {
        9 => {
            "the message has an unexpected shape, or a signature does not fit the present \
             validator set, which may just have changed"
        }
        100 => "the registry does not know this operation",
        102 => "an address needs both an IP address and a port, or neither",
        103 | 105 => "the registry or a validator set has an unknown version",
        63 | 104 => "the relay change has an unexpected content",
        106 => "the relay change is for another registry",
        107 => "the relay change has expired, or is not valid yet",
        108 => "a relay change that is as new or newer has already been carried out",
        109 | 111 => {
            "a signature does not fit the present validator set, which may just have changed"
        }
        110 => "this wallet may not write the row: the registry names another operator",
        112 => {
            "the validators that signed have too little weight in the present set, which may \
             just have changed"
        }
        113 => "the staking account is not in the current or the next validator set",
        114 => "the table is full",
        115 => "the sender is not on the masterchain",
        116 => "an operator can only name itself",
        117 => "the list of relays is full",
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
        // Relays are there and are not looked at for a row. A made-up cell shows both.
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

    fn id(value: &serde_json::Value) -> [u8; 32] {
        hex::decode(value.as_str().expect("hex")).expect("hex").try_into().expect("32 bytes")
    }

    /// The change of the vectors.
    fn change(vectors: &serde_json::Value) -> RelayChange {
        let relay = &vectors["relay"];
        RelayChange {
            registry: id(&vectors["initial_states"][0]["address"]),
            created_at: u32::try_from(relay["created_at"].as_u64().expect("time")).expect("time"),
            adnl_id: id(&relay["adnl_id"]),
            operator: Some(id(&relay["operator"])),
            address: Some(relay["address"].as_str().expect("text").parse().expect("address")),
        }
    }

    #[test]
    fn the_messages_for_relays_are_those_the_contract_was_tested_with() {
        let vectors = vectors();
        let relay = &vectors["relay"];
        let change = change(&vectors);
        assert_eq!(relay["change_hash"], hex::encode(change.hash().expect("hash")));
        assert_eq!(relay["change_bits"], change.to_cell().expect("cell").bit_length());
        let boc = change.to_boc().expect("boc");
        assert_eq!(RelayChange::from_boc(&boc).expect("change"), change);
        let created_at = change.created_at + 1;
        let removal = RelayChange { created_at, operator: None, address: None, ..change };
        assert_eq!(relay["removal_hash"], hex::encode(removal.hash().expect("hash")));
        let boc = removal.to_boc().expect("boc");
        assert_eq!(RelayChange::from_boc(&boc).expect("removal"), removal);

        let number = |name: &str| u16::try_from(relay[name].as_u64().expect("n")).expect("n");
        let signature = RelaySignature {
            change: change.hash().expect("hash"),
            validator_id: [1; 32].into(),
            signed_set: id(&relay["signed_set"]).into(),
            signed_idx: number("signed_idx"),
            signature: vec![0x99],
        };
        let boc = signature.to_boc().expect("boc");
        assert_eq!(RelaySignature::from_boc(&boc).expect("signature"), signature);
        let signatures = BTreeMap::from([(number("position"), signature)]);
        let body = relay_submission_body(7, &change, &signatures).expect("body");
        assert_eq!(relay["submission_hash"], hex::encode(body.repr_hash()));
        let body = relay_address_body(7, &change.adnl_id, change.address).expect("body");
        assert_eq!(relay["set_address_hash"], hex::encode(body.repr_hash()));
    }

    #[test]
    fn a_change_is_read_as_a_whole_or_not_at_all() {
        let change = change(&vectors());
        let cell = change.to_cell().expect("cell");
        let refused = |cell: BuilderData| {
            let boc = write_boc(&cell.into_cell().expect("cell")).expect("boc");
            format!("{:#}", RelayChange::from_boc(&boc).expect_err("must be refused"))
        };
        let mut long = BuilderData::from_cell(&cell).expect("cell");
        long.append_bit_zero().expect("bit");
        assert!(refused(long).contains("more than this release knows"));
        let mut with_reference = BuilderData::from_cell(&cell).expect("cell");
        with_reference.checked_append_reference(Cell::default()).expect("reference");
        assert!(refused(with_reference).contains("more than this release knows"));
        // A proposal for the configuration, which is signed in the same way.
        let mut proposal = BuilderData::new();
        proposal.append_u8(0xf3).expect("tag");
        proposal.append_raw(&[1; 100], 800).expect("rest");
        assert!(refused(proposal).contains("another content"));
        let mut short = BuilderData::new();
        short.append_u32(RELAY_CHANGE_TAG).expect("tag");
        assert!(refused(short).contains("cut off"));
        // Only one of the address and the port; no relay; a removal with an address.
        for (adnl_id, operator, ip, port) in
            [(7, 6, 1, 0), (7, 6, 0, 1), (0, 6, 1, 1), (7, 0, 1, 1)]
        {
            let mut cell = BuilderData::new();
            cell.append_u32(RELAY_CHANGE_TAG).expect("tag");
            cell.append_raw(&change.registry, 256).expect("registry");
            cell.append_u32(1).expect("time");
            cell.append_raw(&[adnl_id; 32], 256).expect("relay");
            cell.append_raw(&[operator; 32], 256).expect("operator");
            cell.append_u32(ip).expect("ip");
            cell.append_u16(port).expect("port");
            refused(cell);
        }
        assert!(RelayChange::from_boc(b"").is_err());
        let boc = change.to_boc().expect("boc");
        for end in 0..boc.len() {
            assert!(RelayChange::from_boc(&boc[..end]).is_err(), "{end} bytes");
        }
    }

    #[test]
    fn every_refusal_of_a_relay_change_has_its_text() {
        let mut texts = std::collections::BTreeSet::new();
        for code in [104, 106, 107, 108, 109, 110, 112, 115, 117, 120] {
            assert_ne!(refusal(code), refusal(-1), "{code}");
            assert!(texts.insert(refusal(code)), "{code}");
        }
        // What a change of the validator set after the counting can lead to.
        for code in [9, 109, 111, 112] {
            assert!(refusal(code).contains("may just have changed"), "{code}");
        }
    }

    #[test]
    fn a_signature_file_is_read_as_a_whole_or_not_at_all() {
        let id = UInt256::from([1; 32]);
        let signature = RelaySignature {
            change: id.clone(),
            validator_id: id.clone(),
            signed_set: id,
            signed_idx: 3,
            signature: vec![9; 300],
        };
        let boc = signature.to_boc().expect("boc");
        let cell = read_single_root_boc(&boc).expect("cell");
        let mut long = BuilderData::from_cell(&cell).expect("cell");
        long.append_bit_zero().expect("bit");
        let boc = write_boc(&long.into_cell().expect("cell")).expect("boc");
        assert!(RelaySignature::from_boc(&boc).is_err());
        assert!(RelaySignature::from_boc(&change(&vectors()).to_boc().expect("boc")).is_err());
        let long = RelaySignature { signature: vec![9; MAX_SIGNATURE_BYTES + 1], ..signature };
        assert!(long.to_boc().is_err());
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
