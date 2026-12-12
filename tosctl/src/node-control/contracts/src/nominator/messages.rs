/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use anyhow::Context;
use chain_block::{BuilderData, Cell, Coins, IBitstring, MsgAddressInt, Serializable, pq_bytes};

#[cfg(test)]
const MLDSA44_SIGNATURE_BYTES: usize = 2420;
#[cfg(test)]
const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;

/// Opcodes for single-nominator contract messages
pub mod opcodes {
    /// Withdraw funds to owner's wallet
    pub const WITHDRAW: u32 = 0x1000;
    /// Change the validator address
    pub const CHANGE_VALIDATOR_ADDRESS: u32 = 0x1001;
    /// Send arbitrary message from nominator contract (emergency)
    pub const SEND_RAW_MSG: u32 = 0x7702;
    /// Upgrade nominator contract code (emergency)
    pub const UPGRADE: u32 = 0x9903;
    /// Send new stake to the elector
    pub const NEW_STAKE: u32 = 0x4e73744b;
    /// Recover stake from the elector
    pub const RECOVER_STAKE: u32 = 0x47657424;
}

/// Parameters for new stake message
#[derive(Debug, Clone)]
pub struct NewStakeParams<'a> {
    /// Consensus algorithm ID carried in the stake message.
    pub algorithm_id: u16,
    /// Query ID for the message (must be > 0)
    pub query_id: u64,
    /// Stake amount in nanotos
    pub stake_amount: u64,
    /// Consensus public key; never a key-hash prefix.
    pub validator_pubkey: &'a [u8],
    /// Elections id fetched from elector
    pub stake_at: u32,
    /// Max factor for stake
    pub max_factor: u32,
    /// ADNL address (256 bits)
    pub adnl_addr: &'a [u8],
    /// Consensus signature of the stake authorization
    pub signature: &'a [u8],
}

fn build_coins(amount: u64) -> anyhow::Result<BuilderData> {
    let coins = Coins::new(amount);
    let mut builder = BuilderData::new();
    coins.write_to(&mut builder)?;
    Ok(builder)
}

/// Build withdraw message body
///
/// Allows owner to withdraw funds from the contract.
/// The contract will leave MIN_TOS_FOR_STORAGE (1 TOS) in the contract.
pub fn withdraw(query_id: u64, amount: u64) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder
        .append_u32(opcodes::WITHDRAW)?
        .append_u64(query_id)?
        .append_builder(&build_coins(amount)?)?;
    builder.into_cell()
}

/// Build change validator address message body
///
/// Allows owner to change the validator address.
/// Used when validator private key is compromised.
pub fn change_validator(
    query_id: u64,
    new_validator_address: &MsgAddressInt,
) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder.append_u32(opcodes::CHANGE_VALIDATOR_ADDRESS)?.append_u64(query_id)?;
    new_validator_address.write_to(&mut builder)?;
    builder.into_cell()
}

/// Build send raw message body
///
/// Emergency safeguard allowing owner to send arbitrary messages
/// as the nominator contract.
pub fn raw_msg(query_id: u64, mode: u8, msg: Cell) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder
        .append_u32(opcodes::SEND_RAW_MSG)?
        .append_u64(query_id)?
        .append_u8(mode)?
        .checked_append_reference(msg)?;
    builder.into_cell()
}

/// Build upgrade message body
///
/// Emergency safeguard to upgrade nominator contract code.
/// Should never need to use this under normal conditions.
pub fn upgrade(query_id: u64, new_code: Cell) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder
        .append_u32(opcodes::UPGRADE)?
        .append_u64(query_id)?
        .checked_append_reference(new_code)?;
    builder.into_cell()
}

/// Appends the stake fields the elector parses after `op` and `query_id`: algorithm
/// id, ^public key, stake_at, max_factor, ADNL address, ^signature. A pool forwards
/// these bits unchanged, so both the pool and the direct body end with them.
fn append_stake_fields(builder: &mut BuilderData, params: &NewStakeParams) -> anyhow::Result<()> {
    let (key_bytes, signature_bytes) = chain_block::consensus_suite_lengths(params.algorithm_id)
        .with_context(|| format!("unsupported PQ stake algorithm {}", params.algorithm_id))?;
    let suite = match params.algorithm_id {
        chain_block::MLDSA44_ALGORITHM_ID => "ML-DSA-44",
        chain_block::MLDSA65_ALGORITHM_ID => "ML-DSA-65",
        chain_block::MLDSA87_ALGORITHM_ID => "ML-DSA-87",
        _ => "PQ",
    };
    anyhow::ensure!(
        params.validator_pubkey.len() == key_bytes,
        "a stake authorization needs an {suite} public key of {key_bytes} bytes, not {}",
        params.validator_pubkey.len()
    );
    anyhow::ensure!(
        params.adnl_addr.len() == 32,
        "a stake ADNL address is 32 bytes, not {}",
        params.adnl_addr.len()
    );
    anyhow::ensure!(
        params.signature.len() == signature_bytes,
        "a stake authorization is signed with {suite}, which is {signature_bytes} bytes, and this signature is {}",
        params.signature.len()
    );
    let public_key_cell = pq_bytes::pack_pq_bytes(params.validator_pubkey, key_bytes)?;
    let signature_cell = pq_bytes::pack_pq_bytes(params.signature, signature_bytes)?;
    builder
        .append_u16(params.algorithm_id)?
        .checked_append_reference(public_key_cell)?
        .append_u32(params.stake_at)?
        .append_u32(params.max_factor)?
        .append_raw(params.adnl_addr, 256)?
        .checked_append_reference(signature_cell)?;
    Ok(())
}

/// Build new stake message body for a nominator pool
///
/// The pool reads the stake amount, checks the remaining fields with
/// `check_new_stake_msg`, and forwards them to the elector unchanged.
pub fn new_stake(params: &NewStakeParams) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder
        .append_u32(opcodes::NEW_STAKE)?
        .append_u64(params.query_id)?
        .append_builder(&build_coins(params.stake_amount)?)?;
    append_stake_fields(&mut builder, params)?;
    builder.into_cell()
}

/// Build new stake message body sent by a wallet straight to the elector
///
/// The stake is the message value, so the body carries no amount.
pub fn elector_new_stake(params: &NewStakeParams) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder.append_u32(opcodes::NEW_STAKE)?.append_u64(params.query_id)?;
    append_stake_fields(&mut builder, params)?;
    builder.into_cell()
}

/// Build recover stake message body
///
/// Recovers stake from elector of previous validation cycle.
pub fn recover_stake(query_id: u64) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder.append_u32(opcodes::RECOVER_STAKE)?.append_u64(query_id)?;
    builder.into_cell()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{Deserializable, SliceData};

    #[test]
    fn test_build_withdraw_message() {
        let query_id = 12345u64;
        let amount = 1_000_000_000u64;

        let cell = withdraw(query_id, amount).unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let opcode = slice.get_next_u32().unwrap();
        assert_eq!(opcode, opcodes::WITHDRAW);

        let parsed_query_id = slice.get_next_u64().unwrap();
        assert_eq!(parsed_query_id, query_id);

        let coins = Coins::construct_from(&mut slice).unwrap();
        assert_eq!(coins.as_u128(), amount as u128);
    }

    #[test]
    fn test_build_change_validator_message() {
        let query_id = 67890u64;
        let new_validator = MsgAddressInt::with_standart(None, -1, [0xABu8; 32].into()).unwrap();

        let cell = change_validator(query_id, &new_validator).unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let opcode = slice.get_next_u32().unwrap();
        assert_eq!(opcode, opcodes::CHANGE_VALIDATOR_ADDRESS);

        let parsed_query_id = slice.get_next_u64().unwrap();
        assert_eq!(parsed_query_id, query_id);

        let parsed_addr = MsgAddressInt::construct_from(&mut slice).unwrap();
        assert_eq!(parsed_addr, new_validator);
    }

    #[test]
    fn test_build_send_raw_msg() {
        let query_id = 11111u64;
        let mode = 64u8;

        let mut msg_builder = BuilderData::new();
        msg_builder.append_u32(0xDEADBEEF).unwrap();
        let msg = msg_builder.into_cell().unwrap();

        let cell = raw_msg(query_id, mode, msg.clone()).unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let opcode = slice.get_next_u32().unwrap();
        assert_eq!(opcode, opcodes::SEND_RAW_MSG);

        let parsed_query_id = slice.get_next_u64().unwrap();
        assert_eq!(parsed_query_id, query_id);

        let parsed_mode = slice.get_next_byte().unwrap();
        assert_eq!(parsed_mode, mode);

        let ref_cell = slice.checked_drain_reference().unwrap();
        assert_eq!(ref_cell.repr_hash(), msg.repr_hash());
    }

    #[test]
    fn test_build_upgrade_message() {
        let query_id = 22222u64;

        let mut code_builder = BuilderData::new();
        code_builder.append_u32(0xCAFEBABE).unwrap();
        let new_code = code_builder.into_cell().unwrap();

        let cell = upgrade(query_id, new_code.clone()).unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let opcode = slice.get_next_u32().unwrap();
        assert_eq!(opcode, opcodes::UPGRADE);

        let parsed_query_id = slice.get_next_u64().unwrap();
        assert_eq!(parsed_query_id, query_id);

        let ref_cell = slice.checked_drain_reference().unwrap();
        assert_eq!(ref_cell.repr_hash(), new_code.repr_hash());
    }

    fn stake_params(signature: &[u8]) -> NewStakeParams<'_> {
        NewStakeParams {
            algorithm_id: 1,
            query_id: 33333u64,
            stake_amount: 10_000_000_000_000u64,
            validator_pubkey: &[0x11u8; MLDSA44_PUBLIC_KEY_BYTES],
            stake_at: 1700000000u32,
            max_factor: 65536u32,
            adnl_addr: &[0x22u8; 32],
            signature,
        }
    }

    /// Reads the fields the elector parses, in its order, and checks nothing is left.
    /// The pool parses the same fields without interpreting them, so a transposition
    /// of two fixed-width fields is caught only by this value round trip.
    fn assert_elector_fields(slice: &mut SliceData, params: &NewStakeParams) {
        assert_eq!(slice.get_next_u16().unwrap(), params.algorithm_id);
        let key_cell = slice.checked_drain_reference().unwrap();
        assert_eq!(
            pq_bytes::unpack_pq_bytes(&key_cell, params.validator_pubkey.len()).unwrap(),
            params.validator_pubkey
        );
        assert_eq!(slice.get_next_u32().unwrap(), params.stake_at);
        assert_eq!(slice.get_next_u32().unwrap(), params.max_factor);
        assert_eq!(slice.get_next_bits(256).unwrap(), params.adnl_addr.to_vec());
        let sig_cell = slice.checked_drain_reference().unwrap();
        assert_eq!(
            pq_bytes::unpack_pq_bytes(&sig_cell, params.signature.len()).unwrap(),
            params.signature
        );
        assert_eq!(slice.remaining_bits(), 0);
        assert_eq!(slice.remaining_references(), 0);
    }

    #[test]
    fn test_build_new_stake_message() {
        let signature = vec![0x33u8; MLDSA44_SIGNATURE_BYTES];
        let params = stake_params(&signature);
        let mut slice = SliceData::load_cell(new_stake(&params).unwrap()).unwrap();
        assert_eq!(slice.get_next_u32().unwrap(), opcodes::NEW_STAKE);
        assert_eq!(slice.get_next_u64().unwrap(), params.query_id);
        let coins = Coins::construct_from(&mut slice).unwrap();
        assert_eq!(coins.as_u128(), params.stake_amount as u128);
        assert_elector_fields(&mut slice, &params);
    }

    #[test]
    fn test_build_elector_new_stake_message_has_no_amount() {
        let signature = vec![0x33u8; MLDSA44_SIGNATURE_BYTES];
        let params = stake_params(&signature);
        let mut slice = SliceData::load_cell(elector_new_stake(&params).unwrap()).unwrap();
        assert_eq!(slice.get_next_u32().unwrap(), opcodes::NEW_STAKE);
        assert_eq!(slice.get_next_u64().unwrap(), params.query_id);
        assert_elector_fields(&mut slice, &params);
    }

    #[test]
    fn test_mldsa87_stake_round_trip() {
        let params = NewStakeParams {
            algorithm_id: chain_block::MLDSA87_ALGORITHM_ID,
            validator_pubkey: &[0x21; 2592],
            signature: &[0x64; 4627],
            ..stake_params(&[])
        };
        let mut slice = SliceData::load_cell(elector_new_stake(&params).unwrap()).unwrap();
        assert_eq!(slice.get_next_u32().unwrap(), opcodes::NEW_STAKE);
        assert_eq!(slice.get_next_u64().unwrap(), params.query_id);
        assert_elector_fields(&mut slice, &params);
    }

    #[test]
    fn test_mldsa65_pool_stake_round_trip_and_diagnostic() {
        let mut params = NewStakeParams {
            algorithm_id: chain_block::MLDSA65_ALGORITHM_ID,
            validator_pubkey: &[0x21; 1952],
            signature: &[0x64; 3309],
            ..stake_params(&[])
        };
        let mut slice = SliceData::load_cell(new_stake(&params).unwrap()).unwrap();
        assert_eq!(slice.get_next_u32().unwrap(), opcodes::NEW_STAKE);
        assert_eq!(slice.get_next_u64().unwrap(), params.query_id);
        let coins = Coins::construct_from(&mut slice).unwrap();
        assert_eq!(coins.as_u128(), u128::from(params.stake_amount));
        assert_elector_fields(&mut slice, &params);

        params.signature = &[0x64; 4627];
        let error = new_stake(&params).unwrap_err().to_string();
        assert!(error.contains("ML-DSA-65, which is 3309 bytes"), "{error}");
    }

    #[test]
    fn test_new_stake_refuses_classical_signature_before_building() {
        let params = NewStakeParams {
            algorithm_id: 1,
            query_id: 1,
            stake_amount: 1,
            validator_pubkey: &[0x11; MLDSA44_PUBLIC_KEY_BYTES],
            stake_at: 1,
            max_factor: 65536,
            adnl_addr: &[0x22; 32],
            signature: &[0x33; 64],
        };

        let error = new_stake(&params).unwrap_err().to_string();
        assert!(error.contains("ML-DSA-44"), "wrong refusal: {error}");
        assert!(error.contains("2420"), "wrong refusal: {error}");
        assert!(error.contains("64"), "wrong refusal: {error}");
    }

    #[test]
    fn test_new_stake_refuses_truncated_public_key() {
        let signature = vec![0x33; MLDSA44_SIGNATURE_BYTES];
        let params = NewStakeParams {
            algorithm_id: 1,
            query_id: 1,
            stake_amount: 1,
            validator_pubkey: &[0x11; 32],
            stake_at: 1,
            max_factor: 65536,
            adnl_addr: &[0x22; 32],
            signature: &signature,
        };
        let error = new_stake(&params).unwrap_err().to_string();
        assert!(error.contains("ML-DSA-44 public key"), "wrong refusal: {error}");
        assert!(error.contains("1312"), "wrong refusal: {error}");
        assert!(error.contains("32"), "wrong refusal: {error}");
    }

    #[test]
    fn test_build_recover_stake_message() {
        let query_id = 44444u64;

        let cell = recover_stake(query_id).unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let opcode = slice.get_next_u32().unwrap();
        assert_eq!(opcode, opcodes::RECOVER_STAKE);

        let parsed_query_id = slice.get_next_u64().unwrap();
        assert_eq!(parsed_query_id, query_id);

        assert_eq!(slice.remaining_bits(), 0);
    }

    #[test]
    fn test_build_coins_helper() {
        let amount = 5_000_000_000u64;

        let builder = build_coins(amount).unwrap();
        let cell = builder.into_cell().unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let coins = Coins::construct_from(&mut slice).unwrap();
        assert_eq!(coins.as_u128(), amount as u128);
    }

    #[test]
    fn test_build_coins_zero() {
        let amount = 0u64;

        let builder = build_coins(amount).unwrap();
        let cell = builder.into_cell().unwrap();
        let mut slice = SliceData::load_cell(cell).unwrap();

        let coins = Coins::construct_from(&mut slice).unwrap();
        assert_eq!(coins.as_u128(), 0);
    }
}
