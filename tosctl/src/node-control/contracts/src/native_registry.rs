/*
 * Copyright (C) 2025-2026  TOS Network.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Controller policies for the TOS Native Service Registry
//! (`crypto/smartcont/native-registry-code.fc`).
//!
//! A controller is an ML-DSA-44 public key. The registry identifies it by its
//! key id, SHA-256 over `TOS-PQ-CONSENSUS-KEY-v1`, the suite number 1 as two
//! little-endian bytes and the 1,312 key bytes, and stores the key itself as
//! `len:uint32 ^chain`, a chain of full 127-byte cells ending in a non-empty
//! one.
//!
//! [`build_policy`] refuses, before anything is signed or sent, every policy
//! the contract's admission check would refuse for its shape: a policy is
//! stored only after the contract has walked it and checked a signature from
//! every controller, so a policy that cannot be admitted would only burn the
//! relayer's gas. The contract remains the authority; this is an early,
//! explanatory refusal of the same rules.

use anyhow::{Result, anyhow, bail};
use chain_block::{BuilderData, Cell, IBitstring};
use sha2::{Digest, Sha256};

/// The widest policy the registry admits.
///
/// Every operation that walks a policy -- registration, a policy update from
/// one maximum-width policy to another, recovery initiation and completion,
/// and capability authorization -- has been measured at this width and stays
/// at or below [`NATIVE_REGISTRY_GAS_CEILING`]; a disjoint update or recovery
/// initiation carrying two maximum-width signature sets also fits one relayed
/// external message. The contract refuses a wider policy wherever one enters
/// storage (exit [`NATIVE_REGISTRY_ERR_POLICY_TOO_WIDE`]).
pub const NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS: usize = 8;

/// Compute gas one basechain transaction may use (genesis ConfigParam 21).
/// The registry runs in workchain 0 only.
pub const NATIVE_REGISTRY_TRANSACTION_GAS_LIMIT: u64 = 2_000_000;

/// The gas every policy-walking path must stay within at the maximum width.
/// Fixed, rather than a share of [`NATIVE_REGISTRY_TRANSACTION_GAS_LIMIT`], so
/// that a raised network limit cannot quietly widen what the registry admits.
pub const NATIVE_REGISTRY_GAS_CEILING: u64 = 800_000;

/// Exit code of a policy wider than [`NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS`].
pub const NATIVE_REGISTRY_ERR_POLICY_TOO_WIDE: i32 = 2215;

/// Exit code of a delegation add or withdrawal whose expected epoch is not the
/// Agent's current authorization epoch.
pub const NATIVE_REGISTRY_ERR_EPOCH_MISMATCH: i32 = 2216;

/// Exit code of a policy update, recovery completion or tombstone on an Agent
/// whose authorization epoch is already `u64::MAX`.
pub const NATIVE_REGISTRY_ERR_EPOCH_EXHAUSTED: i32 = 2217;

/// Exit code of an add or withdrawal of a digest already withdrawn in this epoch.
pub const NATIVE_REGISTRY_ERR_WITHDRAWN_DIGEST: i32 = 2218;

/// Exit code of an add while the epoch's live or admitted count is full.
pub const NATIVE_REGISTRY_ERR_CAPACITY_FULL: i32 = 2219;

/// Exit code of a withdrawal of a digest this epoch never admitted.
pub const NATIVE_REGISTRY_ERR_DIGEST_NOT_LIVE: i32 = 2220;

/// Largest weight one controller may carry.
pub const NATIVE_REGISTRY_MAX_CONTROLLER_WEIGHT: u32 = 1_000_000;

/// Longest recovery timelock, in seconds.
pub const NATIVE_REGISTRY_MAX_RECOVERY_TIMELOCK: u64 = 31_536_000;

/// Length of an ML-DSA-44 public key, the one admitted controller suite.
pub const NATIVE_REGISTRY_PUBLIC_KEY_BYTES: usize = 1312;

/// Length of an ML-DSA-44 signature.
pub const NATIVE_REGISTRY_SIGNATURE_BYTES: usize = 2420;

/// The ML-DSA-44 context every registry signature is made under.
pub const NATIVE_REGISTRY_SIGNATURE_CONTEXT: &[u8] = b"TOS-NATIVE-REGISTRY";

/// Purpose bit: agent control (register, update policy, revoke).
pub const PURPOSE_AGENT_CONTROL: u16 = 1;
/// Purpose bit: delegation.
pub const PURPOSE_DELEGATION: u16 = 2;
/// Purpose bit: recovery.
pub const PURPOSE_RECOVERY: u16 = 4;
/// Purpose bit: capability control.
pub const PURPOSE_CAPABILITY_CONTROL: u16 = 8;
const PURPOSE_KNOWN_MASK: u16 = 15;
const MAGIC_POLICY: u32 = 0x4e56_5031;
const POLICY_SCHEMA: u16 = 1;
const KEY_ID_DOMAIN: &[u8] = b"TOS-PQ-CONSENSUS-KEY-v1";
const ML_DSA_44_SUITE: u16 = 1;
const CHAIN_CHUNK_BYTES: usize = 127;

/// One controller key of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePolicyController {
    /// The ML-DSA-44 public key, [`NATIVE_REGISTRY_PUBLIC_KEY_BYTES`] long.
    pub public_key: Vec<u8>,
    pub weight: u32,
    /// Bitwise OR of the `PURPOSE_*` constants.
    pub purposes: u16,
}

/// An agent's controller policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePolicy {
    pub threshold: u32,
    pub recovery_threshold: u32,
    pub recovery_timelock: u64,
    pub controllers: Vec<NativePolicyController>,
}

/// The registry's identity for an ML-DSA-44 controller key.
///
/// Errors for a key that is not exactly [`NATIVE_REGISTRY_PUBLIC_KEY_BYTES`]
/// long.
pub fn controller_key_id(public_key: &[u8]) -> Result<[u8; 32]> {
    if public_key.len() != NATIVE_REGISTRY_PUBLIC_KEY_BYTES {
        bail!(
            "a Native Registry controller key is an ML-DSA-44 public key of \
             {NATIVE_REGISTRY_PUBLIC_KEY_BYTES} bytes, not {}",
            public_key.len()
        );
    }
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(ML_DSA_44_SUITE.to_le_bytes());
    hasher.update(public_key);
    Ok(hasher.finalize().into())
}

/// `bytes` as the registry stores key and signature material:
/// `len:uint32 ^chain`, the chain made of full 127-byte cells and a non-empty
/// last cell.
///
/// Errors for empty material or a length that does not fit 32 bits.
pub fn stored_bytes(bytes: &[u8]) -> Result<Cell> {
    if bytes.is_empty() {
        bail!("stored key or signature material must not be empty");
    }
    let length = u32::try_from(bytes.len())?;
    let mut next: Option<Cell> = None;
    for chunk in bytes.chunks(CHAIN_CHUNK_BYTES).rev() {
        let mut cell = BuilderData::new();
        cell.append_raw(chunk, chunk.len().checked_mul(8).ok_or_else(|| anyhow!("overflow"))?)?;
        if let Some(link) = next {
            cell.checked_append_reference(link)?;
        }
        next = Some(cell.into_cell()?);
    }
    let Some(chain) = next else {
        bail!("stored key or signature material must not be empty");
    };
    let mut wrapper = BuilderData::new();
    wrapper.append_u32(length)?.checked_append_reference(chain)?;
    wrapper.into_cell()
}

/// The bytes a stored wrapper `len:uint32 ^chain` carries, refusing anything
/// but the canonical shape [`stored_bytes`] writes: exactly `expected` bytes,
/// full 127-byte cells each with one continuation, and a non-empty last cell
/// without one. Exotic cells are refused.
pub fn read_stored_bytes(stored: &Cell, expected: usize) -> Result<Vec<u8>> {
    use anyhow::ensure;
    use chain_block::SliceData;
    ensure!(
        stored.cell_type() == chain_block::CellType::Ordinary,
        "stored material is not an ordinary cell"
    );
    let mut wrapper = SliceData::load_cell(stored.clone())?;
    ensure!(
        usize::try_from(wrapper.get_next_u32()?)? == expected,
        "stored material is not {expected} bytes"
    );
    let mut cursor = wrapper.checked_drain_reference()?;
    ensure!(
        wrapper.remaining_bits() == 0 && wrapper.remaining_references() == 0,
        "stored material wrapper has trailing data"
    );
    let mut bytes = Vec::with_capacity(expected);
    loop {
        ensure!(
            cursor.cell_type() == chain_block::CellType::Ordinary,
            "stored material chain cell is not ordinary"
        );
        let mut cell = SliceData::load_cell(cursor.clone())?;
        let bits = cell.remaining_bits();
        ensure!(bits % 8 == 0, "stored material chain cell is not byte-aligned");
        let length = bits / 8;
        let total = bytes.len().checked_add(length).ok_or_else(|| anyhow!("overflow"))?;
        ensure!(length > 0 && total <= expected, "stored material chain length");
        bytes.extend_from_slice(&cell.get_next_bytes(length)?);
        match cell.remaining_references() {
            0 => break,
            1 => {
                ensure!(length == CHAIN_CHUNK_BYTES, "stored material chain is not canonical");
                cursor = cell.checked_drain_reference()?;
            }
            _ => anyhow::bail!("stored material chain cell has more than one continuation"),
        }
    }
    ensure!(bytes.len() == expected, "stored material is not {expected} bytes");
    Ok(bytes)
}

/// Serializes `policy` in the registry's canonical form: controllers sorted by
/// key id, each `key_id weight purposes recovery ^stored_key`, linked to the
/// next.
///
/// Errors for a policy the contract would refuse for its shape: no
/// controllers, more than [`NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS`], a key
/// that is not an ML-DSA-44 public key's length, a duplicate key, a weight of
/// zero or above the maximum, an empty or unknown purpose set, a zero
/// threshold, a timelock above the maximum, or a threshold the controllers
/// holding its purpose cannot reach.
pub fn build_policy(policy: &NativePolicy) -> Result<Cell> {
    let count = policy.controllers.len();
    if count == 0 {
        bail!("a Native Registry policy needs at least one controller");
    }
    if count > NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS {
        bail!(
            "a Native Registry policy supports at most {NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS} \
             controllers, not {count}: every controller must sign the registration, and wider \
             policies do not fit one transaction's gas and one message with headroom"
        );
    }
    if policy.threshold == 0 || policy.recovery_threshold == 0 {
        bail!("Native Registry policy thresholds must be positive");
    }
    if policy.recovery_timelock > NATIVE_REGISTRY_MAX_RECOVERY_TIMELOCK {
        bail!(
            "recovery timelock {} exceeds the maximum of {NATIVE_REGISTRY_MAX_RECOVERY_TIMELOCK} s",
            policy.recovery_timelock
        );
    }

    let mut sorted = Vec::with_capacity(count);
    for controller in &policy.controllers {
        sorted.push((controller_key_id(&controller.public_key)?, controller));
    }
    sorted.sort_by_key(|entry| entry.0);
    let mut totals = [0u64; 4];
    for (index, (key_id, controller)) in sorted.iter().enumerate() {
        if index > 0 && sorted[index - 1].0 == *key_id {
            bail!("duplicate Native Registry controller key {}", hex::encode(key_id));
        }
        if controller.weight == 0 || controller.weight > NATIVE_REGISTRY_MAX_CONTROLLER_WEIGHT {
            bail!(
                "controller weight {} is outside 1..={NATIVE_REGISTRY_MAX_CONTROLLER_WEIGHT}",
                controller.weight
            );
        }
        if controller.purposes == 0 || controller.purposes & !PURPOSE_KNOWN_MASK != 0 {
            bail!("controller purposes {:#x} are empty or unknown", controller.purposes);
        }
        for (bit, total) in totals.iter_mut().enumerate() {
            if controller.purposes & (1 << bit) != 0 {
                *total = total
                    .checked_add(u64::from(controller.weight))
                    .ok_or_else(|| anyhow!("controller weight total overflows"))?;
            }
        }
    }
    let [agent, delegation, recovery, capability] = totals;
    let threshold = u64::from(policy.threshold);
    if threshold > agent || threshold > delegation || threshold > capability {
        bail!(
            "threshold {threshold} is unreachable: agent-control weight {agent}, delegation \
             weight {delegation}, capability-control weight {capability}"
        );
    }
    if u64::from(policy.recovery_threshold) > recovery {
        bail!(
            "recovery threshold {} is unreachable: recovery weight {recovery}",
            policy.recovery_threshold
        );
    }

    let mut next: Option<Cell> = None;
    for (key_id, controller) in sorted.iter().rev() {
        let mut cell = BuilderData::new();
        cell.append_raw(key_id, 256)?
            .append_u32(controller.weight)?
            .append_u16(controller.purposes)?
            .append_bit_bool(controller.purposes & PURPOSE_RECOVERY != 0)?
            .checked_append_reference(stored_bytes(&controller.public_key)?)?;
        if let Some(link) = next {
            cell.checked_append_reference(link)?;
        }
        next = Some(cell.into_cell()?);
    }
    let Some(first) = next else {
        bail!("a Native Registry policy needs at least one controller");
    };
    let count = u8::try_from(count)?;
    let mut root = BuilderData::new();
    root.append_u32(MAGIC_POLICY)?
        .append_u16(POLICY_SCHEMA)?
        .append_u32(policy.threshold)?
        .append_u32(policy.recovery_threshold)?
        .append_u64(policy.recovery_timelock)?
        .append_u8(count)?
        .checked_append_reference(first)?;
    root.into_cell()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(tag: usize) -> Vec<u8> {
        let mut public_key = vec![0x10u8; NATIVE_REGISTRY_PUBLIC_KEY_BYTES];
        public_key[0] = u8::try_from(tag).unwrap_or(u8::MAX);
        public_key
    }

    fn controllers(count: usize) -> Vec<NativePolicyController> {
        (0..count)
            .map(|i| NativePolicyController {
                public_key: key(i + 1),
                weight: 1,
                purposes: PURPOSE_KNOWN_MASK,
            })
            .collect()
    }

    fn policy(count: usize) -> NativePolicy {
        let threshold = u32::try_from(count).unwrap_or(u32::MAX).max(1);
        NativePolicy {
            threshold,
            recovery_threshold: threshold,
            recovery_timelock: 10,
            controllers: controllers(count),
        }
    }

    #[test]
    fn maximum_width_builds_and_one_more_is_refused() {
        assert!(build_policy(&policy(NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS)).is_ok());
        let error = build_policy(&policy(NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS + 1))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("at most 8"), "unexpected error: {error}");
    }

    #[test]
    fn shape_errors_are_refused() {
        assert!(build_policy(&policy(0)).is_err());
        let mut duplicate = policy(2);
        duplicate.controllers[1].public_key = duplicate.controllers[0].public_key.clone();
        assert!(build_policy(&duplicate).is_err());
        let mut heavy = policy(1);
        heavy.controllers[0].weight = NATIVE_REGISTRY_MAX_CONTROLLER_WEIGHT + 1;
        assert!(build_policy(&heavy).is_err());
        let mut unknown = policy(1);
        unknown.controllers[0].purposes = 0x10;
        assert!(build_policy(&unknown).is_err());
        let mut unreachable = policy(2);
        unreachable.threshold = 3;
        assert!(build_policy(&unreachable).is_err());
        let mut long = policy(1);
        long.recovery_timelock = NATIVE_REGISTRY_MAX_RECOVERY_TIMELOCK + 1;
        assert!(build_policy(&long).is_err());
    }

    /// An Ed25519-sized key, an empty key and a key one byte short or long
    /// are refused: the registry admits one suite, ML-DSA-44.
    #[test]
    fn keys_of_any_other_length_are_refused() {
        for length in
            [0, 32, NATIVE_REGISTRY_PUBLIC_KEY_BYTES - 1, NATIVE_REGISTRY_PUBLIC_KEY_BYTES + 1]
        {
            let mut wrong = policy(1);
            wrong.controllers[0].public_key = vec![0x10; length];
            let error = build_policy(&wrong).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(error.contains("ML-DSA-44"), "length {length}: {error}");
        }
    }

    /// The key id is SHA-256 over the domain, the suite number 1 as the bytes
    /// 01 00, and the key, independent of how the hash is fed.
    #[test]
    fn key_id_binds_domain_little_endian_suite_and_key() {
        let public_key = key(7);
        let mut preimage = b"TOS-PQ-CONSENSUS-KEY-v1".to_vec();
        preimage.extend_from_slice(&[0x01, 0x00]);
        preimage.extend_from_slice(&public_key);
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(controller_key_id(&public_key).ok(), Some(expected));
    }

    /// Controllers are emitted in key-id order whatever order they are given
    /// in, and each carries its key as a 1,312-byte stored wrapper.
    #[test]
    fn controllers_are_ordered_by_key_id_and_carry_the_stored_key() -> Result<()> {
        let mut reversed = policy(3);
        reversed.controllers.reverse();
        let built = build_policy(&reversed)?;
        assert_eq!(built.repr_hash(), build_policy(&policy(3))?.repr_hash());

        let mut root = chain_block::SliceData::load_cell(built)?;
        root.move_by(32 + 16 + 32 + 32 + 64)?;
        assert_eq!(root.get_next_int(8)?, 3);
        let mut cursor = Some(root.checked_drain_reference()?);
        let mut previous: Option<Vec<u8>> = None;
        while let Some(cell) = cursor {
            let mut controller = chain_block::SliceData::load_cell(cell)?;
            let id = controller.get_next_bytes(32)?;
            controller.move_by(32 + 16 + 1)?;
            let mut stored =
                chain_block::SliceData::load_cell(controller.checked_drain_reference()?)?;
            assert_eq!(stored.get_next_u32()?, 1312);
            if let Some(previous) = &previous {
                assert!(previous < &id, "controllers out of key-id order");
            }
            previous = Some(id);
            cursor = if controller.remaining_references() > 0 {
                Some(controller.checked_drain_reference()?)
            } else {
                None
            };
        }
        Ok(())
    }
}

/// Explicit chain and reviewed runtime identities supplied by the operator.
/// This value is configuration, not proof of the current chain or authorization.
#[derive(Clone, Debug)]
pub struct NativeRegistryDomain {
    pub genesis_root: [u8; 32],
    pub genesis_file: [u8; 32],
    pub network_tag: [u8; 32],
    pub runtime_code_hash: [u8; 32],
}

/// Unsigned operation fields. Payload semantics and controller authority remain
/// the contract's responsibility; this builder neither signs nor submits.
#[derive(Clone, Debug)]
pub struct NativeRegistryAction {
    pub kind: u8,
    pub generation: u64,
    pub sequence: u64,
    pub object_id: [u8; 32],
    pub predecessor: [u8; 32],
    pub nonce: [u8; 32],
    pub payload: Cell,
}

/// The object kind an action kind targets: 1 (Agent) for kinds 1..=6 and 11,
/// 2 (Capability) for kinds 7..=10.
pub fn native_action_target_kind(kind: u8) -> Result<u8> {
    match kind {
        1..=6 | NATIVE_KIND_WITHDRAW_AGENT_DELEGATION => Ok(1),
        7..=10 => Ok(2),
        _ => bail!("unknown native registry action kind"),
    }
}

/// Encode the canonical action header with an explicit configured domain.
/// Kinds 1..=6 and 11 target Agents; kinds 7..=10 target Capabilities.
pub fn build_native_action(
    domain: &NativeRegistryDomain,
    action: &NativeRegistryAction,
) -> Result<Cell> {
    use anyhow::ensure;
    let target = native_action_target_kind(action.kind)?;
    ensure!(
        action.generation > 0 && action.sequence > 0,
        "zero native registry generation or sequence"
    );
    ensure!(action.nonce != [0; 32], "zero native registry action nonce");
    ensure!(action.object_id != [0; 32], "zero native registry object identity");
    validate_native_domain(domain)?;
    let mut code = BuilderData::new();
    code.append_raw(&domain.runtime_code_hash, 256)?;
    let mut chain = BuilderData::new();
    chain
        .append_raw(&domain.genesis_root, 256)?
        .append_raw(&domain.genesis_file, 256)?
        .append_raw(&domain.network_tag, 256)?;
    chain.checked_append_reference(code.into_cell()?)?;
    let mut out = BuilderData::new();
    out.append_u32(0x4e56_4131)?
        .append_u16(1)?
        .append_u8(action.kind)?
        .append_u8(target)?
        .append_u64(action.generation)?
        .append_u64(action.sequence)?
        .append_raw(&action.object_id, 256)?
        .append_raw(&action.predecessor, 256)?
        .append_raw(&action.nonce, 256)?;
    out.checked_append_reference(chain.into_cell()?)?;
    out.checked_append_reference(action.payload.clone())?;
    out.into_cell()
}

/// Check exact action shape and configured domain before requesting a signature.
/// A matching header does not establish signature authority or business validity.
pub fn check_native_action_domain(action: &Cell, domain: &NativeRegistryDomain) -> Result<()> {
    use anyhow::{Context, ensure};
    use chain_block::{CellType, SliceData};
    ensure!(
        action.cell_type() == CellType::Ordinary && action.level() == 0,
        "ordinary native registry action required"
    );
    let mut s = SliceData::load_cell(action.clone())?;
    ensure!(
        s.get_next_u32()? == 0x4e56_4131 && s.get_next_u16()? == 1,
        "native registry action tag or schema"
    );
    let kind = s.get_next_byte()?;
    let target = s.get_next_byte()?;
    ensure!(
        native_action_target_kind(kind).ok() == Some(target),
        "native registry target kind mismatch"
    );
    let generation = s.get_next_u64()?;
    let sequence = s.get_next_u64()?;
    let object_id = s.get_next_bytes(32)?.try_into().ok().context("object id width")?;
    let predecessor = s.get_next_bytes(32)?.try_into().ok().context("predecessor width")?;
    let nonce = s.get_next_bytes(32)?.try_into().ok().context("nonce width")?;
    s.checked_drain_reference()?;
    let payload = s.checked_drain_reference()?;
    ensure!(
        s.remaining_bits() == 0 && s.remaining_references() == 0,
        "native registry action trailing data"
    );
    let expected = build_native_action(
        domain,
        &NativeRegistryAction {
            kind,
            generation,
            sequence,
            object_id,
            predecessor,
            nonce,
            payload,
        },
    )?;
    ensure!(
        action.repr_hash() == expected.repr_hash(),
        "native registry configured domain mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    fn fixture() -> (NativeRegistryDomain, NativeRegistryAction) {
        (
            NativeRegistryDomain {
                genesis_root: [1; 32],
                genesis_file: [2; 32],
                network_tag: [3; 32],
                runtime_code_hash: [4; 32],
            },
            NativeRegistryAction {
                kind: 1,
                generation: 1,
                sequence: 1,
                object_id: [5; 32],
                predecessor: [0; 32],
                nonce: [6; 32],
                payload: Cell::default(),
            },
        )
    }
    #[test]
    fn configured_domain_is_required_before_signing() -> Result<()> {
        let (domain, action) = fixture();
        let cell = build_native_action(&domain, &action)?;
        check_native_action_domain(&cell, &domain)?;
        for field in 0..4 {
            let mut wrong = domain.clone();
            match field {
                0 => wrong.genesis_root[0] ^= 1,
                1 => wrong.genesis_file[0] ^= 1,
                2 => wrong.network_tag[0] ^= 1,
                _ => wrong.runtime_code_hash[0] ^= 1,
            }
            let err =
                check_native_action_domain(&cell, &wrong).expect_err("changed domain must refuse");
            assert!(err.to_string().contains("configured domain mismatch"));
        }
        Ok(())
    }
    #[test]
    fn unsigned_action_shape_refuses_invalid_fields() -> Result<()> {
        let (domain, action) = fixture();
        for kind in [0, 12, 255] {
            let mut a = action.clone();
            a.kind = kind;
            assert!(
                build_native_action(&domain, &a)
                    .expect_err("kind")
                    .to_string()
                    .contains("unknown native registry action kind")
            );
        }
        let mut a = action.clone();
        a.nonce = [0; 32];
        assert!(
            build_native_action(&domain, &a)
                .expect_err("nonce")
                .to_string()
                .contains("zero native registry action nonce")
        );
        let mut a = action.clone();
        a.generation = 0;
        assert!(
            build_native_action(&domain, &a)
                .expect_err("generation")
                .to_string()
                .contains("zero native registry generation or sequence")
        );
        for field in 0..4 {
            let mut zero = domain.clone();
            match field {
                0 => zero.genesis_root = [0; 32],
                1 => zero.genesis_file = [0; 32],
                2 => zero.network_tag = [0; 32],
                _ => zero.runtime_code_hash = [0; 32],
            }
            assert!(
                build_native_action(&zero, &action)
                    .expect_err("zero domain")
                    .to_string()
                    .contains("zero native registry domain identity")
            );
        }
        let mut a = action;
        a.sequence = 0;
        assert!(
            build_native_action(&domain, &a)
                .expect_err("sequence")
                .to_string()
                .contains("zero native registry generation or sequence")
        );
        Ok(())
    }
}

fn validate_native_domain(domain: &NativeRegistryDomain) -> Result<()> {
    for value in
        [&domain.genesis_root, &domain.genesis_file, &domain.network_tag, &domain.runtime_code_hash]
    {
        anyhow::ensure!(*value != [0; 32], "zero native registry domain identity");
    }
    Ok(())
}

/// Deterministic initial object data and address. The explicit network label
/// uses a single cell (1..127 bytes); the configured tag is its SHA-256 digest.
/// This only constructs deployment data; it proves no authority or chain state.
pub fn build_native_registry_deployment(
    domain: &NativeRegistryDomain,
    object_kind: u8,
    object_id: [u8; 32],
    workchain: i8,
    network_label: &[u8],
    runtime_code: &Cell,
) -> Result<(chain_block::StateInit, chain_block::MsgAddressInt)> {
    use anyhow::ensure;
    use chain_block::Serializable;
    use sha2::{Digest, Sha256};
    validate_native_domain(domain)?;
    ensure!(workchain == 0, "the native registry runs in workchain 0 only, not {workchain}");
    ensure!(matches!(object_kind, 1 | 2), "native registry object kind");
    ensure!(object_id != [0; 32], "zero native registry object identity");
    ensure!((1..=127).contains(&network_label.len()), "native registry network label length");
    let tag: [u8; 32] = Sha256::digest(network_label).into();
    ensure!(tag == domain.network_tag, "native registry network label mismatch");
    ensure!(
        runtime_code.repr_hash().as_array() == &domain.runtime_code_hash,
        "native registry runtime code mismatch"
    );
    let mut label = BuilderData::new();
    label.append_raw(network_label, network_label.len() * 8)?;
    let mut runtime = BuilderData::new();
    runtime.append_i32(i32::from(workchain))?.append_raw(&domain.runtime_code_hash, 256)?;
    runtime.checked_append_reference(label.into_cell()?)?;
    runtime.checked_append_reference(runtime_code.clone())?;
    let mut config = BuilderData::new();
    config
        .append_raw(&domain.genesis_root, 256)?
        .append_raw(&domain.genesis_file, 256)?
        .append_raw(&domain.network_tag, 256)?;
    config.checked_append_reference(runtime.into_cell()?)?;
    let mut data = BuilderData::new();
    data.append_u32(0x4e56_4431)?
        .append_u16(1)?
        .append_u8(object_kind)?
        .append_raw(&object_id, 256)?;
    data.checked_append_reference(config.into_cell()?)?;
    data.append_bit_zero()?;
    let init = chain_block::StateInit::with_code_and_data(runtime_code.clone(), data.into_cell()?);
    let root = init.write_to_new_cell()?.into_cell()?;
    let address = chain_block::MsgAddressInt::with_params(i32::from(workchain), root.repr_hash())?;
    Ok((init, address))
}

#[cfg(test)]
mod deployment_tests {
    use super::*;
    use chain_block::Serializable;
    use sha2::{Digest, Sha256};
    fn fixture() -> (NativeRegistryDomain, Cell) {
        let code = Cell::default();
        (
            NativeRegistryDomain {
                genesis_root: [1; 32],
                genesis_file: [2; 32],
                network_tag: Sha256::digest(b"fixture-network").into(),
                runtime_code_hash: *code.repr_hash().as_array(),
            },
            code,
        )
    }
    #[test]
    fn deployment_address_binds_runtime_workchain_and_domain() -> Result<()> {
        let (d, code) = fixture();
        let (init, address) =
            build_native_registry_deployment(&d, 1, [3; 32], 0, b"fixture-network", &code)?;
        assert_eq!(
            address.address().storage(),
            init.write_to_new_cell()?.into_cell()?.repr_hash().as_slice()
        );
        let refused =
            build_native_registry_deployment(&d, 1, [3; 32], -1, b"fixture-network", &code)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
        assert!(refused.contains("workchain 0 only"), "masterchain deployment: {refused}");
        let mut changed = d.clone();
        changed.genesis_file[0] ^= 1;
        let (_, other) =
            build_native_registry_deployment(&changed, 1, [3; 32], 0, b"fixture-network", &code)?;
        assert_ne!(address, other);
        Ok(())
    }
    #[test]
    fn deployment_refuses_mismatched_code_label_or_object() -> Result<()> {
        let (d, code) = fixture();
        let error = |domain: &NativeRegistryDomain, kind, id, label: &[u8]| {
            build_native_registry_deployment(domain, kind, id, 0, label, &code)
                .expect_err("must refuse")
                .to_string()
        };
        assert!(error(&d, 0, [3; 32], b"fixture-network").contains("object kind"));
        assert!(
            error(&d, 1, [0; 32], b"fixture-network")
                .contains("zero native registry object identity")
        );
        let mut empty = d.clone();
        empty.network_tag = Sha256::digest(b"").into();
        assert!(error(&empty, 1, [3; 32], b"").contains("network label length"));
        let mut long = d.clone();
        long.network_tag = Sha256::digest([7; 128]).into();
        assert!(error(&long, 1, [3; 32], &[7; 128]).contains("network label length"));
        let mut zero = d.clone();
        zero.genesis_root = [0; 32];
        assert!(
            error(&zero, 1, [3; 32], b"fixture-network")
                .contains("zero native registry domain identity")
        );
        assert!(error(&d, 1, [3; 32], b"wrong-network").contains("network label mismatch"));
        let mut wrong = d;
        wrong.runtime_code_hash = [9; 32];
        assert!(error(&wrong, 1, [3; 32], b"fixture-network").contains("runtime code mismatch"));
        Ok(())
    }
}

/// Deterministic object identity and unsigned registration payload, not a
/// signature or authorization. Runtime code binds the address, not this ID.
pub struct NativeRegistryRegistration {
    pub object_id: [u8; 32],
    pub payload: Cell,
}

fn native_identity_domain(domain: &NativeRegistryDomain) -> Result<Cell> {
    validate_native_domain(domain)?;
    let mut b = BuilderData::new();
    b.append_raw(&domain.genesis_root, 256)?
        .append_raw(&domain.genesis_file, 256)?
        .append_raw(&domain.network_tag, 256)?;
    b.into_cell()
}

/// The identity preimage's object-kind tag of an Agent of this registry release.
/// It is neither the earlier release's Agent tag 1 nor the Capability tag 2, so
/// an Agent id never equals an earlier-release Agent id for the same inputs and
/// the data bits alone separate an Agent preimage from a Capability preimage.
pub const NATIVE_IDENTITY_TAG_AGENT: u8 = 3;
/// The identity preimage's object-kind tag of a Capability.
pub const NATIVE_IDENTITY_TAG_CAPABILITY: u8 = 2;

/// Use the existing admission-checked policy builder before deriving an Agent ID.
pub fn build_native_agent_registration(
    domain: &NativeRegistryDomain,
    object_nonce: [u8; 32],
    policy: &NativePolicy,
) -> Result<NativeRegistryRegistration> {
    anyhow::ensure!(object_nonce != [0; 32], "zero native registry object nonce");
    let policy = build_policy(policy)?;
    let mut identity = BuilderData::new();
    identity
        .append_u32(0x4e56_4931)?
        .append_u8(NATIVE_IDENTITY_TAG_AGENT)?
        .append_raw(&object_nonce, 256)?
        .append_raw(policy.repr_hash().as_slice(), 256)?;
    identity.checked_append_reference(native_identity_domain(domain)?)?;
    let object_id = *identity.into_cell()?.repr_hash().as_array();
    let mut payload = BuilderData::new();
    payload.append_raw(&object_nonce, 256)?.checked_append_reference(policy)?;
    Ok(NativeRegistryRegistration { object_id, payload: payload.into_cell()? })
}

/// Canonical protocol version text is printable non-space ASCII,1..128bytes,
/// stored in a minimal byte-aligned snake, matching contract admission.
pub fn build_native_capability_registration(
    domain: &NativeRegistryDomain,
    object_nonce: [u8; 32],
    owner_agent: [u8; 32],
    version: &[u8],
    manifest_digest: [u8; 32],
) -> Result<NativeRegistryRegistration> {
    use anyhow::ensure;
    ensure!(object_nonce != [0; 32], "zero native registry object nonce");
    ensure!(owner_agent != [0; 32], "zero native registry capability owner");
    ensure!(manifest_digest != [0; 32], "zero native registry manifest digest");
    let (version_hash, name) = native_protocol_text(version)?;
    let mut details = BuilderData::new();
    details.append_raw(&version_hash, 256)?.append_raw(&manifest_digest, 256)?;
    let details_cell = details.clone().into_cell()?;
    let mut identity = BuilderData::new();
    identity
        .append_u32(0x4e56_4931)?
        .append_u8(NATIVE_IDENTITY_TAG_CAPABILITY)?
        .append_raw(&object_nonce, 256)?
        .append_raw(&owner_agent, 256)?;
    identity.checked_append_reference(native_identity_domain(domain)?)?;
    identity.checked_append_reference(details_cell)?;
    let object_id = *identity.into_cell()?.repr_hash().as_array();
    details.checked_append_reference(name)?;
    let mut payload = BuilderData::new();
    payload
        .append_raw(&object_nonce, 256)?
        .append_raw(&owner_agent, 256)?
        .checked_append_reference(details.into_cell()?)?;
    Ok(NativeRegistryRegistration { object_id, payload: payload.into_cell()? })
}

#[cfg(test)]
mod registration_tests {
    use super::*;
    fn domain() -> NativeRegistryDomain {
        NativeRegistryDomain {
            genesis_root: [1; 32],
            genesis_file: [2; 32],
            network_tag: [3; 32],
            runtime_code_hash: [4; 32],
        }
    }
    fn policy() -> NativePolicy {
        NativePolicy {
            threshold: 1,
            recovery_threshold: 1,
            recovery_timelock: 10,
            controllers: vec![NativePolicyController {
                public_key: native_public_key_from_seed(&[9; 32]),
                weight: 1,
                purposes: 15,
            }],
        }
    }
    #[test]
    fn agent_identity_binds_genesis_nonce_and_policy() -> Result<()> {
        let d = domain();
        let a = build_native_agent_registration(&d, [5; 32], &policy())?;
        let mut changed = d.clone();
        changed.genesis_file[0] ^= 1;
        assert_ne!(
            a.object_id,
            build_native_agent_registration(&changed, [5; 32], &policy())?.object_id
        );
        assert_ne!(a.object_id, build_native_agent_registration(&d, [6; 32], &policy())?.object_id);
        let mut p = policy();
        p.recovery_timelock = 11;
        assert_ne!(a.object_id, build_native_agent_registration(&d, [5; 32], &p)?.object_id);
        changed = d.clone();
        changed.runtime_code_hash[0] ^= 1;
        assert_eq!(
            a.object_id,
            build_native_agent_registration(&changed, [5; 32], &policy())?.object_id
        );
        assert!(
            build_native_agent_registration(&d, [0; 32], &policy())
                .err()
                .is_some_and(|e| e.to_string().contains("object nonce"))
        );
        let mut p = policy();
        p.controllers.clear();
        assert!(build_native_agent_registration(&d, [5; 32], &p).is_err());
        Ok(())
    }
    #[test]
    fn capability_refuses_invalid_identity_and_text() -> Result<()> {
        let d = domain();
        let e = |nonce, owner, version: &[u8], manifest| {
            build_native_capability_registration(&d, nonce, owner, version, manifest)
                .err()
                .expect("must refuse")
                .to_string()
        };
        assert!(e([0; 32], [6; 32], b"1.0.0", [7; 32]).contains("object nonce"));
        assert!(e([5; 32], [0; 32], b"1.0.0", [7; 32]).contains("capability owner"));
        assert!(e([5; 32], [6; 32], b"1.0.0", [0; 32]).contains("manifest digest"));
        for text in [&b""[..], &[b'a'; 129][..]] {
            assert!(e([5; 32], [6; 32], text, [7; 32]).contains("version length"));
        }
        for text in [&b" "[..], &b"a\0"[..], &[0x7f][..], &[0x80][..]] {
            assert!(e([5; 32], [6; 32], text, [7; 32]).contains("version characters"));
        }
        Ok(())
    }
    #[test]
    fn maximum_version_uses_minimal_two_cell_snake() -> Result<()> {
        use chain_block::SliceData;
        let d = domain();
        let registration =
            build_native_capability_registration(&d, [5; 32], [6; 32], &[b'a'; 128], [7; 32])?;
        let mut p = SliceData::load_cell(registration.payload)?;
        p.get_next_bytes(64)?;
        let mut details = SliceData::load_cell(p.checked_drain_reference()?)?;
        details.get_next_bytes(64)?;
        let mut name = SliceData::load_cell(details.checked_drain_reference()?)?;
        assert_eq!(name.remaining_bits(), 1016);
        assert_eq!(name.remaining_references(), 1);
        assert_eq!(name.get_next_bytes(127)?, vec![b'a'; 127]);
        let mut tail = SliceData::load_cell(name.checked_drain_reference()?)?;
        assert_eq!(tail.remaining_bits(), 8);
        assert_eq!(tail.remaining_references(), 0);
        assert_eq!(tail.get_next_byte()?, b'a');
        Ok(())
    }
}

/// An ML-DSA-44 controller signature over an action, with the key that made it.
/// Cryptographic validity does not establish membership in a current policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeControllerSignature {
    /// The controller's ML-DSA-44 public key,
    /// [`NATIVE_REGISTRY_PUBLIC_KEY_BYTES`] long.
    pub public_key: Vec<u8>,
    /// Pure ML-DSA-44 over the 32 bytes of the action hash under
    /// [`NATIVE_REGISTRY_SIGNATURE_CONTEXT`], [`NATIVE_REGISTRY_SIGNATURE_BYTES`]
    /// long.
    pub signature: Vec<u8>,
}

impl NativeControllerSignature {
    /// The registry's identity for the signing key.
    pub fn key_id(&self) -> Result<[u8; 32]> {
        controller_key_id(&self.public_key)
    }
}

/// The ML-DSA-44 context of an Agent Packet signature (AGENT_PACKET_V1.md).
pub const AGENT_PACKET_SIGNATURE_CONTEXT: &[u8] = b"TOS-AGENT-PACKET-V1";

/// The ML-DSA-44 context of an Agent contact card signature (AGENT_PACKET_V1.md).
pub const AGENT_CONTACT_SIGNATURE_CONTEXT: &[u8] = b"TOS-AGENT-CONTACT-V1";

/// The ML-DSA-44 context of an Agent Guarantor object authorization
/// (AGENT_GUARANTOR_SERVICE_V1.md section 9).
pub const AGENT_GUARANTOR_SIGNATURE_CONTEXT: &[u8] = b"TOS-AGENT-GUARANTOR-V1";

/// The exact length of the message an Agent Guarantor signature covers: the
/// 32-byte SHA-256 digest of the signature domain and canonical authorization
/// statement. The object kind is separated inside that digest, never here.
pub const AGENT_GUARANTOR_MESSAGE_BYTES: usize = 32;

/// The ML-DSA-44 context of every Action Authority signature: an
/// AuthorizedActionV1 proof, a WriterFenceV1 proof, a relay side-effect
/// admission receipt and a Guarantor stage-action admission
/// (SEMANTIC_ACTION_IDENTITY_V1.md section 9). The object kind is separated
/// inside the 32-byte message digest, never by the context.
pub const ACTION_AUTHORITY_SIGNATURE_CONTEXT: &[u8] = b"TOS-ACTION-AUTHORITY-V1";

/// The exact length of the message an Action Authority signature covers: the
/// 32-byte framed SHA-256 digest of its domain and canonical object.
pub const ACTION_AUTHORITY_MESSAGE_BYTES: usize = 32;

/// The ML-DSA-44 context of every custody authorization signature: the
/// `TOS-EAA`, `TOS-CEA` and `TOS-PCEA` authorizations the custody host admits
/// against its owner-pinned custody authorization key. The object kind is
/// separated inside the 32-byte message by the preimage prefix, never by the
/// context. It is a separate key and context from the Action Authority.
pub const CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT: &[u8] = b"TOS-CUSTODY-AUTHORIZATION-V1";

/// The exact length of the message a custody authorization signature covers:
/// the SHA-256 of the complete authorization preimage.
pub const CUSTODY_AUTHORIZATION_MESSAGE_BYTES: usize = 32;

/// The text prefix of an ML-DSA-44 controller key ID and signature.
pub const MLDSA44_TEXT_PREFIX: &str = "mldsa44:";

/// The only text form of an ML-DSA-44 controller key ID: `mldsa44:` and 64
/// lowercase hex characters.
pub fn mldsa44_key_id_text(key_id: &[u8; 32]) -> String {
    format!("{MLDSA44_TEXT_PREFIX}{}", hex::encode(key_id))
}

/// Parses the canonical `mldsa44:<64 lowercase hex>` key ID text. The all-zero
/// ID is refused.
pub fn parse_mldsa44_key_id_text(text: &str) -> Result<[u8; 32]> {
    let encoded = text
        .strip_prefix(MLDSA44_TEXT_PREFIX)
        .ok_or_else(|| anyhow!("an ML-DSA-44 key ID is mldsa44:<64 lowercase hex>"))?;
    anyhow::ensure!(
        encoded.len() == 64
            && encoded.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "an ML-DSA-44 key ID is mldsa44:<64 lowercase hex>"
    );
    let mut key_id = [0u8; 32];
    hex::decode_to_slice(encoded, &mut key_id)
        .map_err(|_| anyhow!("an ML-DSA-44 key ID is mldsa44:<64 lowercase hex>"))?;
    anyhow::ensure!(key_id != [0u8; 32], "the all-zero ML-DSA-44 key ID is invalid");
    Ok(key_id)
}

/// The only text form of an ML-DSA-44 signature: `mldsa44:` and the unpadded
/// URL-safe Base64 of exactly [`NATIVE_REGISTRY_SIGNATURE_BYTES`] bytes.
pub fn mldsa44_signature_text(signature: &[u8]) -> Result<String> {
    use base64::Engine as _;
    anyhow::ensure!(
        signature.len() == NATIVE_REGISTRY_SIGNATURE_BYTES,
        "an ML-DSA-44 signature is {NATIVE_REGISTRY_SIGNATURE_BYTES} bytes, not {}",
        signature.len()
    );
    Ok(format!(
        "{MLDSA44_TEXT_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Parses the canonical ML-DSA-44 signature text: no padding, no other
/// alphabet, no whitespace, no non-zero trailing bits and exactly
/// [`NATIVE_REGISTRY_SIGNATURE_BYTES`] bytes. Canonicality is checked by
/// re-encoding.
pub fn parse_mldsa44_signature_text(text: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let encoded = text
        .strip_prefix(MLDSA44_TEXT_PREFIX)
        .ok_or_else(|| anyhow!("an ML-DSA-44 signature is mldsa44:<unpadded URL-safe Base64>"))?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| anyhow!("an ML-DSA-44 signature is mldsa44:<unpadded URL-safe Base64>"))?;
    anyhow::ensure!(
        signature.len() == NATIVE_REGISTRY_SIGNATURE_BYTES
            && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature) == encoded,
        "an ML-DSA-44 signature is the canonical Base64 of {NATIVE_REGISTRY_SIGNATURE_BYTES} bytes"
    );
    Ok(signature)
}

/// The longest message an ML-DSA-44 controller signs here, the bound
/// PQCHECKSIG_MLDSA44 applies on chain.
pub const ML_DSA_44_MAX_MESSAGE_BYTES: usize = 8192;

/// The contexts a registry controller key signs under. Each names one use, so
/// a signature made for one can never be accepted as another.
/// The Agent Account ML-DSA-44 authentication module's context is one of them:
/// a controller key may also authorize Agent Account requests.
pub const CONTROLLER_SIGNATURE_CONTEXTS: [&[u8]; 7] = [
    NATIVE_REGISTRY_SIGNATURE_CONTEXT,
    AGENT_PACKET_SIGNATURE_CONTEXT,
    AGENT_CONTACT_SIGNATURE_CONTEXT,
    AGENT_GUARANTOR_SIGNATURE_CONTEXT,
    crate::agent_account_auth::MLDSA44_AUTH_CONTEXT,
    ACTION_AUTHORITY_SIGNATURE_CONTEXT,
    CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT,
];

fn require_controller_context(context: &[u8]) -> Result<()> {
    anyhow::ensure!(
        CONTROLLER_SIGNATURE_CONTEXTS.contains(&context),
        "unknown controller signature context {:?}",
        String::from_utf8_lossy(context)
    );
    Ok(())
}

fn require_message_bounds(message: &[u8]) -> Result<()> {
    anyhow::ensure!(
        message.len() <= ML_DSA_44_MAX_MESSAGE_BYTES,
        "an ML-DSA-44 controller message is at most {ML_DSA_44_MAX_MESSAGE_BYTES} bytes, not {}",
        message.len()
    );
    Ok(())
}

/// Verifies a Pure ML-DSA-44 signature by a controller key over `message`
/// under one of [`CONTROLLER_SIGNATURE_CONTEXTS`].
pub fn verify_ml_dsa_44(
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<()> {
    use fips204::ml_dsa_44;
    use fips204::traits::{SerDes, Verifier};
    require_controller_context(context)?;
    require_message_bounds(message)?;
    let key: [u8; NATIVE_REGISTRY_PUBLIC_KEY_BYTES] = public_key.try_into().map_err(|_| {
        anyhow!(
            "a native registry key is {NATIVE_REGISTRY_PUBLIC_KEY_BYTES} bytes, not {}",
            public_key.len()
        )
    })?;
    let signature: [u8; NATIVE_REGISTRY_SIGNATURE_BYTES] = signature.try_into().map_err(|_| {
        anyhow!(
            "a native registry signature is {NATIVE_REGISTRY_SIGNATURE_BYTES} bytes, not {}",
            signature.len()
        )
    })?;
    let key = ml_dsa_44::PublicKey::try_from_bytes(key)
        .map_err(|e| anyhow!("native registry signature key: {e}"))?;
    anyhow::ensure!(
        key.verify(message, &signature, context),
        "native registry signature verification failed"
    );
    Ok(())
}

/// Signs `message` with the ML-DSA-44 controller whose key-generation seed is
/// `seed`, hedged, under one of [`CONTROLLER_SIGNATURE_CONTEXTS`]. The derived
/// private key is wiped when it goes out of scope; the seed is the caller's to
/// protect.
pub fn sign_ml_dsa_44(
    seed: &[u8; 32],
    message: &[u8],
    context: &[u8],
) -> Result<NativeControllerSignature> {
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes, Signer};
    require_controller_context(context)?;
    require_message_bounds(message)?;
    let (public_key, secret) = ml_dsa_44::KG::keygen_from_seed(seed);
    let signature = secret
        .try_sign(message, context)
        .map_err(|e| anyhow!("native registry signing failed: {e}"))?;
    Ok(NativeControllerSignature {
        public_key: public_key.into_bytes().to_vec(),
        signature: signature.to_vec(),
    })
}

/// Verifies a registry signature over `action_hash` exactly as
/// PQCHECKSIG_MLDSA44 will: Pure ML-DSA-44 under the registry context.
pub fn verify_native_signature(
    public_key: &[u8],
    signature: &[u8],
    action_hash: &[u8; 32],
) -> Result<()> {
    verify_ml_dsa_44(public_key, signature, action_hash, NATIVE_REGISTRY_SIGNATURE_CONTEXT)
}

/// The ML-DSA-44 public key of the controller whose key-generation seed is
/// `seed`.
pub fn native_public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes};
    let (public_key, _secret) = ml_dsa_44::KG::keygen_from_seed(seed);
    public_key.into_bytes().to_vec()
}

/// Signs `action` with the ML-DSA-44 controller whose key-generation seed is
/// `seed`: hedged Pure ML-DSA-44 over the 32 bytes of the action hash under
/// the registry context.
pub fn sign_native_action(seed: &[u8; 32], action: &Cell) -> Result<NativeControllerSignature> {
    sign_ml_dsa_44(seed, action.repr_hash().as_slice(), NATIVE_REGISTRY_SIGNATURE_CONTEXT)
}

/// Checks that `action` is a complete, canonical registry action and returns
/// its hash, the bytes a registry signature covers. The domain is read from the
/// action's own domain reference and the action is rebuilt from its fields
/// with [`build_native_action`]; anything that does not rebuild to the
/// identical cell -- a truncated header, trailing data, a missing or extra
/// reference, a malformed domain -- is refused.
pub fn native_action_hash(action: &Cell) -> Result<[u8; 32]> {
    use anyhow::{Context, ensure};
    use chain_block::{CellType, SliceData};
    ensure!(
        action.cell_type() == CellType::Ordinary && action.level() == 0,
        "ordinary native registry action required"
    );
    ensure!(action.references_count() == 2, "a native registry action has two references");
    let domain_cell = action.reference(0)?;
    let mut d = SliceData::load_cell(domain_cell)?;
    let genesis_root = d.get_next_bytes(32)?.try_into().ok().context("genesis root width")?;
    let genesis_file = d.get_next_bytes(32)?.try_into().ok().context("genesis file width")?;
    let network_tag = d.get_next_bytes(32)?.try_into().ok().context("network tag width")?;
    let mut code = SliceData::load_cell(d.checked_drain_reference()?)?;
    ensure!(
        d.remaining_bits() == 0 && d.remaining_references() == 0,
        "native registry action domain trailing data"
    );
    let runtime_code_hash = code.get_next_bytes(32)?.try_into().ok().context("code hash width")?;
    ensure!(
        code.remaining_bits() == 0 && code.remaining_references() == 0,
        "native registry action code hash trailing data"
    );
    let domain =
        NativeRegistryDomain { genesis_root, genesis_file, network_tag, runtime_code_hash };
    check_native_action_domain(action, &domain)?;
    Ok(*action.repr_hash().as_array())
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn each_context_verifies_only_its_own_signatures() -> Result<()> {
        let message = [0x5a; 32];
        let key = native_public_key_from_seed(&[7; 32]);
        for (i, context) in CONTROLLER_SIGNATURE_CONTEXTS.iter().enumerate() {
            let signed = sign_ml_dsa_44(&[7; 32], &message, context)?;
            assert_eq!(signed.public_key, key);
            verify_ml_dsa_44(&key, &signed.signature, &message, context)?;
            for (j, other) in CONTROLLER_SIGNATURE_CONTEXTS.iter().enumerate() {
                if i != j {
                    assert!(verify_ml_dsa_44(&key, &signed.signature, &message, other).is_err());
                }
            }
        }
        Ok(())
    }

    /// The list is pinned by its literal bytes, so dropping or renaming a
    /// context fails here even though the loop above iterates the list.
    #[test]
    fn controller_contexts_are_exactly_the_seven_uses() {
        let expected: [&[u8]; 7] = [
            b"TOS-NATIVE-REGISTRY",
            b"TOS-AGENT-PACKET-V1",
            b"TOS-AGENT-CONTACT-V1",
            b"TOS-AGENT-GUARANTOR-V1",
            b"TOS-AUTH-ML-DSA-44-v1",
            b"TOS-ACTION-AUTHORITY-V1",
            b"TOS-CUSTODY-AUTHORIZATION-V1",
        ];
        assert_eq!(CONTROLLER_SIGNATURE_CONTEXTS, expected);
        assert_eq!(AGENT_GUARANTOR_SIGNATURE_CONTEXT.len(), 22);
        assert_eq!(ACTION_AUTHORITY_SIGNATURE_CONTEXT.len(), 23);
        assert_eq!(CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT.len(), 28);
        // No context is a prefix of another.
        for (i, left) in CONTROLLER_SIGNATURE_CONTEXTS.iter().enumerate() {
            for (j, right) in CONTROLLER_SIGNATURE_CONTEXTS.iter().enumerate() {
                assert!(i == j || !right.starts_with(left), "{i} prefixes {j}");
            }
        }
        assert!(
            !CONTROLLER_SIGNATURE_CONTEXTS
                .contains(&crate::service_actor::SERVICE_ACTOR_RESPOND_CONTEXT)
        );
    }

    #[test]
    fn unknown_contexts_and_oversized_messages_are_refused() {
        assert!(sign_ml_dsa_44(&[7; 32], &[0; 32], b"").is_err());
        assert!(sign_ml_dsa_44(&[7; 32], &[0; 32], b"TOS-NATIVE-REGISTRY-v2").is_err());
        assert!(
            sign_ml_dsa_44(
                &[7; 32],
                &vec![0; ML_DSA_44_MAX_MESSAGE_BYTES + 1],
                AGENT_PACKET_SIGNATURE_CONTEXT
            )
            .is_err()
        );
        assert!(
            sign_ml_dsa_44(
                &[7; 32],
                &vec![0; ML_DSA_44_MAX_MESSAGE_BYTES],
                AGENT_PACKET_SIGNATURE_CONTEXT
            )
            .is_ok()
        );
    }

    #[test]
    fn only_registry_action_cells_have_an_action_hash() -> Result<()> {
        let d = NativeRegistryDomain {
            genesis_root: [1; 32],
            genesis_file: [2; 32],
            network_tag: [3; 32],
            runtime_code_hash: [4; 32],
        };
        let action = build_native_action(
            &d,
            &NativeRegistryAction {
                kind: 3,
                generation: 1,
                sequence: 2,
                object_id: [5; 32],
                predecessor: [6; 32],
                nonce: [7; 32],
                payload: Cell::default(),
            },
        )?;
        assert_eq!(native_action_hash(&action)?, *action.repr_hash().as_array());
        let mut other = BuilderData::new();
        other.append_u32(0x1234_5678)?;
        assert!(native_action_hash(&other.into_cell()?).is_err());
        // Only the leading tag, schema and kind: a truncated header.
        let mut header = BuilderData::new();
        header.append_u32(0x4e56_4131)?.append_u16(1)?.append_u8(3)?;
        assert!(native_action_hash(&header.into_cell()?).is_err());
        // The real action's fields with one trailing bit, or without its payload.
        let mut s = chain_block::SliceData::load_cell(action.clone())?;
        let bits = s.remaining_bits();
        let fields = s.get_next_bits(bits)?;
        let domain_ref = s.checked_drain_reference()?;
        let payload_ref = s.checked_drain_reference()?;
        let rebuild = |extra_bit: bool, with_payload: bool| -> Result<Cell> {
            let mut b = BuilderData::new();
            b.append_raw(&fields, bits)?;
            if extra_bit {
                b.append_bit_one()?;
            }
            b.checked_append_reference(domain_ref.clone())?;
            if with_payload {
                b.checked_append_reference(payload_ref.clone())?;
            }
            Ok(b.into_cell()?)
        };
        assert_eq!(native_action_hash(&rebuild(false, true)?)?, *action.repr_hash().as_array());
        assert!(native_action_hash(&rebuild(true, true)?).is_err());
        assert!(native_action_hash(&rebuild(false, false)?).is_err());
        Ok(())
    }
}

/// The Agent Guarantor signature vector. The same file is checked by the
/// service protocol implementation, so both sides agree on the message, the
/// context and the signature bytes. The controller key comes from a fixed public seed and every signature uses the
/// FIPS 204 deterministic variant (all-zero randomness), so any implementation
/// reproduces the bytes. The refusal signatures are each valid in their own
/// mode, context and message, and none is valid as a Guarantor authorization
/// over the vector message. `AGENT_GUARANTOR_VECTOR_OUT=<path>` writes the
/// vector instead of comparing it.
#[cfg(test)]
mod agent_guarantor_vector {
    use super::*;
    use fips204::Ph;
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

    const FIXTURE: &str =
        include_str!("../tests/fixtures/native_registry/agent-guarantor-signature-vector.json");
    const SEED: [u8; 32] = [0x47; 32];
    const ZERO_RANDOMNESS: [u8; 32] = [0; 32];
    /// The canonical CBOR of the authorization statement
    /// {schema_version: 1, authority_subject: agent_5a..5a, profile_uri:
    /// tos.agent-service.guarantor.v1, profile_version: 1, profile_digest:
    /// sha256:11..11, authorized_object_kind: quote-request,
    /// authorized_body_digest: sha256:22..22, validation_time_unix: 1767225600}.
    const STATEMENT_CBOR_HEX: &str = concat!(
        "a86b70726f66696c655f757269781e746f732e6167656e742d736572766963652e",
        "67756172616e746f722e76316e70726f66696c655f646967657374784773686132",
        "35363a313131313131313131313131313131313131313131313131313131313131",
        "313131313131313131313131313131313131313131313131313131313131313131",
        "316e736368656d615f76657273696f6e016f70726f66696c655f76657273696f6e",
        "0171617574686f726974795f7375626a65637478466167656e745f356135613561",
        "356135613561356135613561356135613561356135613561356135613561356135",
        "613561356135613561356135613561356135613561356135617476616c69646174",
        "696f6e5f74696d655f756e69781a6955b90076617574686f72697a65645f626f64",
        "795f64696765737478477368613235363a32323232323232323232323232323232",
        "323232323232323232323232323232323232323232323232323232323232323232",
        "32323232323232323232323232323276617574686f72697a65645f6f626a656374",
        "5f6b696e646d71756f74652d72657175657374",
    );
    /// The section 9 message of that statement under the quote-request domain,
    /// computed independently of this crate.
    const EXPECTED_MESSAGE_HEX: &str =
        "be1fe88332d0103a1a2b2209bdf3d7ea1cad3fd555fff895b81b92fbb5a94582";
    const QUOTE_REQUEST_DOMAIN: &str = "tos.service.agent-guarantor-quote-request-signature.v1";
    const FIRM_OFFER_DOMAIN: &str = "tos.service.agent-guarantor-firm-offer-signature.v1";

    /// SHA-256(domain || 0x00 || uint32_be(len(statement)) || statement).
    fn guarantor_message(domain: &str, statement: &[u8]) -> Vec<u8> {
        let length = u32::try_from(statement.len()).expect("statement length");
        let mut hash = Sha256::new();
        hash.update(domain.as_bytes());
        hash.update([0u8]);
        hash.update(length.to_be_bytes());
        hash.update(statement);
        hash.finalize().to_vec()
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Pure,
        HashSha256,
    }

    struct Refusal {
        name: &'static str,
        mode: Mode,
        context: &'static [u8],
        domain: &'static str,
    }

    const REFUSALS: [Refusal; 7] = [
        Refusal {
            name: "hash-ml-dsa-sha256",
            mode: Mode::HashSha256,
            context: AGENT_GUARANTOR_SIGNATURE_CONTEXT,
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "empty-context",
            mode: Mode::Pure,
            context: b"",
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "registry-context",
            mode: Mode::Pure,
            context: NATIVE_REGISTRY_SIGNATURE_CONTEXT,
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "agent-packet-context",
            mode: Mode::Pure,
            context: AGENT_PACKET_SIGNATURE_CONTEXT,
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "agent-contact-context",
            mode: Mode::Pure,
            context: AGENT_CONTACT_SIGNATURE_CONTEXT,
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "service-actor-context",
            mode: Mode::Pure,
            context: crate::service_actor::SERVICE_ACTOR_RESPOND_CONTEXT,
            domain: QUOTE_REQUEST_DOMAIN,
        },
        Refusal {
            name: "firm-offer-domain",
            mode: Mode::Pure,
            context: AGENT_GUARANTOR_SIGNATURE_CONTEXT,
            domain: FIRM_OFFER_DOMAIN,
        },
    ];

    fn sign(secret: &ml_dsa_44::PrivateKey, mode: Mode, message: &[u8], context: &[u8]) -> Vec<u8> {
        match mode {
            Mode::Pure => secret.try_sign_with_seed(&ZERO_RANDOMNESS, message, context),
            Mode::HashSha256 => {
                secret.try_hash_sign_with_seed(&ZERO_RANDOMNESS, message, context, &Ph::SHA256)
            }
        }
        .expect("deterministic signature")
        .to_vec()
    }

    fn verifies_in_own_mode(
        public_key: &ml_dsa_44::PublicKey,
        mode: Mode,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        let Ok(signature) = <[u8; NATIVE_REGISTRY_SIGNATURE_BYTES]>::try_from(signature) else {
            return false;
        };
        match mode {
            Mode::Pure => public_key.verify(message, &signature, context),
            Mode::HashSha256 => public_key.hash_verify(message, &signature, context, &Ph::SHA256),
        }
    }

    fn build() -> serde_json::Value {
        let statement = hex::decode(STATEMENT_CBOR_HEX).expect("statement hex");
        let message = guarantor_message(QUOTE_REQUEST_DOMAIN, &statement);
        let (public_key, secret) = ml_dsa_44::KG::keygen_from_seed(&SEED);
        let public_bytes = public_key.into_bytes().to_vec();
        let signature = sign(&secret, Mode::Pure, &message, AGENT_GUARANTOR_SIGNATURE_CONTEXT);
        let refusals: Vec<serde_json::Value> = REFUSALS
            .iter()
            .map(|refusal| {
                let refused_message = guarantor_message(refusal.domain, &statement);
                serde_json::json!({
                    "name": refusal.name,
                    "mode": match refusal.mode { Mode::Pure => "pure", Mode::HashSha256 => "hash-sha256" },
                    "context": String::from_utf8_lossy(refusal.context),
                    "signature_domain": refusal.domain,
                    "message_hex": hex::encode(&refused_message),
                    "signature_hex": hex::encode(sign(&secret, refusal.mode, &refused_message, refusal.context)),
                })
            })
            .collect();
        serde_json::json!({
            "schema": "tos.agent-guarantor-signature-vector.v1",
            "seed_hex": hex::encode(SEED),
            "context": String::from_utf8_lossy(AGENT_GUARANTOR_SIGNATURE_CONTEXT),
            "statement_cbor_hex": STATEMENT_CBOR_HEX,
            "signature_domain": QUOTE_REQUEST_DOMAIN,
            "message_hex": hex::encode(&message),
            "public_key_hex": hex::encode(&public_bytes),
            "key_id_hex": hex::encode(controller_key_id(&public_bytes).expect("key id")),
            "signature_hex": hex::encode(signature),
            "refusals": refusals,
        })
    }

    #[test]
    fn agent_guarantor_vector_reproduces_and_refuses_every_other_use() -> Result<()> {
        let built = build();
        if let Ok(path) = std::env::var("AGENT_GUARANTOR_VECTOR_OUT") {
            let mut text = serde_json::to_string_pretty(&built)?;
            text.push('\n');
            std::fs::write(&path, text)?;
            return Ok(());
        }
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE)?;
        assert_eq!(fixture, built, "the committed vector differs from the one the seed produces");

        let field = |value: &serde_json::Value, name: &str| -> Vec<u8> {
            hex::decode(value[name].as_str().expect(name)).expect(name)
        };
        let message = field(&fixture, "message_hex");
        assert_eq!(message.len(), AGENT_GUARANTOR_MESSAGE_BYTES);
        assert_eq!(hex::encode(&message), EXPECTED_MESSAGE_HEX);
        let public_bytes = field(&fixture, "public_key_hex");
        let signature = field(&fixture, "signature_hex");
        verify_ml_dsa_44(&public_bytes, &signature, &message, AGENT_GUARANTOR_SIGNATURE_CONTEXT)?;
        for other in CONTROLLER_SIGNATURE_CONTEXTS {
            if other != AGENT_GUARANTOR_SIGNATURE_CONTEXT {
                assert!(verify_ml_dsa_44(&public_bytes, &signature, &message, other).is_err());
            }
        }
        let key = ml_dsa_44::PublicKey::try_from_bytes(
            <[u8; NATIVE_REGISTRY_PUBLIC_KEY_BYTES]>::try_from(public_bytes.as_slice())
                .map_err(|_| anyhow!("public key width"))?,
        )
        .map_err(|e| anyhow!("public key: {e}"))?;
        let refusals = fixture["refusals"].as_array().expect("refusals");
        assert_eq!(refusals.len(), REFUSALS.len());
        for (refusal, entry) in REFUSALS.iter().zip(refusals) {
            let own_message = field(entry, "message_hex");
            let refused = field(entry, "signature_hex");
            assert!(
                verifies_in_own_mode(&key, refusal.mode, &own_message, refusal.context, &refused),
                "{} is not a valid signature in its own mode",
                refusal.name
            );
            assert!(
                verify_ml_dsa_44(
                    &public_bytes,
                    &refused,
                    &message,
                    AGENT_GUARANTOR_SIGNATURE_CONTEXT
                )
                .is_err(),
                "{} verified as a Guarantor authorization",
                refusal.name
            );
        }
        Ok(())
    }
}

/// The Action Authority signature vector, shared with the service protocol
/// implementation and the independent reference verifier. The key comes from a
/// fixed public seed and every signature uses the FIPS 204 deterministic
/// variant (all-zero randomness), so any implementation reproduces the bytes.
///
/// The committed file records every input: the canonical CBOR and domain of
/// each signed object, from which the 32-byte message is the framed SHA-256
/// `SHA-256(domain || 0x00 || uint32_be(len) || canonical)`. The check mode
/// rebuilds the whole file from those inputs and the seed. With
/// `ACTION_AUTHORITY_VECTOR_INPUTS=<inputs.json>` and
/// `ACTION_AUTHORITY_VECTOR_OUT=<path>` the test writes a new vector for the
/// given inputs instead of comparing.
#[cfg(test)]
mod action_authority_vector {
    use super::*;
    use fips204::Ph;
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

    const FIXTURE: &str =
        include_str!("../tests/fixtures/native_registry/action-authority-signature-vector.json");
    const SCHEMA: &str = "tos.action-authority-signature-vector.v1";
    const SEED: [u8; 32] = [0x41; 32];
    const ZERO_RANDOMNESS: [u8; 32] = [0; 32];
    /// The four Action Authority signature domains (without the trailing NUL).
    const DOMAINS: [&str; 4] = [
        "tos.writer-fence.v1",
        "tos.authorized-action-proof.v1",
        "tos.agent-relay-side-effect-admission-receipt-signature.v1",
        "tos.service.agent-guarantor-stage-action-admission-signature.v1",
    ];
    const DIFFERENTIAL_DOMAIN: &[u8] = b"tos.mldsa44-differential.v1";
    const DIFFERENTIAL_LENGTHS: [usize; 6] = [0, 1, 32, 33, 1000, 8192];

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Pure,
        HashSha256,
    }

    fn framed_message(domain: &str, canonical: &[u8]) -> Vec<u8> {
        let length = u32::try_from(canonical.len()).expect("canonical length");
        let mut hash = Sha256::new();
        hash.update(domain.as_bytes());
        hash.update([0u8]);
        hash.update(length.to_be_bytes());
        hash.update(canonical);
        hash.finalize().to_vec()
    }

    /// SHA-256 counter-mode bytes of the differential message for a seed and length.
    fn differential_message(seed: &[u8; 32], length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length + 32);
        let mut counter: u32 = 0;
        while out.len() < length {
            let mut hash = Sha256::new();
            hash.update(DIFFERENTIAL_DOMAIN);
            hash.update(seed);
            hash.update(u32::try_from(length).expect("length").to_be_bytes());
            hash.update(counter.to_be_bytes());
            out.extend_from_slice(&hash.finalize());
            counter += 1;
        }
        out.truncate(length);
        out
    }

    fn sign(secret: &ml_dsa_44::PrivateKey, mode: Mode, message: &[u8], context: &[u8]) -> Vec<u8> {
        match mode {
            Mode::Pure => secret.try_sign_with_seed(&ZERO_RANDOMNESS, message, context),
            Mode::HashSha256 => {
                secret.try_hash_sign_with_seed(&ZERO_RANDOMNESS, message, context, &Ph::SHA256)
            }
        }
        .expect("deterministic signature")
        .to_vec()
    }

    fn mode_name(mode: Mode) -> &'static str {
        match mode {
            Mode::Pure => "pure",
            Mode::HashSha256 => "hash-sha256",
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// (name, domain, canonical CBOR) of each signed object, in file order.
    fn inputs(value: &serde_json::Value) -> Vec<(String, String, Vec<u8>)> {
        value["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(|entry| {
                (
                    entry["name"].as_str().expect("name").to_owned(),
                    entry["signature_domain"].as_str().expect("signature_domain").to_owned(),
                    hex::decode(entry["canonical_cbor_hex"].as_str().expect("canonical_cbor_hex"))
                        .expect("canonical hex"),
                )
            })
            .collect()
    }

    fn build(objects: &[(String, String, Vec<u8>)]) -> serde_json::Value {
        assert_eq!(objects.len(), DOMAINS.len(), "one signed object per Action Authority domain");
        for (index, (_, domain, _)) in objects.iter().enumerate() {
            assert_eq!(domain, DOMAINS[index], "objects follow the domain order");
        }
        let (public_key, secret) = ml_dsa_44::KG::keygen_from_seed(&SEED);
        let public_bytes = public_key.into_bytes().to_vec();
        let messages: Vec<serde_json::Value> = objects
            .iter()
            .map(|(name, domain, canonical)| {
                let message = framed_message(domain, canonical);
                serde_json::json!({
                    "name": name,
                    "signature_domain": domain,
                    "canonical_cbor_hex": hex::encode(canonical),
                    "message_hex": hex::encode(&message),
                    "signature_hex": hex::encode(sign(&secret, Mode::Pure, &message, ACTION_AUTHORITY_SIGNATURE_CONTEXT)),
                })
            })
            .collect();
        let (_, primary_domain, primary_canonical) = &objects[0];
        let mut refusals = vec![(
            "hash-ml-dsa-sha256".to_owned(),
            Mode::HashSha256,
            ACTION_AUTHORITY_SIGNATURE_CONTEXT,
            primary_domain.clone(),
        )];
        let other_contexts: [(&str, &[u8]); 7] = [
            ("empty-context", b""),
            ("registry-context", NATIVE_REGISTRY_SIGNATURE_CONTEXT),
            ("agent-packet-context", AGENT_PACKET_SIGNATURE_CONTEXT),
            ("agent-contact-context", AGENT_CONTACT_SIGNATURE_CONTEXT),
            ("agent-guarantor-context", AGENT_GUARANTOR_SIGNATURE_CONTEXT),
            ("agent-account-auth-context", crate::agent_account_auth::MLDSA44_AUTH_CONTEXT),
            ("service-actor-context", crate::service_actor::SERVICE_ACTOR_RESPOND_CONTEXT),
        ];
        for (name, context) in other_contexts {
            refusals.push((name.to_owned(), Mode::Pure, context, primary_domain.clone()));
        }
        for domain in DOMAINS.iter().skip(1) {
            refusals.push((
                format!("domain-{domain}"),
                Mode::Pure,
                ACTION_AUTHORITY_SIGNATURE_CONTEXT,
                (*domain).to_owned(),
            ));
        }
        let refusals: Vec<serde_json::Value> = refusals
            .iter()
            .map(|(name, mode, context, domain)| {
                let message = framed_message(domain, primary_canonical);
                serde_json::json!({
                    "name": name,
                    "mode": mode_name(*mode),
                    "context": String::from_utf8_lossy(context),
                    "signature_domain": domain,
                    "message_hex": hex::encode(&message),
                    "signature_hex": hex::encode(sign(&secret, *mode, &message, context)),
                })
            })
            .collect();
        let long_context = vec![b'x'; 255];
        let contexts: [&[u8]; 4] = [
            ACTION_AUTHORITY_SIGNATURE_CONTEXT,
            AGENT_GUARANTOR_SIGNATURE_CONTEXT,
            b"",
            &long_context,
        ];
        let mut differential = Vec::new();
        for seed_byte in 0u8..16 {
            let seed = [seed_byte; 32];
            let (key, signing) = ml_dsa_44::KG::keygen_from_seed(&seed);
            let key_bytes = key.into_bytes().to_vec();
            for length in DIFFERENTIAL_LENGTHS {
                let message = differential_message(&seed, length);
                for context in contexts {
                    differential.push(serde_json::json!({
                        "seed_hex": hex::encode(seed),
                        "mode": "pure",
                        "context": String::from_utf8_lossy(context),
                        "message_length": length,
                        "public_key_sha256": sha256_hex(&key_bytes),
                        "signature_sha256": sha256_hex(&sign(&signing, Mode::Pure, &message, context)),
                    }));
                }
            }
            if seed_byte < 4 {
                let message = differential_message(&seed, 33);
                differential.push(serde_json::json!({
                    "seed_hex": hex::encode(seed),
                    "mode": "hash-sha256",
                    "context": String::from_utf8_lossy(ACTION_AUTHORITY_SIGNATURE_CONTEXT),
                    "message_length": 33,
                    "public_key_sha256": sha256_hex(&key_bytes),
                    "signature_sha256": sha256_hex(&sign(&signing, Mode::HashSha256, &message,
                        ACTION_AUTHORITY_SIGNATURE_CONTEXT)),
                }));
            }
        }
        serde_json::json!({
            "schema": SCHEMA,
            "seed_hex": hex::encode(SEED),
            "context": String::from_utf8_lossy(ACTION_AUTHORITY_SIGNATURE_CONTEXT),
            "public_key_hex": hex::encode(&public_bytes),
            "key_id_hex": hex::encode(controller_key_id(&public_bytes).expect("key id")),
            "messages": messages,
            "refusals": refusals,
            "differential": {
                "message_rule": "SHA-256 counter mode: concatenate SHA-256(\"tos.mldsa44-differential.v1\" || seed || uint32_be(length) || uint32_be(counter)) for counter = 0, 1, ... and truncate to length",
                "entries": differential,
            },
        })
    }

    #[test]
    fn action_authority_vector_reproduces_and_refuses_every_other_use() -> Result<()> {
        if let Ok(path) = std::env::var("ACTION_AUTHORITY_VECTOR_INPUTS") {
            let given: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
            let built = build(&inputs(&given));
            let out = std::env::var("ACTION_AUTHORITY_VECTOR_OUT")
                .map_err(|_| anyhow!("ACTION_AUTHORITY_VECTOR_OUT names the output"))?;
            let mut text = serde_json::to_string_pretty(&built)?;
            text.push('\n');
            std::fs::write(&out, text)?;
            return Ok(());
        }
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE)?;
        assert_eq!(fixture["schema"], SCHEMA);
        let built = build(&inputs(&fixture));
        assert_eq!(
            fixture, built,
            "the committed vector differs from the one its inputs and seed produce"
        );

        let field = |value: &serde_json::Value, name: &str| -> Vec<u8> {
            hex::decode(value[name].as_str().expect(name)).expect(name)
        };
        let public_bytes = field(&fixture, "public_key_hex");
        let key = ml_dsa_44::PublicKey::try_from_bytes(
            <[u8; NATIVE_REGISTRY_PUBLIC_KEY_BYTES]>::try_from(public_bytes.as_slice())
                .map_err(|_| anyhow!("public key width"))?,
        )
        .map_err(|e| anyhow!("public key: {e}"))?;
        let messages = fixture["messages"].as_array().expect("messages");
        for (index, entry) in messages.iter().enumerate() {
            let message = field(entry, "message_hex");
            assert_eq!(message.len(), ACTION_AUTHORITY_MESSAGE_BYTES);
            let signature = field(entry, "signature_hex");
            verify_ml_dsa_44(
                &public_bytes,
                &signature,
                &message,
                ACTION_AUTHORITY_SIGNATURE_CONTEXT,
            )?;
            for other in CONTROLLER_SIGNATURE_CONTEXTS {
                if other != ACTION_AUTHORITY_SIGNATURE_CONTEXT {
                    assert!(verify_ml_dsa_44(&public_bytes, &signature, &message, other).is_err());
                }
            }
            // A signature for one object kind never verifies as another.
            for (other_index, other) in messages.iter().enumerate() {
                if other_index != index {
                    let other_message = field(other, "message_hex");
                    assert!(
                        verify_ml_dsa_44(
                            &public_bytes,
                            &signature,
                            &other_message,
                            ACTION_AUTHORITY_SIGNATURE_CONTEXT
                        )
                        .is_err()
                    );
                }
            }
        }
        let primary = field(&messages[0], "message_hex");
        for entry in fixture["refusals"].as_array().expect("refusals") {
            let own_message = field(entry, "message_hex");
            let refused = field(entry, "signature_hex");
            let context = entry["context"].as_str().expect("context").as_bytes();
            let signature = <[u8; NATIVE_REGISTRY_SIGNATURE_BYTES]>::try_from(refused.as_slice())
                .map_err(|_| anyhow!("signature width"))?;
            let own_valid = match entry["mode"].as_str().expect("mode") {
                "pure" => key.verify(&own_message, &signature, context),
                "hash-sha256" => key.hash_verify(&own_message, &signature, context, &Ph::SHA256),
                other => bail!("unknown refusal mode {other}"),
            };
            assert!(own_valid, "{} is not a valid signature in its own mode", entry["name"]);
            assert!(
                verify_ml_dsa_44(
                    &public_bytes,
                    &refused,
                    &primary,
                    ACTION_AUTHORITY_SIGNATURE_CONTEXT
                )
                .is_err(),
                "{} verified as the primary Action Authority signature",
                entry["name"]
            );
        }
        Ok(())
    }
}

pub(crate) fn native_signature_chain(
    action: &Cell,
    signatures: &[NativeControllerSignature],
    allow_empty: bool,
) -> Result<Cell> {
    use anyhow::{Context, ensure};
    ensure!(
        signatures.len() <= NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS
            && (allow_empty || !signatures.is_empty()),
        "native registry signature count"
    );
    let hash: [u8; 32] = *action.repr_hash().as_array();
    let mut sorted = Vec::with_capacity(signatures.len());
    for s in signatures {
        sorted.push((s.key_id()?, s));
    }
    sorted.sort_by_key(|entry| entry.0);
    for (i, (key_id, s)) in sorted.iter().enumerate() {
        ensure!(i == 0 || sorted[i - 1].0 != *key_id, "duplicate native registry signature");
        verify_native_signature(&s.public_key, &s.signature, &hash)
            .with_context(|| format!("signature of controller {}", hex::encode(key_id)))?;
    }
    let mut next = None;
    for (key_id, s) in sorted.iter().rev() {
        let mut b = BuilderData::new();
        b.append_raw(key_id, 256)?.checked_append_reference(stored_bytes(&s.signature)?)?;
        if let Some(cell) = next {
            b.checked_append_reference(cell)?;
        }
        next = Some(b.into_cell()?);
    }
    let mut root = BuilderData::new();
    root.append_u8(u8::try_from(sorted.len())?)?;
    if let Some(cell) = next {
        root.checked_append_reference(cell)?;
    }
    root.into_cell()
}

/// Build the caller-to-Agent envelope after exact domain and signature checks.
/// Capability actions route through their owning Agent; this function does not
/// infer that destination, current policy, threshold, consent or predecessor.
pub fn build_native_submission(
    domain: &NativeRegistryDomain,
    action: &Cell,
    query_id: u64,
    authority: &[NativeControllerSignature],
    counterparty: &[NativeControllerSignature],
) -> Result<Cell> {
    use chain_block::SliceData;
    check_native_action_domain(action, domain)?;
    let mut header = SliceData::load_cell(action.clone())?;
    header.get_next_u32()?;
    header.get_next_u16()?;
    let kind = header.get_next_byte()?;
    // Policy update and recovery initiation need possession of the policy they
    // install, a transfer needs the receiving owner's consent: the contract
    // refuses each of them without counterparty signatures, every other kind
    // with any.
    if native_kind_takes_counterparty(kind) {
        anyhow::ensure!(
            !counterparty.is_empty(),
            "native registry counterparty consent required for action kind {kind}"
        );
    } else {
        anyhow::ensure!(
            counterparty.is_empty(),
            "unexpected native registry counterparty signatures"
        );
    }
    let auth = native_signature_chain(action, authority, false)?;
    let counter = native_signature_chain(action, counterparty, true)?;
    // The opcode follows the target object, not the kind's number: an Agent
    // action (kinds 1..=6 and 11) is a submit, a Capability action goes to its
    // owning Agent for authorization. The contract refuses an Agent action
    // sent as a Capability authorization with 2203.
    let opcode = match native_action_target_kind(kind)? {
        1 => NATIVE_REGISTRY_OP_SUBMIT,
        _ => NATIVE_REGISTRY_OP_AUTHORIZE_CAPABILITY,
    };
    let mut body = BuilderData::new();
    body.append_u32(opcode)?.append_u64(query_id)?;
    body.checked_append_reference(action.clone())?;
    body.checked_append_reference(auth)?;
    body.checked_append_reference(counter)?;
    body.into_cell()
}

#[cfg(test)]
mod signature_tests {
    use super::*;
    fn fixture(kind: u8) -> Result<(NativeRegistryDomain, Cell)> {
        let d = NativeRegistryDomain {
            genesis_root: [1; 32],
            genesis_file: [2; 32],
            network_tag: [3; 32],
            runtime_code_hash: [4; 32],
        };
        let a = build_native_action(
            &d,
            &NativeRegistryAction {
                kind,
                generation: 1,
                sequence: 1,
                object_id: [5; 32],
                predecessor: [0; 32],
                nonce: [6; 32],
                payload: Cell::default(),
            },
        )?;
        Ok((d, a))
    }
    fn public_fixture_signature(action: &Cell, seed: u8) -> NativeControllerSignature {
        // Deliberately public deterministic test fixture, never an operational key.
        sign_native_action(&[seed; 32], action).expect("fixture signature")
    }
    #[test]
    fn submission_checks_signatures_and_canonical_order() -> Result<()> {
        use chain_block::SliceData;
        let (d, a) = fixture(1)?;
        let x = public_fixture_signature(&a, 71);
        let y = public_fixture_signature(&a, 72);
        let body = build_native_submission(&d, &a, 9, &[x.clone(), y.clone()], &[])?;
        assert_eq!(body, build_native_submission(&d, &a, 9, &[y, x], &[])?);
        let mut s = SliceData::load_cell(body)?;
        assert_eq!(s.get_next_u32()?, 0x4e560001);
        assert_eq!(s.get_next_u64()?, 9);
        Ok(())
    }
    #[test]
    fn signature_errors_and_width_stay_refused() -> Result<()> {
        let (d, a) = fixture(1)?;
        let x = public_fixture_signature(&a, 73);
        let mut bad = x.clone();
        bad.signature[3] ^= 1;
        assert!(
            build_native_submission(&d, &a, 1, &[bad], &[])
                .err()
                .is_some_and(|e| format!("{e:#}").contains("signature verification failed"))
        );
        // A signature under another context, or by another key, does not verify.
        let mut foreign = x.clone();
        foreign.public_key = native_public_key_from_seed(&[99; 32]);
        assert!(build_native_submission(&d, &a, 1, &[foreign], &[]).is_err());
        let mut short = x.clone();
        short.signature.pop();
        assert!(
            build_native_submission(&d, &a, 1, &[short], &[])
                .err()
                .is_some_and(|e| format!("{e:#}").contains("2420 bytes"))
        );
        let mut ed25519_sized = x.clone();
        ed25519_sized.public_key.truncate(32);
        assert!(build_native_submission(&d, &a, 1, &[ed25519_sized], &[]).is_err());
        assert!(
            build_native_submission(&d, &a, 1, &[x.clone(), x], &[])
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate"))
        );
        assert!(
            build_native_submission(&d, &a, 1, &[], &[])
                .err()
                .is_some_and(|e| e.to_string().contains("signature count"))
        );
        let too_many: Vec<_> = (1..=9).map(|s| public_fixture_signature(&a, s)).collect();
        assert!(
            build_native_submission(&d, &a, 1, &too_many, &[])
                .err()
                .is_some_and(|e| e.to_string().contains("signature count"))
        );
        Ok(())
    }
    #[test]
    fn counterparty_and_domain_are_separate_from_crypto() -> Result<()> {
        use chain_block::SliceData;
        let (d, a) = fixture(1)?;
        let x = public_fixture_signature(&a, 74);
        assert!(
            build_native_submission(&d, &a, 1, &[x.clone()], &[x.clone()])
                .err()
                .is_some_and(|e| e.to_string().contains("unexpected native registry counterparty"))
        );
        let mut wrong = d;
        wrong.genesis_root[0] ^= 1;
        assert!(
            build_native_submission(&wrong, &a, 1, &[x], &[])
                .err()
                .is_some_and(|e| e.to_string().contains("configured domain mismatch"))
        );
        let (d, a) = fixture(9)?;
        let x = public_fixture_signature(&a, 75);
        let body = build_native_submission(&d, &a, 1, &[x.clone()], &[x])?;
        let mut s = SliceData::load_cell(body)?;
        assert_eq!(s.get_next_u32()?, 0x4e560002);
        Ok(())
    }
    #[test]
    fn opcode_follows_the_target_object_not_the_kind_number() -> Result<()> {
        use chain_block::SliceData;
        for kind in 1..=11u8 {
            let (d, a) = fixture(kind)?;
            let x = public_fixture_signature(&a, 76);
            let counter =
                if native_kind_takes_counterparty(kind) { vec![x.clone()] } else { Vec::new() };
            let body = build_native_submission(&d, &a, 1, &[x], &counter)?;
            let mut s = SliceData::load_cell(body)?;
            let expected =
                if native_action_target_kind(kind)? == 1 { 0x4e560001 } else { 0x4e560002 };
            assert_eq!(s.get_next_u32()?, expected, "opcode of kind {kind}");
        }
        assert_eq!(native_action_target_kind(NATIVE_KIND_WITHDRAW_AGENT_DELEGATION)?, 1);
        Ok(())
    }
}

/// Message opcode of an Agent action sent to the Agent's registry object.
pub const NATIVE_REGISTRY_OP_SUBMIT: u32 = 0x4e56_0001;
/// Message opcode of a Capability action sent to its owning Agent for authorization.
pub const NATIVE_REGISTRY_OP_AUTHORIZE_CAPABILITY: u32 = 0x4e56_0002;

/// Action kinds, as numbered by the contract.
pub const NATIVE_KIND_REGISTER_AGENT: u8 = 1;
pub const NATIVE_KIND_UPDATE_AGENT_POLICY: u8 = 2;
pub const NATIVE_KIND_DELEGATE_AGENT: u8 = 3;
pub const NATIVE_KIND_INITIATE_RECOVERY: u8 = 4;
pub const NATIVE_KIND_COMPLETE_RECOVERY: u8 = 5;
pub const NATIVE_KIND_REVOKE_AGENT: u8 = 6;
pub const NATIVE_KIND_REGISTER_CAPABILITY: u8 = 7;
pub const NATIVE_KIND_ADD_CAPABILITY_VERSION: u8 = 8;
pub const NATIVE_KIND_TRANSFER_CAPABILITY: u8 = 9;
pub const NATIVE_KIND_REVOKE_CAPABILITY: u8 = 10;
pub const NATIVE_KIND_WITHDRAW_AGENT_DELEGATION: u8 = 11;

/// Most live delegations one Agent may hold in one authorization epoch; the
/// contract refuses an add while this many are live.
pub const NATIVE_REGISTRY_MAX_DELEGATIONS: u16 = 128;
/// Most delegations one Agent may admit in one authorization epoch, live and
/// withdrawn together; the contract refuses an add once this many were admitted.
pub const NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS: u16 = 384;
/// Most versions one Capability may hold; the contract refuses the next one.
pub const NATIVE_REGISTRY_MAX_VERSIONS: u16 = 256;

const MAGIC_STATE: u32 = 0x4e56_5331;
/// Schema of both typed state kinds of this registry release. A state of any
/// other schema is refused, never read as this one.
pub const NATIVE_REGISTRY_STATE_SCHEMA: u16 = 2;
const STATE_SCHEMA: u16 = NATIVE_REGISTRY_STATE_SCHEMA;

/// Release BOC of `tos-service-native-registry-v2`, the code the builders and
/// decoders of this module describe. `tos-service-native-registry-v2.release.json`
/// pins its code hash; a test holds this copy to that manifest. The earlier
/// v1 release stays frozen beside it for the networks that run it.
pub const NATIVE_REGISTRY_RELEASE_CODE_B64: &str =
    include_str!("../../../../../crypto/smartcont/tos-service-native-registry-v2.boc.base64");

/// The release code cell.
pub fn native_registry_release_code() -> Result<Cell> {
    use anyhow::Context;
    let encoded: String = NATIVE_REGISTRY_RELEASE_CODE_B64.split_whitespace().collect();
    let bytes = chain_block::base64_decode(&encoded).context("native registry release base64")?;
    chain_block::read_single_root_boc(bytes).context("native registry release BOC")
}

/// Whether the contract requires counterparty signatures for `kind`: possession
/// of the policy a policy update or recovery initiation installs, and the
/// receiving owner's consent to a capability transfer.
pub fn native_kind_takes_counterparty(kind: u8) -> bool {
    matches!(
        kind,
        NATIVE_KIND_UPDATE_AGENT_POLICY
            | NATIVE_KIND_INITIATE_RECOVERY
            | NATIVE_KIND_TRANSFER_CAPABILITY
    )
}

/// The purpose a signer must hold for `kind` (the contract's `required_purpose`).
pub fn required_native_purpose(kind: u8) -> Result<u16> {
    match kind {
        NATIVE_KIND_REGISTER_AGENT | NATIVE_KIND_UPDATE_AGENT_POLICY | NATIVE_KIND_REVOKE_AGENT => {
            Ok(PURPOSE_AGENT_CONTROL)
        }
        NATIVE_KIND_DELEGATE_AGENT | NATIVE_KIND_WITHDRAW_AGENT_DELEGATION => {
            Ok(PURPOSE_DELEGATION)
        }
        NATIVE_KIND_INITIATE_RECOVERY | NATIVE_KIND_COMPLETE_RECOVERY => Ok(PURPOSE_RECOVERY),
        NATIVE_KIND_REGISTER_CAPABILITY..=NATIVE_KIND_REVOKE_CAPABILITY => {
            Ok(PURPOSE_CAPABILITY_CONTROL)
        }
        other => bail!("unknown native registry action kind {other}"),
    }
}

impl NativeRegistryDomain {
    /// The identity domain of one chain: its genesis root and file hashes, the
    /// SHA-256 of an explicit network label, and the runtime code hash. The
    /// label is never defaulted here; the caller names it.
    pub fn for_label(
        genesis_root: [u8; 32],
        genesis_file: [u8; 32],
        network_label: &[u8],
        runtime_code_hash: [u8; 32],
    ) -> Result<Self> {
        use sha2::{Digest, Sha256};
        anyhow::ensure!(
            (1..=127).contains(&network_label.len()),
            "native registry network label length"
        );
        anyhow::ensure!(
            network_label.iter().all(|b| (0x21..=0x7e).contains(b)),
            "native registry network label must be printable non-space ASCII"
        );
        let domain = NativeRegistryDomain {
            genesis_root,
            genesis_file,
            network_tag: Sha256::digest(network_label).into(),
            runtime_code_hash,
        };
        validate_native_domain(&domain)?;
        Ok(domain)
    }
}

/// Canonical protocol text (a version name): printable non-space ASCII,
/// 1..=128 bytes, as a minimal byte-aligned snake, with its SHA-256. The
/// contract's `validate_protocol_text` admits exactly this shape.
fn native_protocol_text(text: &[u8]) -> Result<([u8; 32], Cell)> {
    use anyhow::ensure;
    use sha2::{Digest, Sha256};
    ensure!((1..=128).contains(&text.len()), "native registry version length");
    ensure!(text.iter().all(|b| (0x21..=0x7e).contains(b)), "native registry version characters");
    let hash: [u8; 32] = Sha256::digest(text).into();
    let mut name = BuilderData::new();
    match text.split_at_checked(127) {
        Some((head, tail)) if !tail.is_empty() => {
            let mut rest = BuilderData::new();
            rest.append_raw(tail, tail.len() * 8)?;
            name.append_raw(head, 1016)?.checked_append_reference(rest.into_cell()?)?;
        }
        _ => {
            name.append_raw(text, text.len() * 8)?;
        }
    }
    Ok((hash, name.into_cell()?))
}

/// Payload of a policy update: the next policy (its controllers must all sign
/// as counterparty, proving possession).
pub fn build_native_update_policy_payload(next: &NativePolicy) -> Result<Cell> {
    let mut b = BuilderData::new();
    b.checked_append_reference(build_policy(next)?)?;
    b.into_cell()
}

fn native_delegation_payload(digest: [u8; 32], expected_epoch: u64) -> Result<Cell> {
    anyhow::ensure!(digest != [0; 32], "zero native registry delegation");
    anyhow::ensure!(expected_epoch != 0, "zero native registry authorization epoch");
    let mut b = BuilderData::new();
    b.append_raw(&digest, 256)?.append_u64(expected_epoch)?;
    b.into_cell()
}

/// Payload of a delegation add: a nonzero 256-bit digest and the Agent's
/// current authorization epoch, which the action signature binds.
pub fn build_native_delegate_payload(digest: [u8; 32], expected_epoch: u64) -> Result<Cell> {
    native_delegation_payload(digest, expected_epoch)
}

/// Payload of a delegation withdrawal: the live digest and the Agent's current
/// authorization epoch.
pub fn build_native_withdraw_delegation_payload(
    digest: [u8; 32],
    expected_epoch: u64,
) -> Result<Cell> {
    native_delegation_payload(digest, expected_epoch)
}

/// Payload of a recovery initiation: the unix time after which it may complete
/// and the recovery policy (whose controllers all sign as counterparty). The
/// contract requires `execute_after >= now + current timelock` at execution.
pub fn build_native_initiate_recovery_payload(
    execute_after: u64,
    recovery: &NativePolicy,
) -> Result<Cell> {
    anyhow::ensure!(execute_after > 0, "zero native registry recovery time");
    let mut b = BuilderData::new();
    b.append_u64(execute_after)?.checked_append_reference(build_policy(recovery)?)?;
    b.into_cell()
}

/// Payload of a recovery completion: the hash of the initiating action.
pub fn build_native_complete_recovery_payload(initiation: [u8; 32]) -> Result<Cell> {
    anyhow::ensure!(initiation != [0; 32], "zero native registry recovery initiation");
    let mut b = BuilderData::new();
    b.append_raw(&initiation, 256)?;
    b.into_cell()
}

/// Payload of an Agent revocation: empty.
pub fn build_native_revoke_agent_payload() -> Result<Cell> {
    BuilderData::new().into_cell()
}

/// Payload of a new Capability version under its current owner Agent.
pub fn build_native_add_version_payload(
    owner_agent: [u8; 32],
    version: &[u8],
    manifest_digest: [u8; 32],
) -> Result<Cell> {
    anyhow::ensure!(owner_agent != [0; 32], "zero native registry capability owner");
    anyhow::ensure!(manifest_digest != [0; 32], "zero native registry manifest digest");
    let (version_hash, name) = native_protocol_text(version)?;
    let mut b = BuilderData::new();
    b.append_raw(&owner_agent, 256)?
        .append_raw(&version_hash, 256)?
        .append_raw(&manifest_digest, 256)?
        .checked_append_reference(name)?;
    b.into_cell()
}

/// Payload of a Capability transfer between two distinct owner Agents.
pub fn build_native_transfer_payload(old_owner: [u8; 32], new_owner: [u8; 32]) -> Result<Cell> {
    anyhow::ensure!(
        old_owner != [0; 32] && new_owner != [0; 32],
        "zero native registry capability owner"
    );
    anyhow::ensure!(old_owner != new_owner, "native registry transfer to the same owner");
    let mut b = BuilderData::new();
    b.append_raw(&old_owner, 256)?.append_raw(&new_owner, 256)?;
    b.into_cell()
}

/// Payload of a Capability revocation: the whole Capability (tombstone) when
/// `version` is `None`, otherwise that one version.
pub fn build_native_revoke_capability_payload(
    owner_agent: [u8; 32],
    version: Option<&[u8]>,
) -> Result<Cell> {
    anyhow::ensure!(owner_agent != [0; 32], "zero native registry capability owner");
    let mut b = BuilderData::new();
    b.append_raw(&owner_agent, 256)?;
    match version {
        None => {
            b.append_bit_zero()?;
        }
        Some(text) => {
            let (hash, name) = native_protocol_text(text)?;
            b.append_bit_one()?.append_raw(&hash, 256)?.checked_append_reference(name)?;
        }
    }
    b.into_cell()
}

fn next_bytes32(s: &mut chain_block::SliceData, what: &str) -> Result<[u8; 32]> {
    use anyhow::Context;
    s.get_next_bytes(32)?.try_into().ok().with_context(|| format!("{what} width"))
}

/// Decode a stored policy cell. Refuses anything that does not re-encode to the
/// identical cell through [`build_policy`], so a decoded policy is exactly one
/// the contract admits.
pub fn decode_native_policy(cell: &Cell) -> Result<NativePolicy> {
    use anyhow::ensure;
    use chain_block::SliceData;
    let mut s = SliceData::load_cell(cell.clone())?;
    ensure!(
        s.get_next_u32()? == MAGIC_POLICY && s.get_next_u16()? == POLICY_SCHEMA,
        "native registry policy tag or schema"
    );
    let threshold = s.get_next_u32()?;
    let recovery_threshold = s.get_next_u32()?;
    let recovery_timelock = s.get_next_u64()?;
    let count = usize::from(s.get_next_byte()?);
    ensure!(
        (1..=NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS).contains(&count),
        "native registry policy controller count"
    );
    let mut cursor = s.checked_drain_reference()?;
    ensure!(
        s.remaining_bits() == 0 && s.remaining_references() == 0,
        "native registry policy trailing data"
    );
    let mut controllers = Vec::with_capacity(count);
    for index in 0..count {
        let mut c = SliceData::load_cell(cursor.clone())?;
        let key_id = next_bytes32(&mut c, "controller key id")?;
        let weight = c.get_next_u32()?;
        let purposes = c.get_next_u16()?;
        let recovery = c.get_next_bit()?;
        ensure!(
            recovery == (purposes & PURPOSE_RECOVERY != 0),
            "native registry controller recovery flag"
        );
        let public_key =
            read_stored_bytes(&c.checked_drain_reference()?, NATIVE_REGISTRY_PUBLIC_KEY_BYTES)?;
        ensure!(controller_key_id(&public_key)? == key_id, "native registry controller key id");
        let last = index.checked_add(1) == Some(count);
        if !last {
            cursor = c.checked_drain_reference()?;
        }
        ensure!(
            c.remaining_bits() == 0 && c.remaining_references() == 0,
            "native registry controller trailing data"
        );
        controllers.push(NativePolicyController { public_key, weight, purposes });
    }
    let policy = NativePolicy { threshold, recovery_threshold, recovery_timelock, controllers };
    ensure!(
        build_policy(&policy)?.repr_hash() == cell.repr_hash(),
        "native registry policy is not canonical"
    );
    Ok(policy)
}

/// Check, before anything is signed, that `signers` -- controller key ids --
/// meet `policy` for `kind` the way the contract's `verify_signatures` will:
/// every signer a controller with the required purpose (and the recovery flag
/// for recovery kinds), no duplicates, and the weight reaching the threshold
/// (the recovery threshold for recovery kinds).
pub fn check_native_threshold(policy: &NativePolicy, signers: &[[u8; 32]], kind: u8) -> Result<()> {
    use anyhow::ensure;
    let required = required_native_purpose(kind)?;
    let recovery_mode =
        matches!(kind, NATIVE_KIND_INITIATE_RECOVERY | NATIVE_KIND_COMPLETE_RECOVERY);
    ensure!(
        !signers.is_empty() && signers.len() <= NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS,
        "native registry signer count"
    );
    let mut sorted = signers.to_vec();
    sorted.sort();
    ensure!(sorted.windows(2).all(|w| w[0] != w[1]), "duplicate native registry signer");
    let mut controllers = Vec::with_capacity(policy.controllers.len());
    for controller in &policy.controllers {
        controllers.push((controller_key_id(&controller.public_key)?, controller));
    }
    let mut total: u64 = 0;
    for signer in &sorted {
        let (_, controller) = controllers
            .iter()
            .find(|(id, _)| id == signer)
            .ok_or_else(|| anyhow::anyhow!("signer {} is not a controller", hex::encode(signer)))?;
        ensure!(
            controller.purposes & required != 0,
            "signer {} lacks the purpose action kind {kind} requires",
            hex::encode(signer)
        );
        if recovery_mode {
            ensure!(
                controller.purposes & PURPOSE_RECOVERY != 0,
                "signer {} is not a recovery controller",
                hex::encode(signer)
            );
        }
        total = total
            .checked_add(u64::from(controller.weight))
            .ok_or_else(|| anyhow::anyhow!("signer weight total overflows"))?;
    }
    let wanted =
        u64::from(if recovery_mode { policy.recovery_threshold } else { policy.threshold });
    ensure!(total >= wanted, "signer weight {total} is below the threshold {wanted}");
    Ok(())
}

/// Check that `signers` -- controller key ids -- are exactly the controller set
/// of `policy`: the contract requires a possession signature from every
/// controller of a policy it installs.
pub fn check_native_possession(policy: &NativePolicy, signers: &[[u8; 32]]) -> Result<()> {
    let mut wanted = Vec::with_capacity(policy.controllers.len());
    for controller in &policy.controllers {
        wanted.push(controller_key_id(&controller.public_key)?);
    }
    wanted.sort();
    let mut given = signers.to_vec();
    given.sort();
    anyhow::ensure!(
        wanted == given,
        "possession needs a signature from exactly every controller of the installed policy"
    );
    Ok(())
}

/// A pending recovery stored on an Agent.
#[derive(Clone, Debug)]
pub struct NativePendingRecovery {
    pub initiation: [u8; 32],
    pub old_policy_hash: [u8; 32],
    pub execute_after: u64,
    pub policy: Cell,
}

/// One stored delegation of an Agent's current epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeDelegationEntry {
    pub digest: [u8; 32],
    /// The epoch the digest was admitted in; a decoded state guarantees it is
    /// the Agent's current authorization epoch.
    pub admission_epoch: u64,
    pub withdrawn: bool,
}

/// Kind-specific part of a stored registry object.
#[derive(Clone, Debug)]
pub enum NativeRegistryStateDetail {
    Agent {
        policy: Cell,
        /// The current authorization epoch, strictly positive.
        authorization_epoch: u64,
        /// Live digests of the current epoch.
        live_delegations: u16,
        /// Digests admitted in the current epoch, live and withdrawn.
        admitted_delegations: u16,
        delegation_root: Option<Cell>,
        /// Every entry of the current epoch in ascending digest order.
        delegation_entries: Vec<NativeDelegationEntry>,
        recovery: Option<NativePendingRecovery>,
    },
    Capability {
        owner: [u8; 32],
        versions: u16,
        version_root: Option<Cell>,
    },
}

/// A registry object's stored state, as returned by `get_native_state`.
#[derive(Clone, Debug)]
pub struct NativeRegistryState {
    pub object_kind: u8,
    pub tombstone: bool,
    pub generation: u64,
    pub sequence: u64,
    pub last_action: [u8; 32],
    /// Hash of the exact state cell: the predecessor of the next action.
    pub state_hash: [u8; 32],
    pub detail: NativeRegistryStateDetail,
}

/// Every cell reachable from `root`, counted and checked ordinary, at most `max`.
fn require_ordinary_tree(root: &Cell, max: usize, what: &str) -> Result<()> {
    use anyhow::ensure;
    use chain_block::CellType;
    let mut stack = vec![root.clone()];
    let mut seen = 0usize;
    while let Some(cell) = stack.pop() {
        seen = seen.checked_add(1).ok_or_else(|| anyhow!("{what} cell count overflows"))?;
        ensure!(seen <= max, "{what} has more than {max} cells");
        ensure!(cell.cell_type() == CellType::Ordinary && cell.level() == 0, "{what} exotic cell");
        for index in 0..cell.references_count() {
            stack.push(cell.reference(index)?);
        }
    }
    Ok(())
}

/// Most cells a delegation dictionary of [`NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS`]
/// leaves can have: one per leaf and one per fork.
const MAX_DELEGATION_DICT_CELLS: usize = 2 * NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS as usize;

/// Decode and validate an Agent's delegation wrapper against its current epoch:
/// ordinary cells only, counts within bounds and equal to the entries, nonzero
/// unique keys, every leaf exactly `admission_epoch:uint64 withdrawn:Bool` with
/// no reference and an admission epoch equal to the current one.
fn decode_delegations(
    cell: Cell,
    epoch: u64,
) -> Result<(u16, u16, Option<Cell>, Vec<NativeDelegationEntry>)> {
    use anyhow::ensure;
    use chain_block::{CellType, HashmapE, HashmapType, SliceData};
    ensure!(
        cell.cell_type() == CellType::Ordinary && cell.level() == 0,
        "native registry delegations exotic cell"
    );
    let mut s = SliceData::load_cell(cell)?;
    let live = s.get_next_u16()?;
    let admitted = s.get_next_u16()?;
    let root = if s.get_next_bit()? { Some(s.checked_drain_reference()?) } else { None };
    ensure!(
        s.remaining_bits() == 0 && s.remaining_references() == 0,
        "native registry delegations trailing data"
    );
    ensure!(
        live <= NATIVE_REGISTRY_MAX_DELEGATIONS
            && admitted <= NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS
            && live <= admitted,
        "native registry delegation counts out of bounds"
    );
    let mut entries = Vec::new();
    if let Some(root) = &root {
        require_ordinary_tree(root, MAX_DELEGATION_DICT_CELLS, "native registry delegations")?;
        let map = HashmapE::with_hashmap(256, Some(root.clone()));
        let limit = usize::from(NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS);
        ensure!(
            HashmapType::count(&map, limit.saturating_add(1))? <= limit,
            "native registry delegations exceed the bound"
        );
        let mut failure: Option<anyhow::Error> = None;
        HashmapType::iterate_slices(&map, |mut key, mut value| {
            let parsed = (|| -> Result<NativeDelegationEntry> {
                let digest = next_bytes32(&mut key, "delegation digest")?;
                ensure!(key.remaining_bits() == 0, "native registry delegation key width");
                ensure!(digest != [0; 32], "zero native registry delegation digest");
                let admission_epoch = value.get_next_u64()?;
                let withdrawn = value.get_next_bit()?;
                ensure!(
                    value.remaining_bits() == 0 && value.remaining_references() == 0,
                    "native registry delegation leaf shape"
                );
                ensure!(
                    admission_epoch == epoch,
                    "native registry delegation admitted in another epoch"
                );
                Ok(NativeDelegationEntry { digest, admission_epoch, withdrawn })
            })();
            match parsed {
                Ok(entry) => {
                    entries.push(entry);
                    Ok(true)
                }
                Err(error) => {
                    failure = Some(error);
                    Ok(false)
                }
            }
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
    }
    entries.sort_by_key(|entry| entry.digest);
    ensure!(
        entries.windows(2).all(|pair| pair[0].digest != pair[1].digest),
        "duplicate native registry delegation digest"
    );
    let live_entries = entries.iter().filter(|entry| !entry.withdrawn).count();
    ensure!(
        entries.len() == usize::from(admitted) && live_entries == usize::from(live),
        "native registry delegation counts differ from the entries"
    );
    ensure!(root.is_some() || admitted == 0, "native registry delegation root missing");
    Ok((live, admitted, root, entries))
}

fn decode_counted_dict(cell: Cell, what: &str) -> Result<(u16, Option<Cell>)> {
    use anyhow::ensure;
    use chain_block::SliceData;
    let mut s = SliceData::load_cell(cell)?;
    let count = s.get_next_u16()?;
    let root = if s.get_next_bit()? { Some(s.checked_drain_reference()?) } else { None };
    ensure!(s.remaining_bits() == 0 && s.remaining_references() == 0, "{what} trailing data");
    Ok((count, root))
}

/// Decode a stored registry state cell (the contract's NVS1 layout).
pub fn decode_native_registry_state(state: &Cell) -> Result<NativeRegistryState> {
    use anyhow::ensure;
    use chain_block::SliceData;
    ensure!(
        state.cell_type() == chain_block::CellType::Ordinary && state.level() == 0,
        "native registry state exotic cell"
    );
    let mut s = SliceData::load_cell(state.clone())?;
    ensure!(
        s.get_next_u32()? == MAGIC_STATE && s.get_next_u16()? == STATE_SCHEMA,
        "native registry state tag or schema"
    );
    let object_kind = s.get_next_byte()?;
    let tombstone = s.get_next_bit()?;
    let generation = s.get_next_u64()?;
    let sequence = s.get_next_u64()?;
    let last_action = next_bytes32(&mut s, "last action")?;
    let detail = match object_kind {
        1 => {
            let authorization_epoch = s.get_next_u64()?;
            ensure!(authorization_epoch != 0, "zero native registry authorization epoch");
            let policy = s.checked_drain_reference()?;
            let (live_delegations, admitted_delegations, delegation_root, delegation_entries) =
                decode_delegations(s.checked_drain_reference()?, authorization_epoch)?;
            let mut r = SliceData::load_cell(s.checked_drain_reference()?)?;
            let recovery = if r.get_next_bit()? {
                let initiation = next_bytes32(&mut r, "recovery initiation")?;
                let old_policy_hash = next_bytes32(&mut r, "recovery policy hash")?;
                let execute_after = r.get_next_u64()?;
                let policy = r.checked_drain_reference()?;
                Some(NativePendingRecovery { initiation, old_policy_hash, execute_after, policy })
            } else {
                None
            };
            ensure!(
                r.remaining_bits() == 0 && r.remaining_references() == 0,
                "native registry recovery trailing data"
            );
            NativeRegistryStateDetail::Agent {
                policy,
                authorization_epoch,
                live_delegations,
                admitted_delegations,
                delegation_root,
                delegation_entries,
                recovery,
            }
        }
        2 => {
            let owner = next_bytes32(&mut s, "capability owner")?;
            let (versions, version_root) =
                decode_counted_dict(s.checked_drain_reference()?, "native registry versions")?;
            NativeRegistryStateDetail::Capability { owner, versions, version_root }
        }
        other => bail!("unknown native registry object kind {other}"),
    };
    ensure!(
        s.remaining_bits() == 0 && s.remaining_references() == 0,
        "native registry state trailing data"
    );
    Ok(NativeRegistryState {
        object_kind,
        tombstone,
        generation,
        sequence,
        last_action,
        state_hash: *state.repr_hash().as_array(),
        detail,
    })
}

/// A registry account's stored data (NVD1): the object it holds, its
/// configuration cell and, once registered, its state.
#[derive(Clone, Debug)]
pub struct NativeRegistryObject {
    pub object_kind: u8,
    pub object_id: [u8; 32],
    pub config: Cell,
    pub state: Option<NativeRegistryState>,
}

/// Decode a registry account's data cell.
pub fn decode_native_registry_data(data: &Cell) -> Result<NativeRegistryObject> {
    use anyhow::ensure;
    use chain_block::SliceData;
    let mut s = SliceData::load_cell(data.clone())?;
    ensure!(
        s.get_next_u32()? == 0x4e56_4431 && s.get_next_u16()? == 1,
        "native registry data tag or schema"
    );
    let object_kind = s.get_next_byte()?;
    ensure!(matches!(object_kind, 1 | 2), "native registry object kind");
    let object_id = next_bytes32(&mut s, "object id")?;
    let config = s.checked_drain_reference()?;
    let state = if s.get_next_bit()? {
        Some(decode_native_registry_state(&s.checked_drain_reference()?)?)
    } else {
        None
    };
    ensure!(
        s.remaining_bits() == 0 && s.remaining_references() == 0,
        "native registry data trailing data"
    );
    if let Some(state) = &state {
        ensure!(state.object_kind == object_kind, "native registry state kind mismatch");
    }
    Ok(NativeRegistryObject { object_kind, object_id, config, state })
}

/// Check, before anything is signed for it, that the account at `address`
/// runs the domain's code and is the registry object the domain derives for
/// the kind and id it stores: the code hash equals the domain's, the address
/// re-derives from (domain, kind, id, workchain, label, code) and the stored
/// configuration is exactly the one that derivation deploys. Returns the
/// decoded object.
pub fn verify_native_registry_account(
    domain: &NativeRegistryDomain,
    network_label: &[u8],
    code: &Cell,
    address: &chain_block::MsgAddressInt,
    account_code: &Cell,
    account_data: &Cell,
) -> Result<NativeRegistryObject> {
    use anyhow::{Context, ensure};
    ensure!(
        account_code.repr_hash() == code.repr_hash()
            && code.repr_hash().as_array() == &domain.runtime_code_hash,
        "account code is not the native registry release code of this domain"
    );
    let object = decode_native_registry_data(account_data)?;
    let workchain = i8::try_from(address.workchain_id()).context("registry workchain")?;
    let (init, derived) = build_native_registry_deployment(
        domain,
        object.object_kind,
        object.object_id,
        workchain,
        network_label,
        code,
    )?;
    ensure!(&derived == address, "account address does not derive from this domain and object");
    let initial = init.data.context("deployment data")?;
    let expected = decode_native_registry_data(&initial)?;
    ensure!(
        expected.config.repr_hash() == object.config.repr_hash(),
        "account configuration differs from this domain's deployment"
    );
    Ok(object)
}

/// The stored delegation `digest` of a decoded Agent state, `None` when the
/// current epoch never admitted it. Only a state decoded by
/// [`decode_native_registry_state`] reaches this, so the entry's admission
/// epoch is the Agent's current one.
pub fn native_delegation(
    detail: &NativeRegistryStateDetail,
    digest: &[u8; 32],
) -> Result<Option<NativeDelegationEntry>> {
    match detail {
        NativeRegistryStateDetail::Agent { delegation_entries, .. } => Ok(delegation_entries
            .binary_search_by_key(digest, |entry| entry.digest)
            .ok()
            .and_then(|index| delegation_entries.get(index).copied())),
        NativeRegistryStateDetail::Capability { .. } => {
            bail!("a Capability holds no delegations")
        }
    }
}

/// Whether a 256-bit key is present in a stored version dictionary. Delegations
/// are read through [`native_delegation`], which also reports their status.
pub fn native_dict_contains(root: &Option<Cell>, key: &[u8; 32]) -> Result<bool> {
    use chain_block::{HashmapE, SliceData};
    let map = HashmapE::with_hashmap(256, root.clone());
    Ok(map.get(SliceData::from_raw(key.to_vec(), 256))?.is_some())
}

/// One stored Capability version.
#[derive(Clone, Debug)]
pub struct NativeCapabilityVersion {
    pub manifest_digest: [u8; 32],
    pub revoked: bool,
    pub name: Cell,
}

/// The stored version `version_hash` of a Capability's version dictionary
/// (`manifest:uint256 revoked:Bool ^name`), `None` when absent.
pub fn native_capability_version(
    root: &Option<Cell>,
    version_hash: &[u8; 32],
) -> Result<Option<NativeCapabilityVersion>> {
    use chain_block::{HashmapE, SliceData};
    let map = HashmapE::with_hashmap(256, root.clone());
    let Some(mut entry) = map.get(SliceData::from_raw(version_hash.to_vec(), 256))? else {
        return Ok(None);
    };
    let manifest_digest = next_bytes32(&mut entry, "version manifest")?;
    let revoked = entry.get_next_bit()?;
    let name = entry.checked_drain_reference()?;
    anyhow::ensure!(
        entry.remaining_bits() == 0 && entry.remaining_references() == 0,
        "native registry version trailing data"
    );
    Ok(Some(NativeCapabilityVersion { manifest_digest, revoked, name }))
}

/// The generation, sequence and predecessor the next action of `kind` must
/// carry on an object whose current state is `current` (`None`: not yet
/// registered), following the contract's rules: a registration starts at
/// (1, 1, zero); recovery completion and capability transfer start the next
/// generation at sequence 1; every other kind increments the sequence. The
/// predecessor is the hash of the exact current state cell.
pub fn next_native_position(
    current: Option<&NativeRegistryState>,
    kind: u8,
) -> Result<(u64, u64, [u8; 32])> {
    let target = native_action_target_kind(kind)
        .map_err(|_| anyhow!("unknown native registry action kind {kind}"))?;
    use anyhow::ensure;
    let registration = matches!(kind, NATIVE_KIND_REGISTER_AGENT | NATIVE_KIND_REGISTER_CAPABILITY);
    match current {
        None => {
            ensure!(registration, "native registry object is not registered");
            Ok((1, 1, [0; 32]))
        }
        Some(state) => {
            ensure!(!registration, "native registry object is already registered");
            ensure!(state.object_kind == target, "action kind {kind} targets another object kind");
            ensure!(!state.tombstone, "native registry object is revoked");
            if matches!(kind, NATIVE_KIND_COMPLETE_RECOVERY | NATIVE_KIND_TRANSFER_CAPABILITY) {
                let generation = state
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("native registry generation overflows"))?;
                Ok((generation, 1, state.state_hash))
            } else {
                let sequence = state
                    .sequence
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("native registry sequence overflows"))?;
                Ok((state.generation, sequence, state.state_hash))
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_builder_tests {
    use super::*;
    use chain_block::SliceData;

    /// The public key of a deliberately public deterministic test fixture,
    /// never an operational key.
    fn public(seed: u8) -> Vec<u8> {
        native_public_key_from_seed(&[seed; 32])
    }

    /// The key id of the fixture controller `seed`.
    fn key(seed: u8) -> [u8; 32] {
        controller_key_id(&public(seed)).expect("fixture key id")
    }

    fn policy(keys: &[(u8, u32, u16)], threshold: u32, recovery: u32) -> NativePolicy {
        NativePolicy {
            threshold,
            recovery_threshold: recovery,
            recovery_timelock: 60,
            controllers: keys
                .iter()
                .map(|&(seed, weight, purposes)| NativePolicyController {
                    public_key: public(seed),
                    weight,
                    purposes,
                })
                .collect(),
        }
    }

    #[test]
    fn release_code_matches_the_release_manifest() -> Result<()> {
        use sha2::{Digest, Sha256};
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../crypto/smartcont/tos-service-native-registry-v2.release.json"
        ))?;
        let code = native_registry_release_code()?;
        assert_eq!(
            manifest["code_hash"].as_str(),
            Some(format!("tvm-cell-sha256:{}", hex::encode(code.repr_hash().as_slice())).as_str())
        );
        let encoded: String = NATIVE_REGISTRY_RELEASE_CODE_B64.split_whitespace().collect();
        let bytes = chain_block::base64_decode(&encoded)?;
        assert_eq!(manifest["boc_bytes"].as_u64(), Some(u64::try_from(bytes.len())?));
        assert_eq!(
            manifest["boc_sha256"].as_str(),
            Some(format!("sha256:{}", hex::encode(Sha256::digest(&bytes))).as_str())
        );
        Ok(())
    }

    #[test]
    fn public_domain_label_is_explicit_and_bound() -> Result<()> {
        let code = native_registry_release_code()?;
        let d = NativeRegistryDomain::for_label(
            [1; 32],
            [2; 32],
            b"tos:global-id:2",
            *code.repr_hash().as_array(),
        )?;
        assert_eq!(
            hex::encode(d.network_tag),
            "867b460108f617ef4508e406addf30db563dbabf44f7e90e58cff93ddeacf4a9"
        );
        for bad in [&b""[..], &b"tos global"[..], &[b'a'; 128][..], &[0x80][..]] {
            assert!(NativeRegistryDomain::for_label([1; 32], [2; 32], bad, [3; 32]).is_err());
        }
        assert!(NativeRegistryDomain::for_label([0; 32], [2; 32], b"x", [3; 32]).is_err());
        Ok(())
    }

    #[test]
    fn payloads_follow_the_contract_parse() -> Result<()> {
        let p = policy(&[(1, 1, 15)], 1, 1);
        let mut s = SliceData::load_cell(build_native_update_policy_payload(&p)?)?;
        assert_eq!(s.checked_drain_reference()?, build_policy(&p)?);
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);

        for payload in [
            build_native_delegate_payload([7; 32], 3)?,
            build_native_withdraw_delegation_payload([7; 32], 3)?,
        ] {
            let mut s = SliceData::load_cell(payload)?;
            assert_eq!(s.get_next_bytes(32)?, vec![7; 32]);
            assert_eq!(s.get_next_u64()?, 3);
            assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);
        }

        let mut s = SliceData::load_cell(build_native_initiate_recovery_payload(99, &p)?)?;
        assert_eq!(s.get_next_u64()?, 99);
        assert_eq!(s.checked_drain_reference()?, build_policy(&p)?);
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);

        let mut s = SliceData::load_cell(build_native_complete_recovery_payload([8; 32])?)?;
        assert_eq!(s.get_next_bytes(32)?, vec![8; 32]);
        assert_eq!(s.remaining_bits(), 0);

        let s = SliceData::load_cell(build_native_revoke_agent_payload()?)?;
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);

        let (hash, name) = native_protocol_text(b"1.1.0")?;
        let mut s =
            SliceData::load_cell(build_native_add_version_payload([4; 32], b"1.1.0", [5; 32])?)?;
        assert_eq!(s.get_next_bytes(32)?, vec![4; 32]);
        assert_eq!(s.get_next_bytes(32)?, hash.to_vec());
        assert_eq!(s.get_next_bytes(32)?, vec![5; 32]);
        assert_eq!(s.checked_drain_reference()?, name);
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);

        let mut s = SliceData::load_cell(build_native_transfer_payload([4; 32], [6; 32])?)?;
        assert_eq!(s.get_next_bytes(32)?, vec![4; 32]);
        assert_eq!(s.get_next_bytes(32)?, vec![6; 32]);
        assert_eq!(s.remaining_bits(), 0);

        let mut s = SliceData::load_cell(build_native_revoke_capability_payload([4; 32], None)?)?;
        assert_eq!(s.get_next_bytes(32)?, vec![4; 32]);
        assert!(!s.get_next_bit()?);
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);
        let mut s =
            SliceData::load_cell(build_native_revoke_capability_payload([4; 32], Some(b"1.1.0"))?)?;
        s.get_next_bytes(32)?;
        assert!(s.get_next_bit()?);
        assert_eq!(s.get_next_bytes(32)?, hash.to_vec());
        assert_eq!(s.checked_drain_reference()?, name);
        assert!(s.remaining_bits() == 0 && s.remaining_references() == 0);
        Ok(())
    }

    #[test]
    fn payloads_refuse_zero_identities_and_self_transfer() {
        assert!(build_native_delegate_payload([0; 32], 1).is_err());
        assert!(build_native_delegate_payload([7; 32], 0).is_err());
        assert!(build_native_withdraw_delegation_payload([0; 32], 1).is_err());
        assert!(build_native_withdraw_delegation_payload([7; 32], 0).is_err());
        assert!(build_native_complete_recovery_payload([0; 32]).is_err());
        assert!(build_native_initiate_recovery_payload(0, &policy(&[(1, 1, 15)], 1, 1)).is_err());
        assert!(build_native_add_version_payload([0; 32], b"1", [5; 32]).is_err());
        assert!(build_native_add_version_payload([4; 32], b"1", [0; 32]).is_err());
        assert!(build_native_add_version_payload([4; 32], b"has space", [5; 32]).is_err());
        assert!(build_native_transfer_payload([4; 32], [4; 32]).is_err());
        assert!(build_native_transfer_payload([0; 32], [4; 32]).is_err());
        assert!(build_native_revoke_capability_payload([0; 32], None).is_err());
    }

    #[test]
    fn policy_decoder_round_trips_and_refuses_non_canonical() -> Result<()> {
        let p = policy(&[(1, 2, 15), (2, 1, 1), (3, 5, 12)], 2, 5);
        let cell = build_policy(&p)?;
        let mut sorted = p.clone();
        sorted.controllers.sort_by_key(|c| controller_key_id(&c.public_key).unwrap_or_default());
        assert_eq!(decode_native_policy(&cell)?, sorted);
        // A recovery flag that disagrees with the purposes, or a declared key id
        // that is not the stored key's, is refused.
        let header_bits = 32 + 16 + 32 + 32 + 64 + 8;
        let field_bits = 256 + 32 + 16;
        let forge = |flip_flag: bool, flip_id: bool| -> Result<Cell> {
            let mut root = SliceData::load_cell(cell.clone())?;
            let header = root.get_next_bits(header_bits)?;
            let mut c = SliceData::load_cell(root.checked_drain_reference()?)?;
            let mut fields = c.get_next_bits(field_bits)?;
            if flip_id {
                fields[0] ^= 1;
            }
            let flag = c.get_next_bit()?;
            let stored_key = c.checked_drain_reference()?;
            let link = c.checked_drain_reference()?;
            let mut forged = BuilderData::new();
            forged.append_raw(&fields, field_bits)?.append_bit_bool(flag ^ flip_flag)?;
            forged.checked_append_reference(stored_key)?.checked_append_reference(link)?;
            let mut forged_root = BuilderData::new();
            forged_root.append_raw(&header, header_bits)?;
            forged_root.checked_append_reference(forged.into_cell()?)?;
            Ok(forged_root.into_cell()?)
        };
        assert!(decode_native_policy(&forge(false, false)?).is_ok());
        assert!(decode_native_policy(&forge(true, false)?).is_err());
        assert!(decode_native_policy(&forge(false, true)?).is_err());
        Ok(())
    }

    #[test]
    fn threshold_and_possession_checks_mirror_the_contract() -> Result<()> {
        // Weights: agent control 1+2 = 3, delegation 2 (key 1 only), capability
        // control 2+5 = 7, recovery 2+5 = 7; threshold 2, recovery threshold 5.
        let p = policy(&[(1, 2, 15), (2, 1, 1), (3, 5, 12)], 2, 5);
        check_native_threshold(&p, &[key(1)], NATIVE_KIND_REVOKE_AGENT)?;
        check_native_threshold(&p, &[key(1), key(2)], NATIVE_KIND_REVOKE_AGENT)?;
        assert!(check_native_threshold(&p, &[key(2)], NATIVE_KIND_REVOKE_AGENT).is_err());
        assert!(check_native_threshold(&p, &[key(1), key(1)], NATIVE_KIND_REVOKE_AGENT).is_err());
        assert!(check_native_threshold(&p, &[key(9)], NATIVE_KIND_REVOKE_AGENT).is_err());
        check_native_threshold(&p, &[key(1)], NATIVE_KIND_DELEGATE_AGENT)?;
        // Controller 2 holds agent control only, so it cannot sign a delegation.
        assert!(check_native_threshold(&p, &[key(1), key(2)], NATIVE_KIND_DELEGATE_AGENT).is_err());
        check_native_threshold(&p, &[key(3)], NATIVE_KIND_COMPLETE_RECOVERY)?;
        assert!(check_native_threshold(&p, &[key(1)], NATIVE_KIND_INITIATE_RECOVERY).is_err());
        check_native_threshold(&p, &[key(3)], NATIVE_KIND_ADD_CAPABILITY_VERSION)?;
        assert!(check_native_threshold(&p, &[], NATIVE_KIND_REVOKE_AGENT).is_err());
        check_native_possession(&p, &[key(3), key(1), key(2)])?;
        assert!(check_native_possession(&p, &[key(1), key(2)]).is_err());
        assert!(check_native_possession(&p, &[key(1), key(2), key(3), key(4)]).is_err());
        Ok(())
    }

    fn agent_state(tombstone: bool, generation: u64, sequence: u64) -> Result<Cell> {
        let mut delegations = BuilderData::new();
        delegations.append_u16(0)?.append_u16(0)?.append_bit_zero()?;
        agent_state_with(tombstone, generation, sequence, 1, STATE_SCHEMA, delegations.into_cell()?)
    }

    fn agent_state_with(
        tombstone: bool,
        generation: u64,
        sequence: u64,
        epoch: u64,
        schema: u16,
        delegations: Cell,
    ) -> Result<Cell> {
        let p = build_policy(&policy(&[(1, 1, 15)], 1, 1))?;
        let mut recovery = BuilderData::new();
        recovery.append_bit_zero()?;
        let mut b = BuilderData::new();
        b.append_u32(MAGIC_STATE)?
            .append_u16(schema)?
            .append_u8(1)?
            .append_bit_bool(tombstone)?
            .append_u64(generation)?
            .append_u64(sequence)?
            .append_raw(&[9; 32], 256)?
            .append_u64(epoch)?;
        b.checked_append_reference(p)?;
        b.checked_append_reference(delegations)?;
        b.checked_append_reference(recovery.into_cell()?)?;
        b.into_cell()
    }

    /// A delegation wrapper `live admitted entries` built the way the contract
    /// stores it, from `(digest byte, admission epoch, withdrawn)` leaves.
    fn wrapper(live: u16, admitted: u16, leaves: &[([u8; 32], BuilderData)]) -> Result<Cell> {
        use chain_block::{HashmapE, HashmapType};
        let mut map = HashmapE::with_bit_len(256);
        for (digest, value) in leaves {
            map.set_builder(SliceData::from_raw(digest.to_vec(), 256), value)?;
        }
        let mut b = BuilderData::new();
        b.append_u16(live)?.append_u16(admitted)?;
        map.write_hashmap_data(&mut b)?;
        b.into_cell()
    }

    fn leaf(epoch: u64, withdrawn: bool) -> Result<BuilderData> {
        let mut b = BuilderData::new();
        b.append_u64(epoch)?.append_bit_bool(withdrawn)?;
        Ok(b)
    }

    fn digest(index: u16) -> [u8; 32] {
        let mut d = [0; 32];
        d[0] = 0x80;
        d[30..].copy_from_slice(&index.to_be_bytes());
        d
    }

    /// The strict reader admits exactly the shapes the contract writes and
    /// refuses each kind of malformed delegation state on its own.
    #[test]
    fn delegation_reader_refuses_every_malformed_shape() -> Result<()> {
        let refuse = |cell: Cell, wanted: &str| {
            let error = decode_native_registry_state(&cell).expect_err(wanted).to_string();
            assert!(error.contains(wanted), "{wanted}: {error}");
        };
        // Accepted: two live and one withdrawn digest at epoch 5.
        let good = wrapper(
            2,
            3,
            &[
                (digest(1), leaf(5, false)?),
                (digest(2), leaf(5, true)?),
                (digest(3), leaf(5, false)?),
            ],
        )?;
        let state =
            decode_native_registry_state(&agent_state_with(false, 1, 4, 5, 2, good.clone())?)?;
        let NativeRegistryStateDetail::Agent {
            authorization_epoch,
            live_delegations,
            admitted_delegations,
            ref delegation_entries,
            ..
        } = state.detail
        else {
            bail!("agent detail expected");
        };
        assert_eq!((authorization_epoch, live_delegations, admitted_delegations), (5, 2, 3));
        assert_eq!(delegation_entries.len(), 3);
        assert_eq!(
            native_delegation(&state.detail, &digest(2))?,
            Some(NativeDelegationEntry { digest: digest(2), admission_epoch: 5, withdrawn: true })
        );
        assert_eq!(native_delegation(&state.detail, &digest(9))?, None);

        // An admission epoch other than the current one.
        let stale = wrapper(1, 1, &[(digest(1), leaf(4, false)?)])?;
        refuse(agent_state_with(false, 1, 4, 5, 2, stale)?, "admitted in another epoch");
        // Counts that differ from the entries, admitted below live, and beyond the bounds.
        let entries = [(digest(1), leaf(5, false)?), (digest(2), leaf(5, true)?)];
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(2, 2, &entries)?)?,
            "differ from the entries",
        );
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(1, 3, &entries)?)?,
            "differ from the entries",
        );
        refuse(agent_state_with(false, 1, 4, 5, 2, wrapper(2, 1, &entries)?)?, "out of bounds");
        refuse(agent_state_with(false, 1, 4, 5, 2, wrapper(129, 129, &entries)?)?, "out of bounds");
        refuse(agent_state_with(false, 1, 4, 5, 2, wrapper(0, 385, &entries)?)?, "out of bounds");
        // More than 384 entries, whatever the counts claim.
        let mut many = Vec::new();
        for index in 0..385 {
            many.push((digest(index), leaf(5, true)?));
        }
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(0, 384, &many)?)?,
            "native registry delegations",
        );
        // A zero digest key.
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(1, 1, &[([0; 32], leaf(5, false)?)])?)?,
            "zero native registry delegation digest",
        );
        // A leaf missing its status bit, with a trailing bit, or with a reference.
        let mut short = BuilderData::new();
        short.append_u64(5)?;
        refuse(agent_state_with(false, 1, 4, 5, 2, wrapper(1, 1, &[(digest(1), short)])?)?, "");
        let mut long = leaf(5, false)?;
        long.append_bit_zero()?;
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(1, 1, &[(digest(1), long)])?)?,
            "leaf shape",
        );
        let mut with_ref = leaf(5, false)?;
        with_ref.checked_append_reference(Cell::default())?;
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(1, 1, &[(digest(1), with_ref)])?)?,
            "leaf shape",
        );
        // Wrapper trailing data, counts without a dictionary, epoch zero, the
        // earlier schema and a future one.
        let mut trailing = BuilderData::new();
        trailing.append_u16(0)?.append_u16(0)?.append_bit_zero()?.append_bit_zero()?;
        refuse(
            agent_state_with(false, 1, 4, 5, 2, trailing.into_cell()?)?,
            "delegations trailing data",
        );
        refuse(
            agent_state_with(false, 1, 4, 5, 2, wrapper(0, 1, &[])?)?,
            "differ from the entries",
        );
        refuse(
            agent_state_with(false, 1, 4, 0, 2, wrapper(0, 0, &[])?)?,
            "zero native registry authorization epoch",
        );
        for schema in [1, 3] {
            refuse(agent_state_with(false, 1, 4, 5, schema, good.clone())?, "tag or schema");
        }
        Ok(())
    }

    /// The strict reader walks the deepest legal delegation dictionary -- 384
    /// keys on the longest shared prefixes 256-bit keys allow, 128 live -- on
    /// the default test thread stack in a debug build. The walk's depth is
    /// bounded by the key length, not by the input, so no state can make it
    /// deeper than this.
    #[test]
    fn delegation_reader_walks_the_deepest_legal_dictionary() -> Result<()> {
        let spine = |index: usize| -> [u8; 32] {
            let mut key = [0u8; 32];
            if index < 256 {
                let bit = 255 - index;
                key[bit / 8] = 0x80 >> (bit % 8);
            } else {
                let j = index - 255;
                key[0] = 0x80;
                key[30] = (j >> 8) as u8;
                key[31] = j as u8;
            }
            key
        };
        let mut leaves = Vec::new();
        for index in 0..usize::from(NATIVE_REGISTRY_MAX_ADMITTED_DELEGATIONS) {
            leaves.push((spine(index), leaf(3, index >= 128)?));
        }
        let cell = agent_state_with(false, 1, 9, 3, 2, wrapper(128, 384, &leaves)?)?;
        let state = decode_native_registry_state(&cell)?;
        let NativeRegistryStateDetail::Agent {
            live_delegations,
            admitted_delegations,
            delegation_entries,
            ..
        } = &state.detail
        else {
            bail!("agent detail expected");
        };
        assert_eq!(
            (*live_delegations, *admitted_delegations, delegation_entries.len()),
            (128, 384, 384)
        );
        assert_eq!(native_delegation(&state.detail, &spine(0))?.map(|e| e.withdrawn), Some(false));
        assert_eq!(native_delegation(&state.detail, &spine(383))?.map(|e| e.withdrawn), Some(true));
        Ok(())
    }

    /// A Capability state keeps its bit layout; only schema 2 is read, and the
    /// owner bits are never taken for an Agent epoch.
    #[test]
    fn capability_reader_requires_schema_two_with_the_unchanged_layout() -> Result<()> {
        let capability = |schema: u16| -> Result<Cell> {
            let mut versions = BuilderData::new();
            versions.append_u16(0)?.append_bit_zero()?;
            let mut b = BuilderData::new();
            b.append_u32(MAGIC_STATE)?
                .append_u16(schema)?
                .append_u8(2)?
                .append_bit_zero()?
                .append_u64(1)?
                .append_u64(2)?
                .append_raw(&[9; 32], 256)?
                .append_raw(&[7; 32], 256)?;
            b.checked_append_reference(versions.into_cell()?)?;
            b.into_cell()
        };
        let state = decode_native_registry_state(&capability(2)?)?;
        let NativeRegistryStateDetail::Capability { owner, versions, .. } = state.detail else {
            bail!("capability detail expected");
        };
        assert_eq!((owner, versions, state.generation, state.sequence), ([7; 32], 0, 1, 2));
        assert!(decode_native_registry_state(&capability(1)?).is_err());
        Ok(())
    }

    /// Agent identities use tag 3, Capability identities tag 2; an Agent id
    /// differs from the id the same inputs give under tag 1 or tag 2.
    #[test]
    fn identity_tags_separate_agent_releases_and_kinds() -> Result<()> {
        let d = NativeRegistryDomain {
            genesis_root: [1; 32],
            genesis_file: [2; 32],
            network_tag: [3; 32],
            runtime_code_hash: [4; 32],
        };
        let p = policy(&[(1, 1, 15)], 1, 1);
        let registration = build_native_agent_registration(&d, [5; 32], &p)?;
        let with_tag = |tag: u8| -> Result<[u8; 32]> {
            let mut identity = BuilderData::new();
            identity
                .append_u32(0x4e56_4931)?
                .append_u8(tag)?
                .append_raw(&[5; 32], 256)?
                .append_raw(build_policy(&p)?.repr_hash().as_slice(), 256)?;
            identity.checked_append_reference(native_identity_domain(&d)?)?;
            Ok(*identity.into_cell()?.repr_hash().as_array())
        };
        assert_eq!(registration.object_id, with_tag(3)?, "tag 3 derives the Agent id");
        assert_ne!(registration.object_id, with_tag(1)?);
        assert_ne!(registration.object_id, with_tag(2)?);
        assert_eq!(NATIVE_IDENTITY_TAG_AGENT, 3);
        assert_eq!(NATIVE_IDENTITY_TAG_CAPABILITY, 2);
        let capability =
            build_native_capability_registration(&d, [5; 32], [6; 32], b"1.0.0", [7; 32])?;
        let mut identity = BuilderData::new();
        identity
            .append_u32(0x4e56_4931)?
            .append_u8(2)?
            .append_raw(&[5; 32], 256)?
            .append_raw(&[6; 32], 256)?;
        identity.checked_append_reference(native_identity_domain(&d)?)?;
        let mut details = BuilderData::new();
        details.append_raw(&Sha256::digest(b"1.0.0"), 256)?.append_raw(&[7; 32], 256)?;
        identity.checked_append_reference(details.into_cell()?)?;
        assert_eq!(capability.object_id, *identity.into_cell()?.repr_hash().as_array());
        Ok(())
    }

    #[test]
    fn next_position_follows_generation_and_sequence_rules() -> Result<()> {
        assert_eq!(next_native_position(None, NATIVE_KIND_REGISTER_AGENT)?, (1, 1, [0; 32]));
        assert!(next_native_position(None, NATIVE_KIND_DELEGATE_AGENT).is_err());
        let cell = agent_state(false, 3, 7)?;
        let state = decode_native_registry_state(&cell)?;
        assert_eq!((state.generation, state.sequence, state.last_action), (3, 7, [9; 32]));
        let hash = *cell.repr_hash().as_array();
        assert_eq!(next_native_position(Some(&state), NATIVE_KIND_DELEGATE_AGENT)?, (3, 8, hash));
        assert_eq!(
            next_native_position(Some(&state), NATIVE_KIND_COMPLETE_RECOVERY)?,
            (4, 1, hash)
        );
        assert!(next_native_position(Some(&state), NATIVE_KIND_REGISTER_AGENT).is_err());
        assert!(next_native_position(Some(&state), NATIVE_KIND_ADD_CAPABILITY_VERSION).is_err());
        let revoked = decode_native_registry_state(&agent_state(true, 3, 7)?)?;
        assert!(next_native_position(Some(&revoked), NATIVE_KIND_DELEGATE_AGENT).is_err());
        let full = decode_native_registry_state(&agent_state(false, 3, u64::MAX)?)?;
        assert!(next_native_position(Some(&full), NATIVE_KIND_DELEGATE_AGENT).is_err());
        Ok(())
    }

    #[test]
    fn counterparty_consent_is_required_exactly_where_the_contract_requires_it() -> Result<()> {
        let d = NativeRegistryDomain {
            genesis_root: [1; 32],
            genesis_file: [2; 32],
            network_tag: [3; 32],
            runtime_code_hash: [4; 32],
        };
        for kind in 1..=11u8 {
            let action = build_native_action(
                &d,
                &NativeRegistryAction {
                    kind,
                    generation: 1,
                    sequence: 1,
                    object_id: [5; 32],
                    predecessor: [0; 32],
                    nonce: [6; 32],
                    payload: Cell::default(),
                },
            )?;
            let sig = sign_native_action(&[70; 32], &action)?;
            let without = build_native_submission(&d, &action, 1, &[sig.clone()], &[]);
            let with = build_native_submission(&d, &action, 1, &[sig.clone()], &[sig]);
            assert_eq!(without.is_ok(), !native_kind_takes_counterparty(kind), "kind {kind}");
            assert_eq!(with.is_ok(), native_kind_takes_counterparty(kind), "kind {kind}");
        }
        let zero = NativeRegistryAction {
            kind: 1,
            generation: 1,
            sequence: 1,
            object_id: [0; 32],
            predecessor: [0; 32],
            nonce: [6; 32],
            payload: Cell::default(),
        };
        assert!(build_native_action(&d, &zero).is_err());
        Ok(())
    }
}
