// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
#![cfg(feature = "native-wallet-vault")]

use chain_block::{
    AccountStatus, BuilderData, ConfigParam31, ConfigParamEnum, Deserializable, IBitstring,
    Message, MsgAddressInt, OutAction, OutActions, Serializable,
};
use contracts::wallet_self_pay::{self, Birth, PaymentRole, Profile};
use tos_sandbox::{Blockchain, MessageBuilder, SendResult};
use wallet_pq_signer::{
    Purpose, Role,
    kdf::{DerivationContext, derive_signer_and_wipe},
};

const TOS: u64 = 1_000_000_000;
// The wallet CLI's minimum v17 RESCUE budgets.
const RESCUE_CREDIT: u64 = 25_500;
const RESCUE_PAID_LIMIT: u64 = 30_500;

#[test]
fn restored_mldsa44_mnemonic_signs_first_and_subsequent_self_pay_payments() {
    exercise(Profile::MlDsa44, Role::Primary, 20_000, false);
}

#[test]
fn restored_mldsa87_mnemonic_signs_first_and_subsequent_self_pay_payments() {
    exercise(Profile::MlDsa87, Role::Primary87, 32_000, false);
}

#[test]
fn restored_mldsa65_mnemonic_signs_first_subsequent_and_rescue_self_payments() {
    exercise(Profile::MlDsa65, Role::Primary65, 32_000, false);
}

#[test]
fn restored_mldsa65_mnemonic_deploys_and_pays_with_rescue_at_rescue_credit() {
    exercise(Profile::MlDsa65, Role::Primary65, RESCUE_CREDIT, true);
}

fn min_sufficient(mut delivers: impl FnMut(u64) -> bool) -> u64 {
    let mut low = 0;
    let mut high = 40_000;
    assert!(!delivers(low), "zero gas must not deliver a payment");
    assert!(delivers(high), "payment exceeded the measured range");
    while low + 1 < high {
        let mid = (low + high) / 2;
        if delivers(mid) {
            high = mid;
        } else {
            low = mid;
        }
    }
    high
}

fn delivered_with_limits(
    chain: &mut Blockchain,
    external: &Message,
    recipient: &MsgAddressInt,
    amount: u64,
    credit: u64,
    limit: u64,
) -> bool {
    let snapshot = chain.snapshot();
    let before = chain.get_account(recipient).unwrap().balance().unwrap().coins.as_u128();
    let original_config = chain.config_params().clone();
    let mut config = original_config.clone();
    let mut gas = config.gas_prices(false).unwrap();
    gas.gas_credit = credit;
    gas.gas_limit = limit;
    config.set_config(ConfigParamEnum::ConfigParam21(gas)).unwrap();
    chain.set_config(config).unwrap();
    let submitted = chain.send_message(external.clone());
    let after = chain.get_account(recipient).unwrap().balance().unwrap().coins.as_u128();
    let delivered =
        submitted.is_ok_and(|result| payment_credited(&result, recipient, before, after, amount));
    chain.restore(snapshot);
    chain.set_config(original_config).unwrap();
    delivered
}

fn payment_credited(
    result: &SendResult,
    recipient: &MsgAddressInt,
    before: u128,
    after: u128,
    amount: u64,
) -> bool {
    // The destination's own execution may charge fees. Verify the entire
    // amount in the sender's actual outgoing message and a net credit.
    let mut transferred = false;
    result.transactions[0]
        .1
        .iterate_out_msgs(|message| {
            if let Some(header) = message.int_header() {
                transferred |=
                    &header.dst == recipient && header.value.coins.as_u128() == u128::from(amount);
            }
            Ok(true)
        })
        .unwrap();
    transferred && before < after && after <= before + u128::from(amount)
}

fn exercise(profile: Profile, primary_role: Role, credit: u64, rescue_only: bool) {
    let words = tos_native_mnemonic::generate(24).unwrap();
    let phrase = words.join(" ");
    let mut enrollment = tos_native_mnemonic::private_seed(&phrase, "").unwrap();
    let domain = DerivationContext {
        network: [0x42; 32],
        global_id: 42,
        account_index: 7,
        key_generation: 0,
    };
    let mut rescue_seed = enrollment;
    let primary = derive_signer_and_wipe(&mut enrollment, domain, primary_role).unwrap();
    let rescue = derive_signer_and_wipe(&mut rescue_seed, domain, Role::Rescue).unwrap();
    let birth = Birth {
        profile,
        global_id: domain.global_id,
        namespace: domain.network,
        wallet_id: domain.account_index,
        primary_key: primary.public_key().to_vec(),
        rescue_key: rescue.public_key().try_into().unwrap(),
    };
    let mut restored = tos_native_mnemonic::private_seed(&phrase, "").unwrap();
    let mut restored_primary = derive_signer_and_wipe(&mut restored, domain, primary_role).unwrap();
    assert_eq!(restored_primary.public_key(), birth.primary_key);
    drop(primary);
    let mut restored = tos_native_mnemonic::private_seed(&phrase, "").unwrap();
    let mut restored_rescue = derive_signer_and_wipe(&mut restored, domain, Role::Rescue).unwrap();
    assert_eq!(restored_rescue.public_key(), birth.rescue_key);

    let init = birth.build().unwrap();
    let address = wallet_self_pay::address(&init).unwrap();
    let recovered = Birth {
        profile,
        global_id: domain.global_id,
        namespace: domain.network,
        wallet_id: domain.account_index,
        primary_key: restored_primary.public_key().to_vec(),
        rescue_key: restored_rescue.public_key().try_into().unwrap(),
    };
    assert_eq!(wallet_self_pay::address(&recovered.build().unwrap()).unwrap(), address);
    let authority = init.data().unwrap().reference(0).unwrap().repr_hash();
    let mut chain =
        Blockchain::with_global_version_and_base_workchain(profile.min_global_version()).unwrap();
    let mut config = chain.config_params().clone();
    let mut policy = BuilderData::new();
    policy.append_u8(0xa1).unwrap();
    policy.append_raw(&birth.namespace, 256).unwrap();
    policy.append_u64(0).unwrap();
    policy.append_u16(0).unwrap();
    policy.append_bit_zero().unwrap();
    policy
        .append_raw(
            &hex::decode("5e4380aedc95f8cb72de55f7506de0269b47c03ad1d1ed0e5184c332544262c0")
                .unwrap(),
            256,
        )
        .unwrap();
    config.set_config(ConfigParamEnum::ConfigParamAny(48, policy.into_cell().unwrap())).unwrap();
    config.set_config(ConfigParamEnum::ConfigParam31(ConfigParam31::default())).unwrap();
    let mut gas = config.gas_prices(false).unwrap();
    gas.gas_credit = credit;
    if profile.supports_rescue_payment() {
        gas.gas_limit = 34_000;
    }
    config.set_config(ConfigParamEnum::ConfigParam21(gas)).unwrap();
    chain.set_config(config).unwrap();
    let funding = if profile == Profile::MlDsa65 { 1 << 58 } else { 8 * TOS };
    let funder = chain.treasury("qsp-v1-funder", funding + 42 * TOS).unwrap();
    let base_recipient = chain.treasury("qsp-v1-recipient", TOS).unwrap();
    chain.set_workchain(-1);
    let master_recipient = chain.treasury("qsp-masterchain-recipient", TOS).unwrap();
    chain.set_workchain(0);
    chain
        .send_message(
            MessageBuilder::internal(funder.address(), &address, funding).bounce(false).build(),
        )
        .unwrap();
    assert_eq!(chain.get_account(&address).unwrap().status(), AccountStatus::AccStateUninit);

    let primary = [(PaymentRole::Primary, 0), (PaymentRole::Primary, 1)];
    let roles = if rescue_only {
        &[(PaymentRole::Rescue, 0), (PaymentRole::Rescue, 1)][..]
    } else if profile.supports_rescue_payment() {
        &[primary[0], primary[1], (PaymentRole::Rescue, 0)][..]
    } else {
        &primary[..]
    };
    for (payment, &(role, nonce)) in roles.iter().enumerate() {
        // Exercise different VarUInteger widths and both standard destinations
        // accepted by the operator chain, using the exact CLI send mode.
        let (recipient, amount) = match (profile, rescue_only, payment) {
            (Profile::MlDsa65, false, 1) => (&master_recipient, 1 << 56),
            (Profile::MlDsa65, true, 0) => (&master_recipient, 100_000),
            (Profile::MlDsa65, true, 1) => (&base_recipient, 1 << 56),
            _ => (&base_recipient, TOS),
        };
        let before =
            chain.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(
            3,
            MessageBuilder::internal(&address, recipient.address(), amount).build(),
        ));
        let request = wallet_self_pay::execute(
            &birth,
            role,
            &address,
            authority.as_array(),
            0,
            nonce,
            chain.now() + 120,
            actions.serialize().unwrap(),
        )
        .unwrap();
        let digest = request.repr_hash();
        let signature = if role == PaymentRole::Rescue {
            let (purpose, wrong_purpose) = if profile == Profile::MlDsa65 {
                (Purpose::SelfPayV3Rescue, Purpose::SelfPayV2Rescue)
            } else {
                (Purpose::SelfPayV2Rescue, Purpose::SelfPay)
            };
            let wrong = restored_rescue
                .sign_bound(Role::Rescue, &birth.rescue_key, wrong_purpose, digest.as_array())
                .unwrap();
            let wrong = wallet_self_pay::external(
                profile,
                role,
                address.clone(),
                request.clone(),
                &wrong,
                (payment == 0).then_some(init.clone()),
            )
            .unwrap();
            let wrong = Message::construct_from_cell(wrong).unwrap();
            assert!(
                chain.send_message(wrong).err().unwrap().to_string().contains("exit code: 1808")
            );
            restored_rescue
                .sign_bound(Role::Rescue, &birth.rescue_key, purpose, digest.as_array())
                .unwrap()
        } else {
            restored_primary
                .sign_bound(primary_role, &birth.primary_key, Purpose::SelfPay, digest.as_array())
                .unwrap()
        };
        let external = wallet_self_pay::external(
            birth.profile,
            role,
            address.clone(),
            request,
            &signature,
            (payment == 0).then_some(init.clone()),
        )
        .unwrap();
        let external = Message::construct_from_cell(external).unwrap();
        if profile == Profile::MlDsa65 {
            if payment == 0 {
                let original_config = chain.config_params().clone();
                let mut old_config = original_config.clone();
                let mut global_version = old_config.get_global_version().unwrap();
                global_version.version = 16;
                old_config
                    .set_config(ConfigParamEnum::ConfigParam8(chain_block::ConfigParam8 {
                        global_version,
                    }))
                    .unwrap();
                chain.set_config(old_config).unwrap();
                let error = chain.send_message(external.clone()).err().unwrap().to_string();
                assert!(error.contains("exit code: 1806"), "{error}");
                chain.set_config(original_config).unwrap();
            }
            let minimum_credit = min_sufficient(|credit| {
                delivered_with_limits(
                    &mut chain,
                    &external,
                    recipient.address(),
                    amount,
                    credit,
                    40_000,
                )
            });
            let minimum_paid = min_sufficient(|limit| {
                delivered_with_limits(
                    &mut chain,
                    &external,
                    recipient.address(),
                    amount,
                    minimum_credit,
                    limit,
                )
            });
            eprintln!(
                "V3 payment {payment} role {role:?} to workchain {} amount {amount}: minimum credit {minimum_credit}, minimum paid limit {minimum_paid}",
                recipient.address().workchain_id()
            );
            assert!(!delivered_with_limits(
                &mut chain,
                &external,
                recipient.address(),
                amount,
                minimum_credit - 1,
                40_000,
            ));
            assert!(!delivered_with_limits(
                &mut chain,
                &external,
                recipient.address(),
                amount,
                minimum_credit,
                minimum_paid - 1,
            ));
            assert!(delivered_with_limits(
                &mut chain,
                &external,
                recipient.address(),
                amount,
                minimum_credit,
                minimum_paid,
            ));
            // An unadjusted 20,000 credit admits neither role.
            assert!(!delivered_with_limits(
                &mut chain,
                &external,
                recipient.address(),
                amount,
                20_000,
                40_000
            ));
            let (credit, limit) = if role == PaymentRole::Rescue {
                (RESCUE_CREDIT, RESCUE_PAID_LIMIT)
            } else {
                (26_000, 29_000)
            };
            assert!(delivered_with_limits(
                &mut chain,
                &external,
                recipient.address(),
                amount,
                credit,
                limit
            ));
        }
        if profile == Profile::MlDsa87 && payment == 0 {
            let configured = chain.config_params().clone();
            let mut below = configured.clone();
            let mut gas = below.gas_prices(false).unwrap();
            gas.gas_credit = 20_000;
            below.set_config(ConfigParamEnum::ConfigParam21(gas)).unwrap();
            chain.set_config(below).unwrap();
            let error = chain.send_message(external.clone()).err().unwrap().to_string();
            assert!(error.contains("exit code: -14"), "{error}");
            assert_eq!(
                chain.get_account(&address).unwrap().status(),
                AccountStatus::AccStateUninit
            );
            let snapshot = chain.snapshot();
            let mut capped = configured.clone();
            let mut gas = capped.gas_prices(false).unwrap();
            gas.gas_limit = 32_000;
            capped.set_config(ConfigParamEnum::ConfigParam21(gas)).unwrap();
            chain.set_config(capped).unwrap();
            chain.send_message(external.clone()).unwrap().expect_out_msgs(0);
            assert_eq!(
                chain.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128(),
                before
            );
            chain.restore(snapshot);
            chain.set_config(configured).unwrap();
        }
        let result = chain.send_message(external.clone()).unwrap();
        result.expect_success().expect_out_msgs(1);
        let after =
            chain.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
        assert!(payment_credited(&result, recipient.address(), before, after, amount));
        assert_eq!(chain.get_account(&address).unwrap().status(), AccountStatus::AccStateActive);
        assert!(
            chain.send_message(external).err().unwrap().to_string().contains("exit code: 1804")
        );
    }
}
