// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
#![cfg(feature = "native-wallet-vault")]

use chain_block::{
    AccountStatus, BuilderData, ConfigParam31, ConfigParamEnum, Deserializable, IBitstring,
    Message, OutAction, OutActions, Serializable,
};
use contracts::wallet_self_pay::{self, Birth, PaymentRole, Profile};
use tos_sandbox::{Blockchain, MessageBuilder};
use wallet_pq_signer::{
    Purpose, Role,
    kdf::{DerivationContext, derive_signer_and_wipe},
};

const TOS: u64 = 1_000_000_000;

#[test]
fn restored_mldsa44_mnemonic_signs_first_and_subsequent_self_pay_payments() {
    exercise(Profile::MlDsa44, Role::Primary, 20_000);
}

#[test]
fn restored_mldsa87_mnemonic_signs_first_and_subsequent_self_pay_payments() {
    exercise(Profile::MlDsa87, Role::Primary87, 32_000);
}

fn exercise(profile: Profile, primary_role: Role, credit: u64) {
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

    let init = birth.build().unwrap();
    let address = wallet_self_pay::address(&init).unwrap();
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
    if profile == Profile::MlDsa87 {
        gas.gas_limit = 34_000;
    }
    config.set_config(ConfigParamEnum::ConfigParam21(gas)).unwrap();
    chain.set_config(config).unwrap();
    let funder = chain.treasury("qsp-v1-funder", 50 * TOS).unwrap();
    let recipient = chain.treasury("qsp-v1-recipient", TOS).unwrap();
    chain
        .send_message(
            MessageBuilder::internal(funder.address(), &address, 8 * TOS).bounce(false).build(),
        )
        .unwrap();
    assert_eq!(chain.get_account(&address).unwrap().status(), AccountStatus::AccStateUninit);

    let count = if profile == Profile::MlDsa87 { 3 } else { 2 };
    for payment in 0..count {
        let (role, nonce) =
            if payment == 2 { (PaymentRole::Rescue, 0) } else { (PaymentRole::Primary, payment) };
        let before =
            chain.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(
            3,
            MessageBuilder::internal(&address, recipient.address(), TOS).build(),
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
            let wrong = restored_rescue
                .sign_bound(Role::Rescue, &birth.rescue_key, Purpose::SelfPay, digest.as_array())
                .unwrap();
            let wrong = wallet_self_pay::external(
                profile,
                role,
                address.clone(),
                request.clone(),
                &wrong,
                None,
            )
            .unwrap();
            let wrong = Message::construct_from_cell(wrong).unwrap();
            assert!(
                chain.send_message(wrong).err().unwrap().to_string().contains("exit code: 1808")
            );
            restored_rescue
                .sign_bound(
                    Role::Rescue,
                    &birth.rescue_key,
                    Purpose::SelfPayV2Rescue,
                    digest.as_array(),
                )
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
        assert!((before + u128::from(TOS - 10_000)..=before + u128::from(TOS)).contains(&after));
        assert_eq!(chain.get_account(&address).unwrap().status(), AccountStatus::AccStateActive);
        assert!(
            chain.send_message(external).err().unwrap().to_string().contains("exit code: 1804")
        );
    }
}
