// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only

use chain_block::{
    AccountStatus, BuilderData, Cell, ConfigParamEnum, IBitstring, Message, MsgAddressInt,
    OutAction, OutActions, Serializable, StateInit,
};
use contracts::agent_account_auth::byte_chain;
use fips204::{
    ml_dsa_87,
    traits::{KeyGen, SerDes, Signer},
};
use std::path::Path;
use tos_sandbox::{Blockchain, MessageBuilder, compile_func_with_stdlib};

const GLOBAL_ID: u32 = 42;
const NAMESPACE: [u8; 32] = [0x42; 32];
const TOS: u64 = 1_000_000_000;
const PRIMARY_CONTEXT: &[u8] = b"TOS-QSP-MLDSA87-v2";

fn compile(filename: &str) -> Cell {
    let smartcont = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../crypto/smartcont");
    compile_func_with_stdlib(&[smartcont.join(filename)]).unwrap()
}

fn chain(version: u32, credit: u64) -> Blockchain {
    let mut chain = Blockchain::with_global_version_and_base_workchain(version).unwrap();
    let mut config = chain.config_params().clone();
    let mut policy = BuilderData::new();
    policy.append_u8(0xa1).unwrap();
    policy.append_raw(&NAMESPACE, 256).unwrap();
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
    let mut prices = config.gas_prices(false).unwrap();
    prices.gas_credit = credit;
    config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
    config
        .set_config(ConfigParamEnum::ConfigParam31(chain_block::ConfigParam31::default()))
        .unwrap();
    chain.set_config(config).unwrap();
    chain
}

struct Wallet {
    init: StateInit,
    address: MsgAddressInt,
    authority: Cell,
    secret: ml_dsa_87::PrivateKey,
}

impl Wallet {
    fn new(code: Cell) -> Self {
        let (public, secret) = ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
        let mut authority = BuilderData::new();
        authority.append_u8(2).unwrap();
        authority.append_u32(GLOBAL_ID).unwrap();
        authority.append_raw(&NAMESPACE, 256).unwrap();
        authority.append_u8(5).unwrap();
        authority.checked_append_reference(byte_chain(&public.into_bytes()).unwrap()).unwrap();
        authority.append_raw(&[3; 32], 256).unwrap();
        authority.append_u8(1).unwrap();
        let authority = authority.into_cell().unwrap();
        let mut data = BuilderData::new();
        data.append_u8(2).unwrap();
        data.append_u32(0).unwrap();
        data.append_u32(0).unwrap();
        data.append_u16(0).unwrap();
        data.append_u64(0).unwrap();
        data.append_u64(0).unwrap();
        data.append_u64(0).unwrap();
        data.checked_append_reference(authority.clone()).unwrap();
        let init = StateInit::with_code_and_data(code, data.into_cell().unwrap());
        let address = MsgAddressInt::with_params(0, init.serialize().unwrap().repr_hash()).unwrap();
        Self { init, address, authority, secret }
    }

    fn payment(&self, recipient: &MsgAddressInt, deadline: u32, context: &[u8]) -> Message {
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(
            3,
            MessageBuilder::internal(&self.address, recipient, TOS).build(),
        ));
        let mut payload = BuilderData::new();
        payload.append_u32(0x45584543).unwrap();
        payload.checked_append_reference(actions.serialize().unwrap()).unwrap();
        let mut request = BuilderData::new();
        request.append_u32(0x51535032).unwrap();
        request.append_u32(GLOBAL_ID).unwrap();
        request.append_raw(&NAMESPACE, 256).unwrap();
        self.address.write_to(&mut request).unwrap();
        request.append_raw(self.authority.repr_hash().as_array(), 256).unwrap();
        request.append_u8(1).unwrap();
        request.append_u64(0).unwrap();
        request.append_u64(0).unwrap();
        request.append_u32(deadline).unwrap();
        request.append_u8(0).unwrap();
        request.checked_append_reference(payload.into_cell().unwrap()).unwrap();
        let request = request.into_cell().unwrap();
        let signature = self
            .secret
            .try_sign_with_seed(&[0; 32], request.repr_hash().as_array(), context)
            .unwrap();
        let mut body = BuilderData::new();
        body.checked_append_reference(request).unwrap();
        body.checked_append_reference(byte_chain(&signature).unwrap()).unwrap();
        MessageBuilder::external(&self.address)
            .state_init(self.init.clone())
            .body(body.into_cell().unwrap())
            .build()
    }

    fn prefund(&self, chain: &mut Blockchain) {
        let funder = chain.treasury("qsp-v2-funder", 50 * TOS).unwrap();
        chain
            .send_message(
                MessageBuilder::internal(funder.address(), &self.address, 5 * TOS)
                    .bounce(false)
                    .build(),
            )
            .unwrap();
        assert_eq!(
            chain.get_account(&self.address).unwrap().status(),
            AccountStatus::AccStateUninit
        );
    }
}

#[test]
fn shared_receiver_preserves_the_v1_bytecode() {
    assert_eq!(
        hex::encode(compile("wallet-quantum-self-pay.fc").repr_hash().as_array()),
        "4f4d4d55622992eeee9b4db05c2b447ca05d9c49e6ad5d027c7f9b16d759b93b"
    );
}

#[test]
fn self_pay_v2_signed_first_payment_and_pre_accept_envelope() {
    let wallet = Wallet::new(compile("wallet-quantum-self-pay-v2.fc"));
    let mut chain_v17 = chain(17, 32_000);
    let recipient = chain_v17.treasury("qsp-v2-recipient", TOS).unwrap();
    let payment = wallet.payment(recipient.address(), chain_v17.now() + 120, PRIMARY_CONTEXT);

    let attempt = |version, credit| {
        let mut sandbox = chain(version, credit);
        wallet.prefund(&mut sandbox);
        let result = sandbox.send_message(payment.clone());
        (sandbox, result)
    };
    let (old, result) = attempt(16, 50_000);
    let error = result.err().expect("v16 accepted suite 5").to_string();
    assert!(error.contains("exit code: 1806"), "{error}");
    assert_eq!(old.get_account(&wallet.address).unwrap().status(), AccountStatus::AccStateUninit);

    wallet.prefund(&mut chain_v17);
    let wrong_context =
        wallet.payment(recipient.address(), chain_v17.now() + 120, b"TOS-QSP-MLDSA44-v1");
    let error = chain_v17
        .send_message(wrong_context)
        .err()
        .expect("wrong signature domain accepted")
        .to_string();
    assert!(error.contains("exit code: 1808"), "{error}");
    let result = chain_v17.send_message(payment.clone()).unwrap();
    result.expect_success().expect_out_msgs(1);
    let paid =
        chain_v17.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
    assert!((u128::from(2 * TOS - 10_000)..=u128::from(2 * TOS)).contains(&paid));
    assert_eq!(
        chain_v17.get_account(&wallet.address).unwrap().status(),
        AccountStatus::AccStateActive
    );
    let error = chain_v17
        .send_message(payment.clone())
        .err()
        .expect("exact request replay accepted")
        .to_string();
    assert!(error.contains("exit code: 1804"), "{error}");

    let mut low = 0;
    let mut high = 50_000;
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if attempt(17, middle).1.is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    eprintln!("ML-DSA-87 first transfer minimum pre-ACCEPT credit: {high}");
    assert_eq!(high, 28_603, "measured acceptance boundary changed");
    let (underfunded, result) = attempt(17, 20_000);
    let error = result.err().expect("default credit unexpectedly suffices").to_string();
    assert!(error.contains("exit code: -14"), "{error}");
    assert_eq!(
        underfunded.get_account(&wallet.address).unwrap().status(),
        AccountStatus::AccStateUninit
    );
}
