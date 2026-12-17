// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only

use chain_block::{
    AccountStatus, BuilderData, Cell, ConfigParamEnum, IBitstring, Message, MsgAddressInt,
    OutAction, OutActions, Serializable, StateInit, write_boc,
};
use contracts::agent_account_auth::byte_chain;
use fips204::{
    ml_dsa_87,
    traits::{KeyGen, SerDes, Signer},
};
use std::{path::Path, process::Command};
use tos_sandbox::{Blockchain, MessageBuilder, compile_func_with_stdlib};

const GLOBAL_ID: u32 = 42;
const NAMESPACE: [u8; 32] = [0x42; 32];
const TOS: u64 = 1_000_000_000;
const PRIMARY_CONTEXT: &[u8] = b"TOS-QSP-MLDSA87-v2";
const RESCUE_CONTEXT: &[u8] = b"TOS-QSP-SLH128S-v2";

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

fn measure_admission_credit(sandbox: &mut Blockchain, message: &Message, name: &str) -> u64 {
    let state = sandbox.snapshot();
    let original_config = sandbox.config_params().clone();
    let mut accepts = |credit| {
        sandbox.restore(state.clone());
        let mut config = original_config.clone();
        let mut prices = config.gas_prices(false).unwrap();
        prices.gas_credit = credit;
        config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
        sandbox.set_config(config).unwrap();
        match sandbox.send_message(message.clone()) {
            Ok(result) => {
                result.expect_success();
                true
            }
            Err(error) => {
                assert!(error.to_string().contains("exit code: -14"), "{name}: {error}");
                false
            }
        }
    };
    let mut low = 10_000;
    let mut high = 32_000;
    assert!(!accepts(low), "{name}: accepted below the measurement range");
    assert!(accepts(high), "{name}: exceeded 32,000 gas");
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if accepts(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert!(!accepts(high - 1), "{name}: accepted below the measured boundary");
    assert!(accepts(high), "{name}: rejected at the measured boundary");
    sandbox.restore(state);
    sandbox.set_config(original_config).unwrap();
    eprintln!("ML-DSA-87 wallet {name} minimum pre-ACCEPT credit: {high}");
    high
}

fn authority_cell(
    public: ml_dsa_87::PublicKey,
    rescue_key: &[u8; 32],
    global_id: u32,
    namespace: &[u8; 32],
    policy: u8,
) -> Cell {
    let mut authority = BuilderData::new();
    authority.append_u8(2).unwrap();
    authority.append_u32(global_id).unwrap();
    authority.append_raw(namespace, 256).unwrap();
    authority.append_u8(chain_block::MLDSA87_ALGORITHM_ID as u8).unwrap();
    authority.checked_append_reference(byte_chain(&public.into_bytes()).unwrap()).unwrap();
    authority.append_raw(rescue_key, 256).unwrap();
    authority.append_u8(policy).unwrap();
    authority.into_cell().unwrap()
}

struct Wallet {
    init: StateInit,
    address: MsgAddressInt,
    authority: Cell,
    secret: ml_dsa_87::PrivateKey,
    global_id: u32,
    namespace: [u8; 32],
}

impl Wallet {
    fn new(code: Cell) -> Self {
        Self::with_rescue_key(code, &[3; 32])
    }

    fn with_rescue_key(code: Cell, rescue_key: &[u8; 32]) -> Self {
        Self::with_domain(code, rescue_key, GLOBAL_ID, NAMESPACE)
    }

    fn with_domain(code: Cell, rescue_key: &[u8; 32], global_id: u32, namespace: [u8; 32]) -> Self {
        let (public, secret) = ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
        let authority = authority_cell(public, rescue_key, global_id, &namespace, 1);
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
        Self { init, address, authority, secret, global_id, namespace }
    }

    fn payment_payload(&self, recipient: &MsgAddressInt) -> Cell {
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(
            3,
            MessageBuilder::internal(&self.address, recipient, TOS).build(),
        ));
        let mut payload = BuilderData::new();
        payload.append_u32(0x45584543).unwrap();
        payload.checked_append_reference(actions.serialize().unwrap()).unwrap();
        payload.into_cell().unwrap()
    }

    fn request(&self, role: u8, kind: u8, epoch: u64, deadline: u32, payload: Cell) -> Cell {
        self.request_with_counter(role, kind, (epoch, 0), deadline, payload)
    }

    fn request_with_counter(
        &self,
        role: u8,
        kind: u8,
        (epoch, nonce): (u64, u64),
        deadline: u32,
        payload: Cell,
    ) -> Cell {
        let mut request = BuilderData::new();
        request.append_u32(0x51535032).unwrap();
        request.append_u32(self.global_id).unwrap();
        request.append_raw(&self.namespace, 256).unwrap();
        self.address.write_to(&mut request).unwrap();
        request.append_raw(self.authority.repr_hash().as_array(), 256).unwrap();
        request.append_u8(role).unwrap();
        request.append_u64(epoch).unwrap();
        request.append_u64(nonce).unwrap();
        request.append_u32(deadline).unwrap();
        request.append_u8(kind).unwrap();
        request.checked_append_reference(payload).unwrap();
        request.into_cell().unwrap()
    }

    fn payment(&self, recipient: &MsgAddressInt, deadline: u32, context: &[u8]) -> Message {
        let request = self.request(1, 0, 0, deadline, self.payment_payload(recipient));
        self.sign_primary(request, context, true)
    }

    fn sign_primary(&self, request: Cell, context: &[u8], attach_init: bool) -> Message {
        let signature = self
            .secret
            .try_sign_with_seed(&[0; 32], request.repr_hash().as_array(), context)
            .unwrap();
        self.external(request, &signature, attach_init)
    }

    fn external(&self, request: Cell, signature: &[u8], attach_init: bool) -> Message {
        let mut body = BuilderData::new();
        body.checked_append_reference(request).unwrap();
        body.checked_append_reference(byte_chain(signature).unwrap()).unwrap();
        let message = MessageBuilder::external(&self.address).body(body.into_cell().unwrap());
        if attach_init { message.state_init(self.init.clone()).build() } else { message.build() }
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
#[ignore = "exports a public-seed payment fixture for the isolated CP21 rehearsal"]
fn export_self_pay_v2_governance_payment() {
    let global_id = std::env::var("QSP_FIXTURE_GLOBAL_ID").unwrap().parse::<i32>().unwrap();
    let namespace = hex::decode(std::env::var("QSP_FIXTURE_NAMESPACE").unwrap()).unwrap();
    let deadline = std::env::var("QSP_FIXTURE_DEADLINE").unwrap().parse::<u32>().unwrap();
    let output = std::env::var_os("QSP_FIXTURE_OUTPUT").unwrap();
    let code = compile("wallet-quantum-self-pay-v2.fc");
    let code_hash = hex::encode(code.repr_hash().as_array());
    let wallet =
        Wallet::with_domain(code, &[3; 32], global_id as u32, namespace.try_into().unwrap());
    let recipient = format!("0:{}", "d7".repeat(32)).parse().unwrap();
    let payment = wallet.payment(&recipient, deadline, PRIMARY_CONTEXT);
    let fixture = serde_json::json!({
        "wallet": wallet.address.to_string(),
        "recipient": recipient.to_string(),
        "code_hash": code_hash,
        "payment_boc": hex::encode(write_boc(&payment.serialize().unwrap()).unwrap()),
    });
    std::fs::write(output, serde_json::to_vec(&fixture).unwrap()).unwrap();
}

#[test]
fn shared_receiver_preserves_the_v1_bytecode() {
    assert_eq!(
        hex::encode(compile("wallet-quantum-self-pay.fc").repr_hash().as_array()),
        "4f4d4d55622992eeee9b4db05c2b447ca05d9c49e6ad5d027c7f9b16d759b93b"
    );
}

#[test]
fn embedded_v2_bytecode_matches_the_receiver_source() {
    let embedded = contracts::wallet_self_pay::Profile::MlDsa87.code().unwrap();
    let compiled = compile("wallet-quantum-self-pay-v2.fc");
    assert_eq!(
        embedded.repr_hash(),
        compiled.repr_hash(),
        "embedded v2 wallet differs from the compiled receiver"
    );
}

#[test]
fn embedded_v3_bytecode_matches_the_receiver_source() {
    let embedded = contracts::wallet_self_pay::Profile::MlDsa65.code().unwrap();
    let compiled = compile("wallet-quantum-self-pay-v3.fc");
    assert_eq!(embedded.repr_hash(), compiled.repr_hash());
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
    let error = result.err().expect("v16 accepted ML-DSA-87").to_string();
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

    let next = wallet.request_with_counter(
        1,
        0,
        (0, 1),
        chain_v17.now() + 120,
        wallet.payment_payload(recipient.address()),
    );
    let next = wallet.sign_primary(next, PRIMARY_CONTEXT, false);
    assert_eq!(measure_admission_credit(&mut chain_v17, &next, "repeat PRIMARY payment"), 28_603);
    chain_v17.send_message(next).unwrap().expect_success().expect_out_msgs(1);
    let paid_again =
        chain_v17.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
    assert!((paid + u128::from(TOS - 10_000)..=paid + u128::from(TOS)).contains(&paid_again));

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

// The wallet CLI's minimum v17 RESCUE budgets.
const RESCUE_CREDIT: u64 = 25_500;
const RESCUE_PAID_LIMIT: u64 = 30_500;
// The measured minimum pre-ACCEPT credit of a RESCUE payment after the lock.
const RESCUE_PAYMENT_MIN_CREDIT: u64 = 25_094;

fn rescue_signature(tool: &std::ffi::OsStr, key: &str, request: &Cell) -> Vec<u8> {
    let directory = tempfile::tempdir().unwrap();
    let digest = directory.path().join("digest");
    let signature = directory.path().join("signature");
    std::fs::write(&digest, request.repr_hash().as_array()).unwrap();
    let status = Command::new(tool)
        .args(["sign", key, &hex::encode(RESCUE_CONTEXT)])
        .arg(digest)
        .arg(&signature)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(signature).unwrap()
}

fn fixture_rescue_keys(tool: &std::ffi::OsStr, seed: &str) -> ([u8; 32], String) {
    let keys = Command::new(tool).args(["keygen", &seed.repeat(48)]).output().unwrap();
    assert!(keys.status.success());
    let keys = std::str::from_utf8(&keys.stdout).unwrap();
    let (public, secret) = keys.split_once(' ').expect("fixture signer key pair");
    (hex::decode(public).unwrap().try_into().unwrap(), secret.trim().to_owned())
}

#[test]
#[ignore = "requires the repository's SLH_TOOL fixture signer"]
fn self_pay_v2_rescue_can_retire_primary_and_still_pay() {
    let tool = std::env::var_os("SLH_TOOL").expect("set SLH_TOOL to the fixture signer");
    let (public, secret) = fixture_rescue_keys(&tool, "33");
    let wallet = Wallet::with_rescue_key(compile("wallet-quantum-self-pay-v2.fc"), &public);

    let mut chain_v17 = chain(17, RESCUE_CREDIT);
    let recipient = chain_v17.treasury("qsp-v2-rescue-recipient", TOS).unwrap();
    let deadline = chain_v17.now() + 120;
    let mut lock_payload = BuilderData::new();
    lock_payload.append_u32(0x4c4f434b).unwrap();
    lock_payload.append_u8(chain_block::MLDSA87_ALGORITHM_ID as u8).unwrap();
    let lock = wallet.request(2, 3, 0, deadline, lock_payload.into_cell().unwrap());
    let lock_signature = rescue_signature(&tool, &secret, &lock);
    let lock = wallet.external(lock, &lock_signature, true);
    let payload = wallet.payment_payload(recipient.address());
    let primary = wallet.request(1, 0, 1, deadline, payload.clone());
    let primary = wallet.sign_primary(primary, PRIMARY_CONTEXT, false);
    let payment = wallet.request(2, 0, 1, deadline, payload);
    let signature = rescue_signature(&tool, &secret, &payment);
    let payment = wallet.external(payment, &signature, false);

    wallet.prefund(&mut chain_v17);
    chain_v17.send_message(lock.clone()).unwrap().expect_success().expect_out_msgs(0);
    let error =
        chain_v17.send_message(primary).err().expect("retired primary accepted").to_string();
    assert!(error.contains("exit code: 1813"), "{error}");
    // At an unadjusted 20,000 credit, and one gas below the measured minimum, the RESCUE
    // payment runs out of gas before ACCEPT: no transaction is committed, so the wallet state
    // and its replay guard are unchanged. At the measured minimum the same message pays.
    let wallet_before = chain_v17.get_account(&wallet.address).unwrap().clone();
    for credit in [20_000, RESCUE_PAYMENT_MIN_CREDIT - 1] {
        chain_v17.set_config(chain(17, credit).config_params().clone()).unwrap();
        let error = chain_v17
            .send_message(payment.clone())
            .err()
            .unwrap_or_else(|| panic!("accepted at {credit} credit"))
            .to_string();
        assert!(error.contains("exit code: -14"), "{credit}: {error}");
        assert_eq!(*chain_v17.get_account(&wallet.address).unwrap(), wallet_before);
    }
    chain_v17.set_config(chain(17, RESCUE_PAYMENT_MIN_CREDIT).config_params().clone()).unwrap();
    chain_v17.send_message(payment.clone()).unwrap().expect_success().expect_out_msgs(1);
    assert_ne!(*chain_v17.get_account(&wallet.address).unwrap(), wallet_before);
    chain_v17.set_config(chain(17, RESCUE_CREDIT).config_params().clone()).unwrap();
    let error =
        chain_v17.send_message(payment.clone()).err().expect("rescue replay accepted").to_string();
    assert!(error.contains("exit code: 1804"), "{error}");

    let lock_admitted = |credit| {
        let mut sandbox = chain(17, credit);
        wallet.prefund(&mut sandbox);
        sandbox.send_message(lock.clone())
    };
    let payment_admitted = |credit| {
        let mut sandbox = chain(17, RESCUE_CREDIT);
        wallet.prefund(&mut sandbox);
        sandbox.send_message(lock.clone()).unwrap().expect_success();
        sandbox.set_config(chain(17, credit).config_params().clone()).unwrap();
        sandbox.send_message(payment.clone())
    };
    for (name, attempt, expected) in [
        ("rescue lock", &lock_admitted as &dyn Fn(u64) -> _, 25_364),
        ("rescue payment after lock", &payment_admitted, RESCUE_PAYMENT_MIN_CREDIT),
    ] {
        assert!(expected < RESCUE_CREDIT, "{name}: {expected}");
        let old_default = attempt(20_000).err().expect("accepted at 20,000 credit");
        assert!(old_default.to_string().contains("exit code: -14"), "{name}: {old_default}");
        let below = attempt(expected - 1).err().expect("unexpected acceptance below the boundary");
        assert!(below.to_string().contains("exit code: -14"), "{name}: {below}");
        attempt(expected).unwrap().expect_success();
        eprintln!("ML-DSA-87 wallet {name} minimum pre-ACCEPT credit: {expected}");
    }
}

#[test]
#[ignore = "requires the repository's SLH_TOOL fixture signer"]
fn self_pay_v2_rescue_configures_and_replaces_both_keys() {
    let tool = std::env::var_os("SLH_TOOL").expect("set SLH_TOOL to the fixture signer");
    let (public, secret) = fixture_rescue_keys(&tool, "33");
    let (next_rescue, next_rescue_secret) = fixture_rescue_keys(&tool, "44");
    let mut wallet = Wallet::with_rescue_key(compile("wallet-quantum-self-pay-v2.fc"), &public);
    let mut sandbox = chain(17, RESCUE_CREDIT);
    let recipient = sandbox.treasury("qsp-v2-migration-recipient", TOS).unwrap();
    let deadline = sandbox.now() + 120;
    wallet.prefund(&mut sandbox);

    let mut configure_payload = BuilderData::new();
    configure_payload.append_u32(0x434f4e46).unwrap();
    configure_payload.append_bits(2, 2).unwrap();
    let configure = wallet.request(2, 1, 0, deadline, configure_payload.into_cell().unwrap());
    let signature = rescue_signature(&tool, &secret, &configure);
    let configure = wallet.external(configure, &signature, true);
    assert_eq!(
        measure_admission_credit(&mut sandbox, &configure, "RESCUE configure with StateInit"),
        25_416
    );
    sandbox.send_message(configure).unwrap().expect_success().expect_out_msgs(0);
    let original_public = ml_dsa_87::KG::keygen_from_seed(&[7; 32]).0;
    wallet.authority = authority_cell(original_public, &public, GLOBAL_ID, &NAMESPACE, 2);
    let payment_payload = wallet.payment_payload(recipient.address());
    let payment = wallet.request(1, 0, 1, deadline, payment_payload.clone());
    let payment = wallet.sign_primary(payment, PRIMARY_CONTEXT, false);
    let error = sandbox.send_message(payment).err().expect("rescue-only wallet accepted PRIMARY");
    assert!(error.to_string().contains("exit code: 1817"), "{error}");

    let snapshot = sandbox.snapshot();
    let original_config = sandbox.config_params().clone();
    let mut rescue_config = original_config.clone();
    let mut prices = rescue_config.gas_prices(false).unwrap();
    prices.gas_limit = RESCUE_PAID_LIMIT;
    rescue_config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
    sandbox.set_config(rescue_config).unwrap();
    let before =
        sandbox.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
    let request = wallet.request(2, 0, 1, deadline, payment_payload.clone());
    let signature = rescue_signature(&tool, &secret, &request);
    let payment = wallet.external(request, &signature, false);
    let result = sandbox.send_message(payment).unwrap();
    result.expect_success().expect_out_msgs(1);
    let delivered = result.transactions_for(recipient.address());
    assert_eq!(delivered.len(), 1);
    let inbound = delivered[0].read_in_msg().unwrap().unwrap();
    assert_eq!(inbound.value().unwrap().coins.as_u128(), u128::from(TOS));
    let after =
        sandbox.get_account(recipient.address()).unwrap().balance().unwrap().coins.as_u128();
    assert!((u128::from(TOS - 10_000)..=u128::from(TOS)).contains(&(after - before)));
    sandbox.restore(snapshot);
    sandbox.set_config(original_config).unwrap();

    let (new_primary, new_primary_secret) = ml_dsa_87::KG::keygen_from_seed(&[8; 32]);
    let successor = authority_cell(new_primary, &next_rescue, GLOBAL_ID, &NAMESPACE, 1);
    let mut migrate_payload = BuilderData::new();
    migrate_payload.append_u32(0x4d494752).unwrap();
    migrate_payload.checked_append_reference(successor.clone()).unwrap();
    let migrate = wallet.request(2, 4, 1, deadline, migrate_payload.into_cell().unwrap());
    let signature = rescue_signature(&tool, &secret, &migrate);
    let migrate = wallet.external(migrate, &signature, false);
    assert_eq!(measure_admission_credit(&mut sandbox, &migrate, "RESCUE migrate"), 25_346);
    sandbox.send_message(migrate).unwrap().expect_success().expect_out_msgs(0);
    wallet.authority = successor;

    sandbox.set_config(chain(17, 32_000).config_params().clone()).unwrap();
    let request = wallet.request(1, 0, 2, deadline, payment_payload.clone());
    let old_payment = wallet.sign_primary(request.clone(), PRIMARY_CONTEXT, false);
    let error = sandbox.send_message(old_payment).err().expect("old PRIMARY key still accepted");
    assert!(error.to_string().contains("exit code: 1808"), "{error}");
    wallet.secret = new_primary_secret;
    let payment = wallet.sign_primary(request, PRIMARY_CONTEXT, false);
    sandbox.send_message(payment).unwrap().expect_success().expect_out_msgs(1);

    let request = wallet.request(2, 0, 2, deadline, payment_payload);
    let old_signature = rescue_signature(&tool, &secret, &request);
    let old_payment = wallet.external(request.clone(), &old_signature, false);
    let error = sandbox.send_message(old_payment).err().expect("old RESCUE key still accepted");
    assert!(error.to_string().contains("exit code: 1808"), "{error}");
    let signature = rescue_signature(&tool, &next_rescue_secret, &request);
    let payment = wallet.external(request, &signature, false);
    sandbox.send_message(payment).unwrap().expect_success().expect_out_msgs(1);
}

#[test]
fn self_pay_v2_paid_out_of_gas_preserves_primary_replay_guard() {
    let wallet = Wallet::new(compile("wallet-quantum-self-pay-v2.fc"));
    let mut sandbox = chain(17, 32_000);
    let recipient = sandbox.treasury("qsp-v2-paid-oog-recipient", TOS).unwrap();
    let mut actions = OutActions::new();
    for _ in 0..32 {
        actions.push_back(OutAction::new_send(
            3,
            MessageBuilder::internal(&wallet.address, recipient.address(), TOS / 100).build(),
        ));
    }
    let mut payload = BuilderData::new();
    payload.append_u32(0x45584543).unwrap();
    payload.checked_append_reference(actions.serialize().unwrap()).unwrap();
    let request = wallet.request(1, 0, 0, sandbox.now() + 120, payload.into_cell().unwrap());
    let payment = wallet.sign_primary(request, PRIMARY_CONTEXT, true);

    let mut config = sandbox.config_params().clone();
    let mut prices = config.gas_prices(false).unwrap();
    prices.gas_limit = 32_000;
    config.set_config(ConfigParamEnum::ConfigParam21(prices)).unwrap();
    sandbox.set_config(config).unwrap();
    wallet.prefund(&mut sandbox);
    let before = sandbox.get_account(&wallet.address).unwrap().balance().unwrap().coins.as_u128();
    let result = sandbox.send_message(payment.clone()).expect("ACCEPT must create the transaction");
    result.expect_exit_code(-14).expect_out_msgs(0);
    let after = sandbox.get_account(&wallet.address).unwrap();
    assert_eq!(after.status(), AccountStatus::AccStateActive);
    assert!(after.balance().unwrap().coins.as_u128() < before, "execution fees were not paid");
    let error = sandbox
        .send_message(payment)
        .err()
        .expect("paid-out-of-gas request replay accepted")
        .to_string();
    assert!(error.contains("exit code: 1804"), "{error}");
}
