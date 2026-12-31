// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! What became of an owner's order, read from transactions and accounts that were
//! authenticated against the trusted anchor.
//!
//! The wallet marks every transfer "ignore errors", so its own successful transaction says
//! nothing about the order. Each order is judged at the account it was meant for. What
//! cannot be read stays unknown: an error of these functions is never a failed order.
//!
//! A pause, a lock or a migration is judged at the wallet, by its state right after the
//! request. A new epoch alone says nothing: a refused migration also moves the wallet to
//! the next epoch and resets both nonces, while the old keys stay.

use crate::owner_orders::{ALREADY, BuiltOrder, OwnerOrder, ProvenBefore, pool_state, tos};
use crate::wallet_self_pay::Control;
use anyhow::{Context, bail, ensure};
use chain_block::{
    Account, AccountStatus, Cell, Message, MsgAddressInt, SliceData, TrBouncePhase, TrComputePhase,
    Transaction, TransactionDescr, TransactionDescrOrdinary,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Confirmed(String),
    Failed(String),
    /// The wallet was where the order leads before the request ran. The request is used
    /// up and changed nothing that the order asked for.
    Already(String),
    /// The evidence was read and does not decide the question.
    Unknown(String),
}

/// What the wallet's own transaction shows.
#[derive(Debug)]
pub enum WalletStep {
    /// The order left the wallet as this message.
    Sent(Cell),
    /// The request was used, but nothing was sent.
    NotSent(String),
}

/// What the transaction at the order's target shows.
#[derive(Debug)]
pub enum TargetStep {
    Done(Verdict),
    /// The pool paid with this message. The outcome lies where it arrives, at the wallet.
    Follow(Cell),
}

fn ordinary(transaction: &Transaction) -> anyhow::Result<TransactionDescrOrdinary> {
    let TransactionDescr::Ordinary(description) = transaction.read_description()? else {
        bail!("the transaction is not an ordinary one");
    };
    Ok(description)
}

fn returned(description: &TransactionDescrOrdinary) -> bool {
    matches!(description.bounce, Some(TrBouncePhase::Ok(_)))
}

fn failure(description: &TransactionDescrOrdinary) -> String {
    let reason = match &description.compute_ph {
        TrComputePhase::Skipped(skipped) => format!("not executed ({:?})", skipped.reason),
        TrComputePhase::Vm(compute) if !compute.success => {
            format!("exit code {}", compute.exit_code)
        }
        TrComputePhase::Vm(_) => match &description.action {
            Some(action) => format!("action result {}", action.result_code),
            None => "no action phase".to_owned(),
        },
    };
    let value =
        if returned(description) { "the value was returned" } else { "nothing was returned" };
    format!("{reason}; {value}")
}

/// Whether the transaction ran to its end and sent everything it meant to send.
fn complete(description: &TransactionDescrOrdinary) -> bool {
    let computed = match &description.compute_ph {
        TrComputePhase::Vm(compute) => compute.success,
        TrComputePhase::Skipped(_) => false,
    };
    let acted = description.action.as_ref().is_none_or(|action| {
        action.success && action.valid && !action.no_funds && action.skipped_actions == 0
    });
    computed && acted && !description.aborted && !description.destroyed
}

fn credited(description: &TransactionDescrOrdinary) -> u128 {
    description.credit_ph.as_ref().map_or(0, |credit| credit.credit.coins.as_u128())
}

fn outgoing(transaction: &Transaction) -> anyhow::Result<Vec<(Message, Cell)>> {
    let mut messages = Vec::new();
    transaction.iterate_out_msgs_with_cells(|message, cell| {
        messages.push((message, cell));
        Ok(true)
    })?;
    Ok(messages)
}

/// The fields the sender chose. The chain fills in the source, fees and times.
fn same_content(sent: &Message, approved: &Message) -> anyhow::Result<bool> {
    let (Some(sent_header), Some(approved_header)) = (sent.int_header(), approved.int_header())
    else {
        return Ok(false);
    };
    let body = |message: &Message| -> anyhow::Result<Option<Cell>> {
        message.body().cloned().map(SliceData::into_cell).transpose()
    };
    let approved_body = body(approved)?;
    // An absent body and an empty one are the same message.
    let empty = Cell::default();
    Ok(sent_header.dst == approved_header.dst
        && sent_header.bounce == approved_header.bounce
        && !sent_header.bounced
        && sent.state_init() == approved.state_init()
        && body(sent)?.unwrap_or_else(|| empty.clone()).repr_hash()
            == approved_body.unwrap_or(empty).repr_hash())
}

/// Read the wallet transaction that used the request.
pub fn wallet_step(built: &BuiltOrder, transaction: &Transaction) -> anyhow::Result<WalletStep> {
    let description = ordinary(transaction)?;
    let mut messages = outgoing(transaction)?;
    let Some((message, cell)) = messages.pop() else {
        return Ok(WalletStep::NotSent(match &description.action {
            Some(action) if action.skipped_actions > 0 => {
                "the wallet used the request but skipped the transfer, most likely for lack of \
                 funds; nothing was sent"
                    .to_owned()
            }
            _ => format!("the wallet sent nothing: {}", failure(&description)),
        }));
    };
    ensure!(messages.is_empty(), "the wallet sent more messages than this order has");
    ensure!(
        same_content(&message, &built.payment)?
            && message.get_value().map(|value| value.coins.as_u128())
                == Some(u128::from(built.value)),
        "the wallet sent another message than this order's"
    );
    Ok(WalletStep::Sent(cell))
}

/// Read the transaction in which the target received the order, together with the target's
/// account as of the same or a later proven block.
pub fn target_step(
    built: &BuiltOrder,
    wallet: &MsgAddressInt,
    transaction: &Transaction,
    target: &Account,
) -> anyhow::Result<TargetStep> {
    let description = ordinary(transaction)?;
    if returned(&description) {
        return Ok(TargetStep::Done(Verdict::Failed(format!(
            "{} refused it: {}",
            built.destination,
            failure(&description)
        ))));
    }
    let amount = credited(&description);
    let finished = complete(&description);
    match &built.order {
        OwnerOrder::Transfer { .. } => Ok(TargetStep::Done(if finished {
            Verdict::Confirmed(format!("{} received {}", built.destination, tos(amount)))
        } else {
            Verdict::Unknown(format!(
                "{} was credited {}, but its transaction did not complete: {}",
                built.destination,
                tos(amount),
                failure(&description)
            ))
        })),
        OwnerOrder::DeployPool { .. } | OwnerOrder::Deposit { .. } => {
            let pool = pool_state(target, &built.destination, wallet)?;
            Ok(TargetStep::Done(if finished {
                Verdict::Confirmed(format!(
                    "the pool {} received {}; its operator is {}",
                    built.destination,
                    tos(amount),
                    pool.operator
                ))
            } else {
                Verdict::Unknown(format!(
                    "the pool was credited {}, but its transaction did not complete: {}",
                    tos(amount),
                    failure(&description)
                ))
            }))
        }
        OwnerOrder::ChangeOperator { new_operator, .. } => {
            if !finished {
                return Ok(TargetStep::Done(not_executed(&description)));
            }
            let pool = pool_state(target, &built.destination, wallet)?;
            Ok(TargetStep::Done(if pool.operator.to_string() == *new_operator {
                Verdict::Confirmed(format!("the pool's operator is {}", pool.operator))
            } else {
                Verdict::Unknown(format!(
                    "the pool executed the order, but names {} now; it was changed again",
                    pool.operator
                ))
            }))
        }
        OwnerOrder::Withdraw { .. } => {
            if !finished {
                return Ok(TargetStep::Done(not_executed(&description)));
            }
            let (message, cell) = only_message(transaction)?;
            ensure!(message.dst_ref() == Some(wallet), "the pool paid somebody else");
            Ok(TargetStep::Follow(cell))
        }
        OwnerOrder::TransferToIdentity { .. } => {
            bail!("a payment to an identity is judged by its credit alone")
        }
        OwnerOrder::Pause | OwnerOrder::Lock | OwnerOrder::Migrate { .. } => {
            bail!("a control operation has no target account")
        }
    }
}

fn not_executed(description: &TransactionDescrOrdinary) -> Verdict {
    Verdict::Failed(format!("the pool did not execute it: {}", failure(description)))
}

fn only_message(transaction: &Transaction) -> anyhow::Result<(Message, Cell)> {
    let mut messages = outgoing(transaction)?;
    let message = messages.pop().context("the pool executed the order but sent nothing")?;
    ensure!(messages.is_empty(), "the pool sent more messages than this order has");
    Ok(message)
}

/// Read the transaction in which a withdrawal's payment arrived at the wallet.
pub fn follow_step(
    built: &BuiltOrder,
    pool_transaction: &Transaction,
    transaction: &Transaction,
) -> anyhow::Result<Verdict> {
    let description = ordinary(transaction)?;
    match &built.order {
        OwnerOrder::Withdraw { amount_nanotos, attach_nanotos, .. } => {
            if returned(&description) {
                return Ok(Verdict::Failed("the wallet returned the pool's payment".to_owned()));
            }
            let arrived = credited(&description);
            let taken = withdrawn(pool_transaction, *attach_nanotos)?;
            let requested = u128::from(*amount_nanotos);
            let mut text = format!(
                "{} arrived at the wallet; the pool paid {} of the requested {}",
                tos(arrived),
                tos(taken),
                tos(requested)
            );
            if taken < requested {
                text.push_str("; the pool had no more above its reserve");
            }
            Ok(Verdict::Confirmed(text))
        }
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::TransferToIdentity { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => bail!("this order ends at its first target"),
    }
}

/// What a withdrawal took from the pool's own balance: the payment it sent, plus the
/// fees that were deducted from it, less the value that came with the order.
fn withdrawn(transaction: &Transaction, attached: u64) -> anyhow::Result<u128> {
    let description = ordinary(transaction)?;
    let (message, _) = only_message(transaction)?;
    let paid = message.get_value().context("the pool's payment has no value")?.coins.as_u128();
    let gas = match &description.compute_ph {
        TrComputePhase::Vm(compute) => compute.gas_fees.as_u128(),
        TrComputePhase::Skipped(_) => 0,
    };
    let forward = description.action.as_ref().map_or(0, |action| action.total_fwd_fees().as_u128());
    paid.checked_add(gas)
        .and_then(|sum| sum.checked_add(forward))
        .and_then(|sum| sum.checked_sub(u128::from(attached)))
        .context("the pool's payment is smaller than the value sent with the order")
}

/// The amounts of a confirmed order in nanotos, for a program that reads the result. They
/// are read from the same authenticated transactions as the verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Amounts {
    /// A deployment, a deposit or a transfer: the amount of the order, and what the
    /// target account was credited with.
    Credited { requested: u128, credited: u128 },
    /// A withdrawal: the amount of the order, what the pool took from its own balance, and
    /// what the wallet was credited with. The pool pays less than requested when it has no
    /// more above its reserve; the requested amount is reported as it was ordered.
    Withdrawn { requested: u128, pool_paid: u128, arrived: u128 },
    /// A payment to a wallet named by its birth identity, which is settled by its credit
    /// alone. These are given for a failed payment as well.
    CreditOnly(CreditOnly),
}

/// The amounts of an order that ends at its target, read from the transaction in which
/// the target received it. An order that names no amount has none.
pub fn credited_amounts(
    built: &BuiltOrder,
    transaction: &Transaction,
) -> anyhow::Result<Option<Amounts>> {
    let description = ordinary(transaction)?;
    match &built.order {
        OwnerOrder::DeployPool { amount_nanotos, .. }
        | OwnerOrder::Deposit { amount_nanotos, .. }
        | OwnerOrder::Transfer { amount_nanotos, .. } => Ok(Some(Amounts::Credited {
            requested: u128::from(*amount_nanotos),
            credited: credited(&description),
        })),
        OwnerOrder::ChangeOperator { .. } => Ok(None),
        OwnerOrder::TransferToIdentity { .. } => {
            bail!("a payment to an identity is judged by its credit alone")
        }
        OwnerOrder::Withdraw { .. } => bail!("a withdrawal ends at the wallet"),
        OwnerOrder::Pause | OwnerOrder::Lock | OwnerOrder::Migrate { .. } => {
            bail!("a control operation has no target account")
        }
    }
}

/// The amounts of a withdrawal, read from the pool's transaction and from the one in
/// which its payment arrived at the wallet.
pub fn withdrawn_amounts(
    built: &BuiltOrder,
    pool_transaction: &Transaction,
    transaction: &Transaction,
) -> anyhow::Result<Amounts> {
    let description = ordinary(transaction)?;
    match &built.order {
        OwnerOrder::Withdraw { amount_nanotos, attach_nanotos, .. } => Ok(Amounts::Withdrawn {
            requested: u128::from(*amount_nanotos),
            pool_paid: withdrawn(pool_transaction, *attach_nanotos)?,
            arrived: credited(&description),
        }),
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::TransferToIdentity { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => bail!("this order ends at its first target"),
    }
}

/// What a control request says about the wallet before and after it.
pub struct ControlClaim<'a> {
    pub control: &'a Control,
    /// The bit a lock adds to the disabled algorithms.
    pub lock_bit: u16,
    /// The authority the request was signed for; its hash is part of the request.
    pub authority_before: [u8; 32],
    /// The authority the wallet holds if the request does what it says.
    pub authority_after: [u8; 32],
    /// The epoch the request was signed for.
    pub epoch: u64,
}

/// The wallet as a proof showed it after the request.
pub struct ProvenAfter {
    /// Hash of the whole proven account.
    pub state_hash: [u8; 32],
    pub authority: [u8; 32],
    pub retired: u16,
    pub epoch: u64,
    pub primary_nonce: u64,
    pub rescue_nonce: u64,
    pub seqno: u32,
}

/// Judge a pause, a lock or a migration by the wallet transaction that used the request
/// and by the proven state. `before` is the wallet as the sending machine proved it in the
/// request's epoch; without it the disabled algorithms cannot be compared and nothing is
/// confirmed.
///
/// Confirmed means that every field is what the operation leaves behind: the authority,
/// the disabled algorithms, the next epoch, and, while the request's transaction is the
/// wallet's newest, both nonces at zero and the message counter. Later transactions move
/// the counters; the authority and the disabled algorithms cannot change within an epoch.
pub fn control_verdict(
    claim: &ControlClaim,
    before: Option<&ProvenBefore>,
    transaction: &Transaction,
    after: &ProvenAfter,
) -> anyhow::Result<Verdict> {
    let description = ordinary(transaction)?;
    let update = transaction.read_state_update()?;
    let newest = update.new_hash.as_array() == &after.state_hash;
    let next_epoch = claim.epoch.checked_add(1).context("the request's epoch has no successor")?;
    ensure!(after.epoch >= next_epoch, "the proven wallet is older than this request");
    // The wallet commits its counters before it carries the operation out. When it then
    // refuses the operation, the compute phase still counts as successful, with what was
    // committed: only the exit code tells that the operation did not happen.
    let executed = match &description.compute_ph {
        TrComputePhase::Vm(compute) => compute.success && matches!(compute.exit_code, 0 | 1),
        TrComputePhase::Skipped(_) => false,
    };
    if !executed {
        ensure!(
            !newest || after.authority == claim.authority_before,
            "the wallet refused the operation, yet its authority changed"
        );
        let reason = match &description.compute_ph {
            TrComputePhase::Vm(compute) => format!("exit code {}", compute.exit_code),
            TrComputePhase::Skipped(skipped) => format!("not executed ({:?})", skipped.reason),
        };
        return Ok(Verdict::Failed(format!(
            "the wallet used the request and refused the operation: {reason}. Its keys and its \
             disabled algorithms are as before; its epoch moved on to {next_epoch}, so every \
             earlier request is void"
        )));
    }
    let was_there = match claim.control {
        Control::Pause | Control::Migrate(_) => claim.authority_before == claim.authority_after,
        Control::Lock => before.is_some_and(|before| before.retired & claim.lock_bit != 0),
    };
    if was_there {
        return Ok(Verdict::Already(format!(
            "the wallet was {ALREADY} before this request; the request moved only the epoch, \
             to {next_epoch}"
        )));
    }
    if after.epoch != next_epoch {
        return Ok(Verdict::Unknown(format!(
            "the wallet executed the request, but it is in epoch {} now: its authority was \
             changed again",
            after.epoch
        )));
    }
    let mut wrong = Vec::new();
    if after.authority != claim.authority_after {
        wrong.push("the authority");
    }
    let Some(before) = before else {
        return Ok(Verdict::Unknown(format!(
            "the wallet executed the request and is in epoch {next_epoch}{}. This machine did \
             not read the wallet's state before the request was sent, so it cannot compare the \
             disabled algorithms and confirms nothing",
            if wrong.is_empty() { " with the expected authority" } else { "" }
        )));
    };
    let retired = match claim.control {
        Control::Lock => before.retired | claim.lock_bit,
        Control::Pause | Control::Migrate(_) => before.retired,
    };
    if after.retired != retired {
        wrong.push("the disabled algorithms");
    }
    let mut note = "";
    if newest {
        if after.primary_nonce != 0 || after.rescue_nonce != 0 {
            wrong.push("the nonces");
        }
        // The counter is compared with the state the request's transaction started from.
        let adjacent = before.state_hash == hex::encode(update.old_hash.as_array());
        let seqno = match claim.control {
            Control::Migrate(_) => Some(0),
            Control::Pause if adjacent => before.seqno.checked_add(1),
            Control::Lock if adjacent => Some(before.seqno),
            Control::Pause | Control::Lock => {
                note = "; other transactions came between the proven state and the request, \
                        so the message counter was not compared";
                None
            }
        };
        if seqno.is_some_and(|seqno| seqno != after.seqno) {
            wrong.push("the message counter");
        }
    } else {
        note = "; later transactions moved the counters, which were not compared";
    }
    if !wrong.is_empty() {
        return Ok(Verdict::Unknown(format!(
            "the wallet executed the request, but {} of the proven state {} not what the \
             operation leaves behind",
            wrong.join(" and "),
            if wrong.len() == 1 { "is" } else { "are" }
        )));
    }
    let done = match claim.control {
        Control::Pause => "the daily key is paused: the wallet has policy 2",
        Control::Lock => "the daily algorithm of the wallet is locked for good",
        Control::Migrate(_) => "the wallet holds the new keys",
    };
    Ok(Verdict::Confirmed(format!("{done}; it is in epoch {next_epoch}{note}")))
}

/// What the recipient's transaction shows for a payment that is settled by its credit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreditOnly {
    /// The amount of the order.
    pub requested: u128,
    /// The value the message carried when it arrived.
    pub sent: u128,
    /// What the credit phase added to the recipient's balance.
    pub credited: u128,
    /// The storage fees and the earlier storage debt that the same transaction took from
    /// the recipient's balance. The recipient keeps the credit less this.
    pub storage_charged: u128,
    /// Whether the recipient ran its code to the end. A wallet that is not active has none.
    pub executed: bool,
    /// The recipient's account right after the transaction.
    pub status: &'static str,
}

/// Judge a payment to a wallet named by its birth identity. `sent` is the message the
/// wallet's own transaction emitted for this request; `transaction` must be the
/// recipient's transaction that took exactly that message in.
///
/// The recipient need not run any code: a wallet that is not active yet has none. Only
/// the credit recorded in this transaction counts. Neither a balance that grew nor the
/// absence of a returned message is evidence of it.
pub fn credit_only_step(
    built: &BuiltOrder,
    sent: &Cell,
    transaction: &Transaction,
) -> anyhow::Result<(Verdict, CreditOnly)> {
    let requested = match &built.order {
        OwnerOrder::TransferToIdentity { amount_nanotos, .. } => u128::from(*amount_nanotos),
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::Withdraw { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. }
        | OwnerOrder::Pause
        | OwnerOrder::Lock
        | OwnerOrder::Migrate { .. } => bail!("only a payment to an identity is settled by credit"),
    };
    ensure!(
        transaction.in_msg_cell().is_some_and(|inbound| inbound.repr_hash() == sent.repr_hash()),
        "the transaction did not take in the message this order sent"
    );
    ensure!(
        transaction.account_id() == built.destination.address(),
        "the transaction belongs to another account than the recipient"
    );
    let description = ordinary(transaction)?;
    // The message is not bounceable, so nothing can have been sent back.
    ensure!(description.bounce.is_none(), "a payment that is not bounceable has a bounce phase");
    let message = transaction.read_in_msg()?.context("the transaction has no inbound message")?;
    let carried = message.get_value().context("the payment carries no value")?.coins.as_u128();
    let debt_from_credit = description
        .credit_ph
        .as_ref()
        .and_then(|credit| credit.due_fees_collected.as_ref())
        .map_or(0, |collected| collected.as_u128());
    let storage = description
        .storage_ph
        .as_ref()
        .map_or(0, |storage| storage.storage_fees_collected.as_u128());
    let amounts = CreditOnly {
        requested,
        sent: carried,
        credited: credited(&description),
        storage_charged: storage
            .checked_add(debt_from_credit)
            .context("the storage charges overflow")?,
        executed: complete(&description),
        status: match transaction.end_status {
            AccountStatus::AccStateUninit => "uninit",
            AccountStatus::AccStateActive => "active",
            AccountStatus::AccStateFrozen => "frozen",
            AccountStatus::AccStateNonexist => "nonexist",
        },
    };
    let figures = format!(
        "{} was credited {} of the {} sent; storage charges took {}",
        built.destination,
        tos(amounts.credited),
        tos(amounts.sent),
        tos(amounts.storage_charged)
    );
    let lost = "The payment was not bounceable and does not come back";
    let verdict = match transaction.end_status {
        AccountStatus::AccStateFrozen => {
            Verdict::Failed(format!("{figures}; the recipient's account is frozen. {lost}"))
        }
        AccountStatus::AccStateNonexist => Verdict::Failed(format!(
            "{figures}; the recipient's account was deleted in the same transaction. {lost}"
        )),
        AccountStatus::AccStateUninit | AccountStatus::AccStateActive if amounts.credited == 0 => {
            Verdict::Failed(format!("{figures}; nothing was credited. {lost}"))
        }
        AccountStatus::AccStateUninit => Verdict::Confirmed(format!(
            "{figures}; the recipient is not active yet and executed nothing"
        )),
        AccountStatus::AccStateActive => Verdict::Confirmed(format!(
            "{figures}; the recipient is active and {}",
            if amounts.executed { "ran its code" } else { "did not complete its code" }
        )),
    };
    Ok((verdict, amounts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{HashUpdate, TrComputePhaseVm};

    const LOCK_BIT: u16 = 1 << 3;
    const OLD: [u8; 32] = [0xa1; 32];
    const NEW: [u8; 32] = [0xa2; 32];
    const STATE_BEFORE: [u8; 32] = [0xb1; 32];
    const STATE_AFTER: [u8; 32] = [0xb2; 32];

    /// The wallet transaction of a control request: whether the wallet carried the
    /// operation out after it had committed its counters.
    fn transaction(exit_code: i32) -> Transaction {
        let compute = TrComputePhaseVm { success: true, exit_code, ..Default::default() };
        let description = TransactionDescrOrdinary {
            compute_ph: TrComputePhase::Vm(compute),
            ..Default::default()
        };
        let mut transaction = Transaction::default();
        transaction.write_description(&TransactionDescr::Ordinary(description)).unwrap();
        transaction
            .write_state_update(&HashUpdate::with_hashes(STATE_BEFORE.into(), STATE_AFTER.into()))
            .unwrap();
        transaction
    }

    fn before() -> ProvenBefore {
        ProvenBefore { state_hash: hex::encode(STATE_BEFORE), seqno: 9, retired: 0 }
    }

    fn claim(control: &Control) -> ControlClaim<'_> {
        ControlClaim {
            control,
            lock_bit: LOCK_BIT,
            authority_before: OLD,
            authority_after: match control {
                Control::Pause | Control::Migrate(_) => NEW,
                Control::Lock => OLD,
            },
            epoch: 4,
        }
    }

    /// The wallet right after the operation did what it says.
    fn after(control: &Control) -> ProvenAfter {
        ProvenAfter {
            state_hash: STATE_AFTER,
            authority: claim(control).authority_after,
            retired: match control {
                Control::Lock => LOCK_BIT,
                Control::Pause | Control::Migrate(_) => 0,
            },
            epoch: 5,
            primary_nonce: 0,
            rescue_nonce: 0,
            seqno: match control {
                Control::Pause => 10,
                Control::Lock => 9,
                Control::Migrate(_) => 0,
            },
        }
    }

    fn controls() -> [Control; 3] {
        [Control::Pause, Control::Lock, Control::Migrate(Cell::default())]
    }

    fn judge(control: &Control, before: Option<&ProvenBefore>, after: &ProvenAfter) -> Verdict {
        control_verdict(&claim(control), before, &transaction(0), after).unwrap()
    }

    #[track_caller]
    fn assert_unknown(verdict: Verdict, reason: &str) {
        let Verdict::Unknown(detail) = verdict else { panic!("{verdict:?}") };
        assert!(detail.contains(reason), "{detail}");
    }

    #[test]
    fn a_control_operation_is_confirmed_by_every_field_of_the_state_after_it() {
        for control in controls() {
            let verdict = judge(&control, Some(&before()), &after(&control));
            assert!(matches!(verdict, Verdict::Confirmed(_)), "{control:?}: {verdict:?}");

            // Each field alone keeps it from being confirmed. The next epoch with both
            // nonces at zero is also what a refused operation leaves behind.
            let wrong: [(&str, fn(&mut ProvenAfter)); 5] = [
                ("the authority", |state| state.authority = [0xee; 32]),
                ("the disabled algorithms", |state| state.retired ^= 1 << 5),
                ("the nonces", |state| state.primary_nonce = 1),
                ("the nonces", |state| state.rescue_nonce = 1),
                ("the message counter", |state| state.seqno += 1),
            ];
            for (name, change) in wrong {
                let mut state = after(&control);
                change(&mut state);
                assert_unknown(judge(&control, Some(&before()), &state), name);
            }
            // A lock that did not set its bit, and one that set it: only the second counts.
            if control == Control::Lock {
                let state = ProvenAfter { retired: 0, ..after(&control) };
                assert_unknown(judge(&control, Some(&before()), &state), "disabled algorithms");
            }
            // The state of a later epoch belongs to a later change.
            let state = ProvenAfter { epoch: 6, ..after(&control) };
            assert_unknown(judge(&control, Some(&before()), &state), "changed again");
            // Without the state from before, the disabled algorithms cannot be compared.
            assert_unknown(judge(&control, None, &after(&control)), "did not read");
            let state = ProvenAfter { epoch: 4, ..after(&control) };
            let old = control_verdict(&claim(&control), Some(&before()), &transaction(0), &state);
            assert!(old.is_err(), "{control:?}: a state from before the request");
        }
    }

    #[test]
    fn later_transactions_move_the_counters_and_nothing_else() {
        for control in controls() {
            let later = ProvenAfter {
                state_hash: [0xb3; 32],
                primary_nonce: 2,
                rescue_nonce: 1,
                seqno: 77,
                ..after(&control)
            };
            let Verdict::Confirmed(detail) = judge(&control, Some(&before()), &later) else {
                panic!("{control:?}")
            };
            assert!(detail.contains("later transactions moved the counters"), "{detail}");
            let other = ProvenAfter { authority: [0xee; 32], ..later };
            assert_unknown(judge(&control, Some(&before()), &other), "the authority");
        }
        // Transactions between the proven state and the request: the counter of a pause
        // or a lock cannot be compared, that of a migration is zero all the same.
        let earlier = ProvenBefore { state_hash: hex::encode([0xb0; 32]), ..before() };
        for control in controls() {
            let moved = ProvenAfter { seqno: 30, ..after(&control) };
            let verdict = judge(&control, Some(&earlier), &moved);
            match control {
                Control::Migrate(_) => assert_unknown(verdict, "the message counter"),
                Control::Pause | Control::Lock => {
                    let Verdict::Confirmed(detail) = verdict else { panic!("{control:?}") };
                    assert!(detail.contains("was not compared"), "{detail}");
                }
            }
        }
    }

    #[test]
    fn a_refused_operation_is_a_failure_although_the_epoch_moved() {
        for control in controls() {
            // The wallet keeps its authority, moves to the next epoch and resets its nonces.
            let kept = ProvenAfter { authority: OLD, retired: 0, seqno: 9, ..after(&control) };
            let verdict =
                control_verdict(&claim(&control), Some(&before()), &transaction(1813), &kept)
                    .unwrap();
            let Verdict::Failed(detail) = verdict else { panic!("{control:?}: {verdict:?}") };
            assert!(detail.contains("exit code 1813") && detail.contains("epoch"), "{detail}");
        }
        // The alternative normal exit code is an execution too.
        let control = Control::Pause;
        let verdict =
            control_verdict(&claim(&control), Some(&before()), &transaction(1), &after(&control));
        assert!(matches!(verdict, Ok(Verdict::Confirmed(_))), "{verdict:?}");
    }

    #[test]
    fn a_wallet_that_was_there_before_is_not_confirmed() {
        for control in [Control::Pause, Control::Migrate(Cell::default())] {
            let same = ControlClaim { authority_before: NEW, ..claim(&control) };
            let verdict =
                control_verdict(&same, Some(&before()), &transaction(0), &after(&control)).unwrap();
            assert!(matches!(verdict, Verdict::Already(_)), "{control:?}: {verdict:?}");
        }
        let locked = ProvenBefore { retired: LOCK_BIT, ..before() };
        let verdict = judge(&Control::Lock, Some(&locked), &after(&Control::Lock));
        assert!(matches!(verdict, Verdict::Already(_)), "{verdict:?}");
    }

    mod credit {
        use super::super::*;
        use crate::owner_orders::{OwnerWallet, RecipientBirth};
        use crate::wallet_self_pay::{Birth, Profile};
        use chain_block::{
            AccStatusChange, CurrencyCollection, Serializable, TrBouncePhase, TrCreditPhase,
            TrStoragePhase,
        };

        fn birth(profile: Profile, fill: u8) -> Birth {
            Birth {
                profile,
                global_id: 42,
                namespace: [0x42; 32],
                wallet_id: 7,
                primary_key: vec![fill; profile.primary_key_bytes()],
                rescue_key: [fill; 32],
            }
        }

        fn order(profile: Profile) -> BuiltOrder {
            let ours = OwnerWallet::new(birth(Profile::MlDsa87, 1), vec![]).unwrap();
            let recipient = RecipientBirth::of(&birth(profile, 2));
            let order = OwnerOrder::TransferToIdentity { recipient, amount_nanotos: 1_000 };
            ours.build("one", &order).unwrap()
        }

        /// The recipient's transaction for the order's message.
        fn arrival(
            built: &BuiltOrder,
            credit: u64,
            storage: u64,
            end: AccountStatus,
        ) -> (Cell, Transaction) {
            let sent = built.payment.serialize().unwrap();
            let description = TransactionDescrOrdinary {
                credit_first: true,
                credit_ph: Some(TrCreditPhase::new(CurrencyCollection::with_coins(credit))),
                storage_ph: Some(TrStoragePhase::with_params(
                    storage.into(),
                    None,
                    AccStatusChange::Unchanged,
                )),
                ..Default::default()
            };
            let mut transaction = Transaction::with_address_and_status(
                built.destination.address().clone(),
                AccountStatus::AccStateNonexist,
            );
            transaction.set_in_msg_cell(sent.clone());
            transaction.set_end_status(end);
            transaction.write_description(&TransactionDescr::Ordinary(description)).unwrap();
            (sent, transaction)
        }

        #[test]
        fn a_credit_settles_the_payment_without_any_execution() {
            for profile in [Profile::MlDsa87, Profile::MlDsa65] {
                let built = order(profile);
                for (end, status) in [
                    (AccountStatus::AccStateUninit, "uninit"),
                    (AccountStatus::AccStateActive, "active"),
                ] {
                    let (sent, transaction) = arrival(&built, 1_000, 40, end);
                    let (verdict, amounts) = credit_only_step(&built, &sent, &transaction).unwrap();
                    assert!(matches!(verdict, Verdict::Confirmed(_)), "{verdict:?}");
                    assert_eq!(
                        amounts,
                        CreditOnly {
                            requested: 1_000,
                            sent: 1_000,
                            credited: 1_000,
                            storage_charged: 40,
                            executed: false,
                            status,
                        }
                    );
                }
                // Less was credited than sent: still paid, with both numbers.
                let (sent, transaction) = arrival(&built, 600, 0, AccountStatus::AccStateUninit);
                let (verdict, amounts) = credit_only_step(&built, &sent, &transaction).unwrap();
                assert!(matches!(verdict, Verdict::Confirmed(_)), "{verdict:?}");
                assert_eq!((amounts.sent, amounts.credited), (1_000, 600));
            }
        }

        #[test]
        fn no_credit_or_a_lost_account_is_a_failed_payment() {
            let built = order(Profile::MlDsa87);
            for (credit, end, status, reason) in [
                (0, AccountStatus::AccStateUninit, "uninit", "nothing was credited"),
                (0, AccountStatus::AccStateActive, "active", "nothing was credited"),
                (1_000, AccountStatus::AccStateFrozen, "frozen", "is frozen"),
                (1_000, AccountStatus::AccStateNonexist, "nonexist", "was deleted"),
            ] {
                let (sent, transaction) = arrival(&built, credit, 7, end);
                let (verdict, amounts) = credit_only_step(&built, &sent, &transaction).unwrap();
                let Verdict::Failed(detail) = verdict else { panic!("{verdict:?}") };
                assert!(detail.contains(reason), "{detail}");
                assert!(detail.contains("does not come back"), "{detail}");
                // The figures are given for a failed payment as well.
                assert_eq!((amounts.credited, amounts.status), (u128::from(credit), status));
                assert_eq!((amounts.sent, amounts.storage_charged), (1_000, 7));
            }
        }

        #[test]
        fn only_the_transaction_of_this_very_message_at_this_recipient_counts() {
            let built = order(Profile::MlDsa87);
            let (sent, transaction) = arrival(&built, 1_000, 0, AccountStatus::AccStateUninit);
            credit_only_step(&built, &sent, &transaction).unwrap();
            // A payment of another amount to the same wallet is another message.
            let ours = OwnerWallet::new(birth(Profile::MlDsa87, 1), vec![]).unwrap();
            let OwnerOrder::TransferToIdentity { recipient, .. } = built.order.clone() else {
                panic!("the order pays an identity")
            };
            let other = OwnerOrder::TransferToIdentity { recipient, amount_nanotos: 1_001 };
            let foreign = ours.build("one", &other).unwrap().payment.serialize().unwrap();
            let error = credit_only_step(&built, &foreign, &transaction).unwrap_err();
            assert!(error.to_string().contains("did not take in the message"), "{error}");
            // A transaction of another account.
            let elsewhere = order(Profile::MlDsa65);
            let (_, mut theirs) = arrival(&elsewhere, 1_000, 0, AccountStatus::AccStateUninit);
            theirs.set_in_msg_cell(sent.clone());
            let error = credit_only_step(&built, &sent, &theirs).unwrap_err();
            assert!(error.to_string().contains("another account"), "{error}");
            // A transaction without an inbound message.
            let mut empty = Transaction::with_address_and_status(
                built.destination.address().clone(),
                AccountStatus::AccStateUninit,
            );
            let description = TransactionDescrOrdinary::default();
            empty.write_description(&TransactionDescr::Ordinary(description)).unwrap();
            assert!(credit_only_step(&built, &sent, &empty).is_err());
            // A bounce phase does not belong to a payment that is not bounceable.
            let (sent, mut odd) = arrival(&built, 1_000, 0, AccountStatus::AccStateUninit);
            let mut description = ordinary(&odd).unwrap();
            description.bounce = Some(TrBouncePhase::Negfunds);
            odd.write_description(&TransactionDescr::Ordinary(description)).unwrap();
            assert!(credit_only_step(&built, &sent, &odd).is_err());
            // No other order is settled this way, and this one in no other way.
            let typed = OwnerOrder::Transfer {
                recipient: built.destination.to_string(),
                amount_nanotos: 1_000,
            };
            let typed = ours.build("one", &typed).unwrap();
            assert!(credit_only_step(&typed, &sent, &transaction).is_err());
            let account = Account::default();
            assert!(target_step(&built, ours.address(), &transaction, &account).is_err());
            assert!(credited_amounts(&built, &transaction).is_err());
        }
    }
}
