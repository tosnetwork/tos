// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! What became of an owner's order, read from transactions and accounts that were
//! authenticated against the trusted anchor.
//!
//! The wallet marks every transfer "ignore errors", so its own successful transaction says
//! nothing about the order. Each order is judged at the account it was meant for. What
//! cannot be read stays unknown: an error of these functions is never a failed order.

use crate::owner_orders::{BuiltOrder, OwnerOrder, REGISTER_OPCODE, pool_state, registry_row, tos};
use anyhow::{Context, bail, ensure};
use chain_block::{
    Account, Cell, Deserializable, Message, MsgAddressInt, SliceData, TrBouncePhase,
    TrComputePhase, Transaction, TransactionDescr, TransactionDescrOrdinary,
};

/// The answer of the registry to an accepted registration.
const REGISTERED_OPCODE: u32 = REGISTER_OPCODE + 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Confirmed(String),
    Failed(String),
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
    /// The outcome lies one message further, at `account`.
    Follow {
        account: Box<MsgAddressInt>,
        message: Cell,
    },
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
            Ok(TargetStep::Follow { account: Box::new(wallet.clone()), message: cell })
        }
        OwnerOrder::Register { .. } => {
            if !finished {
                return Ok(TargetStep::Done(not_executed(&description)));
            }
            let inner = built.registration.as_ref().context("the order has no registration")?;
            let (message, cell) = only_message(transaction)?;
            let approved = Message::construct_from_cell(inner.message.clone())?;
            ensure!(
                same_content(&message, &approved)?,
                "the pool sent another message than the approved registration"
            );
            Ok(TargetStep::Follow { account: Box::new(inner.registry.clone()), message: cell })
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

/// Read the transaction at the end of an order that takes one message more: the payment
/// arriving at the wallet, or the registration at the registry.
pub fn follow_step(
    built: &BuiltOrder,
    pool_transaction: &Transaction,
    transaction: &Transaction,
    account: &Account,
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
        OwnerOrder::Register { .. } => {
            let inner = built.registration.as_ref().context("the order has no registration")?;
            if !complete(&description) {
                return Ok(Verdict::Failed(format!(
                    "the registry refused it: {}",
                    failure(&description)
                )));
            }
            ensure!(
                account.get_addr() == Some(&inner.registry),
                "the proven account is not the registry"
            );
            let row = registry_row(
                account.get_data().context("the registry has no data")?,
                &built.destination,
            )?;
            let expected: [u8; 32] = inner.operator.address().clone().get_next_u256()?;
            Ok(match row {
                Some(row) if row.operator == expected && row.address == inner.address => {
                    Verdict::Confirmed(format!(
                        "the registry names the operator {} for this pool",
                        inner.operator
                    ))
                }
                Some(_) | None => Verdict::Unknown(if answered(transaction)? {
                    "the registry accepted the order, but its row is another one now; it was \
                     changed again"
                        .to_owned()
                } else {
                    "the registry did not answer as it does to a registration".to_owned()
                }),
            })
        }
        OwnerOrder::DeployPool { .. }
        | OwnerOrder::Deposit { .. }
        | OwnerOrder::ChangeOperator { .. }
        | OwnerOrder::Transfer { .. } => bail!("this order ends at its first target"),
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

fn answered(transaction: &Transaction) -> anyhow::Result<bool> {
    for (message, _) in outgoing(transaction)? {
        let Some(mut body) = message.body().cloned() else { continue };
        if body.remaining_bits() >= 32 && body.get_next_u32()? == REGISTERED_OPCODE {
            return Ok(true);
        }
    }
    Ok(false)
}
