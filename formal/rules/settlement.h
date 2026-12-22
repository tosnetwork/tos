// Printed by formal/lean from Transfer/Printed.lean; do not edit.
#pragma once

namespace rules {

using u128 = __uint128_t;

// What each cell of a message that is not sent costs.
inline u128 look(u128 cell) {
  return ((cell / u128{65536}) / u128{4});
}

// What may be spent on reading.
inline u128 funds(u128 pay_fees, u128 balance, u128 value) {
  return (pay_fees == u128{0} ? (balance < value ? balance : value) : balance);
}

// The cells that the funds pay for, when a cell costs anything.
inline u128 share(u128 funds, u128 look) {
  return (funds / look);
}

// The cells that the funds allow to be read.
inline u128 allowed(u128 look, u128 limit, u128 funds, u128 share) {
  return (look == u128{0} ? limit : (funds < (limit * look) ? share : limit));
}

// What the cells that were read cost.
inline u128 fine(u128 look, u128 allowed, u128 cells) {
  return (look * (cells < allowed ? cells : allowed));
}

// The forwarding fee.
inline u128 forward(u128 lump, u128 bit, u128 cell, u128 cells, u128 bits) {
  return (lump + ((((bit * bits) + (cell * cells)) + u128{65535}) / u128{65536}));
}

// The part of the fee that the sending transaction collects.
inline u128 first(u128 first_frac, u128 fee) {
  return ((fee * first_frac) / u128{65536});
}

// What leaves the account.
inline u128 debit(u128 pay_fees, u128 value, u128 fee) {
  return (pay_fees == u128{0} ? value : (value + fee));
}

// 0: sent, 1: refused unread, 2: refused unpaid.
inline u128 verdict(u128 allowed, u128 cells, u128 balance, u128 debit, u128 fee) {
  return (allowed < cells ? u128{1} : (debit < fee ? u128{2} : (balance < debit ? u128{2} : u128{0})));
}

// What remains of the whole; no more than the whole is taken.
inline u128 left(u128 whole, u128 taken) {
  return (whole - taken);
}

// What two amounts come to.
inline u128 sum(u128 a, u128 b) {
  return (a + b);
}

// 1: one message is above what the funds or a limit allow, 0: it is not.
inline u128 too_big(u128 allowed, u128 cells, u128 bit_limit, u128 bits, u128 depth_limit, u128 depth) {
  return (allowed < cells ? u128{1} : (bit_limit < bits ? u128{1} : (depth_limit < depth ? u128{1} : u128{0})));
}

// 1: with this one, all messages are above a limit, 0: they are not.
inline u128 too_much(u128 cell_limit, u128 used_cells, u128 cells, u128 bit_limit, u128 used_bits, u128 bits) {
  return (cell_limit < (used_cells + cells) ? u128{1} : (bit_limit < (used_bits + bits) ? u128{1} : u128{0}));
}

// 0: sent, 1: refused and skipped, otherwise the result of the refusal.
inline u128 answer(u128 code, u128 ignore_errors) {
  return (code == u128{0} ? u128{0} : (ignore_errors == u128{0} ? code : u128{1}));
}

}  // namespace rules
