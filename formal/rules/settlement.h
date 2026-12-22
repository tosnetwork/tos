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

}  // namespace rules
