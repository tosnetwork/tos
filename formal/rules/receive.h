// Printed by formal/lean from Transfer/Receive.lean; do not edit.
#pragma once

namespace receive_rules {

using u128 = __uint128_t;

// The rent for a time, and what was owed before.
inline u128 due(u128 bit, u128 cell, u128 cells, u128 bits, u128 seconds, u128 owed) {
  return ((((((bit * bits) + (cell * cells)) * seconds) + u128{65535}) / u128{65536}) + owed);
}

// The fee for gas.
inline u128 gas_fee(u128 limit, u128 flat, u128 price, u128 used) {
  return (limit < used ? (flat + (((price * (used - limit)) + u128{65535}) / u128{65536})) : flat);
}

// The lesser of two amounts.
inline u128 lesser(u128 a, u128 b) {
  return (b < a ? b : a);
}

// 1: the rest of the value pays for a bounce, 0: it does not.
inline u128 returns(u128 remaining, u128 spent, u128 fee) {
  return (remaining < (spent + fee) ? u128{0} : u128{1});
}

// 1: a contract that owes this is frozen, 0: it is not.
inline u128 freezes(u128 owed, u128 limit) {
  return (limit < owed ? u128{1} : u128{0});
}

// 1: an account without a contract that runs is deleted, 0: it is not.
inline u128 deletes(u128 extras, u128 owed, u128 limit) {
  return (extras == u128{0} ? (limit < owed ? u128{1} : u128{0}) : u128{0});
}

// The forwarding fee.
inline u128 forward(u128 lump, u128 bit, u128 cell, u128 cells, u128 bits) {
  return (lump + ((((bit * bits) + (cell * cells)) + u128{65535}) / u128{65536}));
}

// The part of the fee that the sending transaction collects.
inline u128 first(u128 first_frac, u128 fee) {
  return ((fee * first_frac) / u128{65536});
}

// What remains of the whole; no more than the whole is taken.
inline u128 left(u128 whole, u128 taken) {
  return (whole - taken);
}

// What two amounts come to.
inline u128 sum(u128 a, u128 b) {
  return (a + b);
}

}  // namespace receive_rules
