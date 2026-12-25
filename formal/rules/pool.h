// Printed by formal/lean from Transfer/Pool.lean; do not edit.
#pragma once

namespace pool_rules {

using u128 = __uint128_t;

// 1: the value pays for the amount and the most that the gas can cost, 0: it does not.
inline u128 funded(u128 value, u128 amount, u128 most) {
  return (value < (amount + most) ? u128{0} : u128{1});
}

// 1: the tree has leaves for the new notes and for all that are held, 0: it has not.
inline u128 room(u128 used, u128 outputs, u128 held, u128 holds) {
  return (u128{4294967296} < (((used + outputs) + held) + holds) ? u128{0} : u128{1});
}

// 1: the balance has what is owed, the floor and the most that the gas can cost, 0: it has not.
inline u128 backed(u128 balance, u128 most, u128 owed, u128 floor) {
  return (balance < ((owed + floor) + most) ? u128{0} : u128{1});
}

// 1: so much is owed that the sum and its fee can be paid, and the fee pays for sending, 0: not.
inline u128 payable(u128 owed, u128 out, u128 fee, u128 forward) {
  return (fee < forward ? u128{0} : (owed < (out + fee) ? u128{0} : u128{1}));
}

// What is owed after a payment and its fee.
inline u128 paid(u128 owed, u128 out, u128 fee) {
  return ((owed - out) - fee);
}

// What the note of a payment that came back is worth; 0: there is none.
inline u128 note(u128 value, u128 most) {
  return (most < value ? (value - most) : u128{0});
}

// What two amounts come to.
inline u128 sum(u128 a, u128 b) {
  return (a + b);
}

}  // namespace pool_rules
