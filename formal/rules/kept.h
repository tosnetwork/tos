// Printed by formal/lean from Transfer/Kept.lean; do not edit.
#pragma once

namespace kept_rules {

using u128 = __uint128_t;

// What is written of an account. 0: nothing, 1: no state, 2: the hash of its state, 3: its state.
inline u128 kept(u128 ended, u128 empty, u128 own) {
  return (ended == u128{3} ? u128{3} : (ended == u128{2} ? (u128{2} - own) : (u128{1} - empty)));
}

// What the transaction tells of it, by the same numbers.
inline u128 told(u128 version, u128 ended, u128 written) {
  return (version < u128{13} ? (ended == u128{2} ? u128{2} : written) : written);
}

}  // namespace kept_rules
