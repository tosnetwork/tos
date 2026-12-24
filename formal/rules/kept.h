// Printed by formal/lean from Transfer/Kept.lean; do not edit.
#pragma once

namespace kept_rules {

using u128 = __uint128_t;

// What is written of an account. 0: nothing, 1: no state, 2: the hash of its state, 3: its state.
inline u128 kept(u128 ended, u128 empty, u128 own) {
  return (ended < u128{2} ? (empty == u128{0} ? u128{1} : u128{0}) : (ended == u128{2} ? (own == u128{0} ? u128{2} : u128{1}) : u128{3}));
}

// What the transaction tells of it, by the same numbers.
inline u128 told(u128 version, u128 ended, u128 empty, u128 own) {
  return (version < u128{13} ? (ended == u128{2} ? u128{2} : (ended < u128{2} ? (empty == u128{0} ? u128{1} : u128{0}) : (ended == u128{2} ? (own == u128{0} ? u128{2} : u128{1}) : u128{3}))) : (ended < u128{2} ? (empty == u128{0} ? u128{1} : u128{0}) : (ended == u128{2} ? (own == u128{0} ? u128{2} : u128{1}) : u128{3})));
}

}  // namespace kept_rules
