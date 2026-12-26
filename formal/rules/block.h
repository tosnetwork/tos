// Printed by formal/lean from Transfer/Block.lean; do not edit.
#pragma once

namespace block_rules {

using u128 = __uint128_t;

// What a message that comes adds to the fees. Kinds: 0 outside, 1 here, 2 delivered, 3 passing.
inline u128 import_fee(u128 kind, u128 left, u128 charge) {
  return (kind == u128{0} ? u128{0} : (kind == u128{3} ? charge : left));
}

// What a message that comes adds to what came in.
inline u128 imported(u128 kind, u128 value, u128 left) {
  return (kind < u128{2} ? u128{0} : (value + left));
}

// What a message that goes to a queue adds to what went out.
inline u128 exported(u128 value, u128 left) {
  return (value + left);
}

// One side of the flow of a block.
inline u128 inside(u128 before, u128 imported, u128 fees_imported, u128 created, u128 minted, u128 recovered) {
  return (((((before + imported) + fees_imported) + created) + minted) + recovered);
}

// The other side.
inline u128 outside(u128 after, u128 exported, u128 collected, u128 burned) {
  return (((after + exported) + collected) + burned);
}

// The part of fees that is burned.
inline u128 burnt(u128 num, u128 denom, u128 fees) {
  return ((fees * num) / denom);
}

// The fees that a block collects.
inline u128 collected(u128 fees_imported, u128 created, u128 transactions, u128 imports, u128 burned) {
  return ((((fees_imported + created) + transactions) + imports) - burned);
}

}  // namespace block_rules
