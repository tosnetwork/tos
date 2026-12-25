// Printed by formal/lean from Transfer/Encoding.lean; do not edit.
#pragma once

namespace encoding_rules {

using u128 = __uint128_t;

// How a label is written, 0: its length in ones, 1: its length as a number, 2: one bit and the length.
inline u128 label(u128 same, u128 len, u128 width) {
  return (same == u128{0}
              ? (width < len ? u128{1} : u128{0})
              : (u128{1} < len ? ((width + u128{1}) < (u128{2} * len) ? u128{2} : (width < len ? u128{1} : u128{0}))
                               : (width < len ? u128{1} : u128{0})));
}

// How many bytes hold a number of so many bits.
inline u128 bytes(u128 bits) {
  return ((bits + u128{7}) / u128{8});
}

// The first byte that a cell is hashed with.
inline u128 first(u128 cells, u128 special) {
  return (cells + (u128{8} * special));
}

// The second byte that a cell is hashed with.
inline u128 second(u128 bits) {
  return ((u128{2} * (bits / u128{8})) + ((u128{8} * (bits / u128{8})) == bits ? u128{0} : u128{1}));
}

}  // namespace encoding_rules
