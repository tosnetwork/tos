// Printed by formal/lean from Transfer/Rent.lean; do not edit.
#pragma once

namespace rent_rules {

using u128 = __uint128_t;

// The later of two times.
inline u128 later(u128 a, u128 b) {
  return (a < b ? b : a);
}

// The earlier of two times.
inline u128 earlier(u128 a, u128 b) {
  return (a < b ? a : b);
}

// The seconds from start to stop, if there are any.
inline u128 between(u128 start, u128 stop) {
  return (start < stop ? (stop - start) : u128{0});
}

// What a price comes to in some seconds, in parts of 65536.
inline u128 rent_for(u128 bit, u128 cell, u128 cells, u128 bits, u128 seconds) {
  return (((bit * bits) + (cell * cells)) * seconds);
}

// The rent for all prices, rounded once.
inline u128 round_up(u128 total) {
  return ((total + u128{65535}) / u128{65536});
}

}  // namespace rent_rules
