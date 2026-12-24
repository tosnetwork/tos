// Printed by formal/lean from Transfer/Returned.lean; do not edit.
#pragma once

namespace returned_rules {

using u128 = __uint128_t;

// 1: the sender asks for the new form, 0: it does not.
inline u128 is_new(u128 flags) {
  return (flags - ((flags / u128{2}) * u128{2}));
}

// 1: the new form has the whole body, 0: it has the root of it.
inline u128 is_full(u128 flags) {
  return ((flags / u128{2}) - (((flags / u128{2}) / u128{2}) * u128{2}));
}

// The bits of a body with a mark and the start of the one that came.
inline u128 short_bits(u128 had) {
  return (u128{32} + (u128{256} < had ? u128{256} : had));
}

// The bits of a body of the new form.
inline u128 told_bits(u128 ran) {
  return (u128{73} + (ran == u128{0} ? u128{0} : u128{64}));
}

// 1: the body stays in the root of the message, 0: it gets a cell of its own.
inline u128 stays(u128 head_bits, u128 head_refs, u128 bits, u128 refs) {
  return (u128{1023} < ((head_bits + u128{1}) + bits) ? u128{0} : (u128{4} < (head_refs + refs) ? u128{0} : u128{1}));
}

}  // namespace returned_rules
