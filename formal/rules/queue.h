// Printed by formal/lean from Transfer/Queue.lean; do not edit.
#pragma once

namespace queue_rules {

using u128 = __uint128_t;

// 1: the address is in the shard, 0: it is not.
inline u128 has(u128 size, u128 shard, u128 address) {
  return ((address / size) == (shard / size) ? u128{1} : u128{0});
}

// 1: the first shard is the second or was split into it, 0: not.
inline u128 above(u128 size, u128 shard, u128 part_size, u128 part) {
  return (size < part_size ? u128{0} : ((part / size) == (shard / size) ? u128{1} : u128{0}));
}

// 1: the first place is the second or before it, 0: it is after it.
inline u128 up_to(u128 time, u128 hash, u128 to_time, u128 to_hash) {
  return (time < to_time ? u128{1} : (time == to_time ? (to_hash < hash ? u128{0} : u128{1}) : u128{0}));
}

// 1: a record counts the message as processed, 0: it does not.
inline u128 counts(u128 up_to, u128 has_next, u128 near, u128 has_now, u128 queued, u128 end) {
  // clang-format off
  return (up_to == u128{0} ? u128{0} : (has_next == u128{0} ? u128{0} : (queued < end ? u128{1} : (near == u128{0} ? u128{0} : has_now))));
  // clang-format on
}

// 1: the first record says all that the second one says, 0: it does not.
inline u128 covers(u128 above, u128 seqno, u128 other_seqno, u128 other_up_to) {
  return (above == u128{0} ? u128{0} : (seqno < other_seqno ? u128{0} : other_up_to));
}

}  // namespace queue_rules
