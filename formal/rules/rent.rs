// Printed by formal/lean of the reference repository from Transfer/Rent.lean; do not edit.

/// The seconds from start to stop in which a price held, from since till the next one.
pub fn in_force(start: u128, stop: u128, since: u128, till: u128) -> u128 {
    (if (if start < since { since } else { start }) < (if stop < till { stop } else { till }) { ((if stop < till { stop } else { till }) - (if start < since { since } else { start })) } else { 0 })
}

/// What a price comes to in some seconds, in parts of 65536.
pub fn rent_for(bit: u128, cell: u128, cells: u128, bits: u128, seconds: u128) -> u128 {
    (((bit * bits) + (cell * cells)) * seconds)
}

/// The rent for all prices, rounded once.
pub fn round_up(total: u128) -> u128 {
    ((total + 65535) / 65536)
}
