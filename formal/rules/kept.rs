// Printed by formal/lean of the reference repository from Transfer/Kept.lean; do not edit.

/// What is written of an account. 0: nothing, 1: no state, 2: the hash of its state, 3: its state.
pub fn kept(ended: u128, empty: u128, own: u128) -> u128 {
    (if ended < 2 { (if empty == 0 { 1 } else { 0 }) } else { (if ended == 2 { (if own == 0 { 2 } else { 1 }) } else { 3 }) })
}

/// What the transaction tells of it, by the same numbers.
pub fn told(version: u128, ended: u128, empty: u128, own: u128) -> u128 {
    (if version < 13 { (if ended == 2 { 2 } else { (if ended < 2 { (if empty == 0 { 1 } else { 0 }) } else { (if ended == 2 { (if own == 0 { 2 } else { 1 }) } else { 3 }) }) }) } else { (if ended < 2 { (if empty == 0 { 1 } else { 0 }) } else { (if ended == 2 { (if own == 0 { 2 } else { 1 }) } else { 3 }) }) })
}
