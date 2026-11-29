// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Stack size for threads that execute contract code.
//!
//! A dictionary key may be up to 1023 bits long, and a contract can build the
//! deepest legal spine (a fork at every bit) within the basechain gas limit.
//! The dictionary instructions (`DICT*`, `PFXDICT*`, `DICT*GETNEXT`/`GETPREV`,
//! min/max and removal) walk it iteratively with an explicit stack, so their
//! thread-stack use does not depend on the depth: all of them on the deepest
//! spine fit a 256 KiB thread, debug builds included. When they recursed once
//! per key bit they needed up to 4.62 MiB in release and 16.7 MiB in debug
//! (PFXDICTSET), more than the 2 MiB default of Rust-spawned and tokio
//! threads, whose overflow aborts the process.
//!
//! Other recursion remains on the contract execution path, so the stack stays
//! at 32 MiB until it is measured or removed: dropping a cell tree recurses
//! once per level of cell depth (up to 1024 levels), and the VM and the
//! transaction executor have not been audited for other depth-proportional
//! recursion. The memory is reserved address space; only the pages actually
//! touched are committed.
pub const CONTRACT_EXECUTION_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Runs `f` on a scoped thread whose stack is [`CONTRACT_EXECUTION_STACK_BYTES`]
/// and returns its result. For callers that execute contract code on a thread
/// they do not control (for example a library entry point).
///
/// Returns an error, without running `f`, when the thread cannot be created
/// (including a `name` that contains a NUL byte), and an error when `f` panics.
pub fn run_with_execution_stack<T, F>(name: &str, f: F) -> chain_block::Result<T>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    if name.contains('\0') {
        chain_block::fail!("thread name {name:?} contains a NUL byte")
    }
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .stack_size(CONTRACT_EXECUTION_STACK_BYTES)
            .spawn_scoped(scope, f)
            .map_err(|err| chain_block::error!("cannot spawn {name} thread: {err}"))?;
        handle.join().map_err(|_| chain_block::error!("{name} thread panicked"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_the_closure_and_returns_its_value() {
        let value = run_with_execution_stack("execution-stack-test", || 7);
        assert_eq!(value.ok(), Some(7));
    }

    #[test]
    fn a_name_with_a_nul_byte_is_an_error_not_a_panic() {
        let mut ran = false;
        let result = run_with_execution_stack("review\0name", || ran = true);
        assert!(result.is_err());
        assert!(!ran);
    }

    #[test]
    fn a_panicking_closure_is_an_error() {
        let result =
            run_with_execution_stack("execution-stack-test", || -> u8 { panic!("closure panic") });
        assert!(result.is_err());
    }
}
