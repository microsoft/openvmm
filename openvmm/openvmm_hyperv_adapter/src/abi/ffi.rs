// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Panic containment at the C ABI boundary. A panic must not unwind into the
//! host, so each entry point runs its body inside one of these, as does the
//! adapter code that delivers results and events to host callbacks. A panic
//! or exception in a host callback itself cannot be caught; it aborts the
//! process.

use crate::runtime;
use crate::trace::VmTrace;
use crate::win32;
use std::panic::AssertUnwindSafe;
use windows_sys::core::HRESULT;

/// Runs `f` and returns its result, or `None` if it panics. The panic goes to
/// `trace`; a call without a context has no provider to report it to.
pub(super) fn catch_panic<R>(trace: Option<&VmTrace>, f: impl FnOnce() -> R) -> Option<R> {
    // After a panic, callers only report an error. The adapter's locks guard
    // short updates that leave state consistent even if a panic interrupts
    // them (`parking_lot` locks do not poison).
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => Some(result),
        Err(payload) => {
            if let Some(trace) = trace {
                trace.error(format_args!(
                    "internal adapter panic: {}",
                    runtime::panic_payload_to_string(&*payload)
                ));
            }
            None
        }
    }
}

/// Runs `f` and returns `E_UNEXPECTED` if it panics.
pub(super) fn try_hr(trace: Option<&VmTrace>, f: impl FnOnce() -> HRESULT) -> HRESULT {
    catch_panic(trace, f).unwrap_or(win32::HR_UNEXPECTED)
}

/// Runs `f`, which returns nothing to the host, and traces a panic.
pub(super) fn try_void(trace: &VmTrace, f: impl FnOnce()) {
    catch_panic(Some(trace), f);
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: A panic inside the FFI boundary.
    // Expected: `try_hr` returns `E_UNEXPECTED` instead of unwinding into the
    // caller.
    #[test]
    fn try_hr_catches_panics_and_returns_e_unexpected() {
        let hr = try_hr(None, || panic!("boom across ffi"));
        assert_eq!(hr, win32::HR_UNEXPECTED);
    }
}
