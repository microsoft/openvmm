// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tripwire values for the objects behind host handles.
//!
//! The host holds raw pointers to an
//! [`AdapterContext`](crate::context::AdapterContext) (a context handle) and to
//! an `AbiWorker` (a worker handle). Each object starts with a [`HandleMagic`]
//! that names its type. The ABI entry points check it before they use the
//! object and fail fast on a mismatch. A host bug such as a handle of the wrong
//! type, a stray pointer, or an overwrite of the start of the object then
//! crashes at the call that used the bad handle.
//!
//! Freeing an object sets its magic to a dead value, so a later call with the
//! stale handle fails fast while the freed block still holds that value. This
//! is best effort: reading freed memory is itself undefined behavior, and the
//! heap may have reused the block. Only a handle table rejects every stale
//! handle.

// UNSAFETY: Reads the magic through a host-supplied pointer and raises a
// fail-fast exception.
#![expect(unsafe_code)]

use std::ffi::c_void;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use windows_sys::Win32::Foundation::STATUS_FAIL_FAST_EXCEPTION;
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD;
use windows_sys::Win32::System::Diagnostics::Debug::RaiseFailFastException;
use windows_sys::Win32::System::WindowsProgramming::FAIL_FAST_GENERATE_EXCEPTION_ADDRESS;

/// The type of object behind a host handle. The value is the object's magic.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum HandleKind {
    /// An [`AdapterContext`](crate::context::AdapterContext).
    Context = u64::from_le_bytes(*b"OVMMCTX\0"),
    /// An `AbiWorker`.
    Worker = u64::from_le_bytes(*b"OVMMWRKR"),
}

/// The magic of a freed object.
const DEAD_MAGIC: u64 = u64::from_le_bytes(*b"OVMMDEAD");

/// The first field of each object behind a host handle. The object must be
/// `#[repr(C)]` with this field first, so the magic is at offset 0 of the
/// handle.
#[repr(transparent)]
pub struct HandleMagic(AtomicU64);

impl HandleMagic {
    /// Returns the live magic for an object of type `kind`.
    pub const fn new(kind: HandleKind) -> Self {
        Self(AtomicU64::new(kind as u64))
    }

    /// Marks the object as freed. Call this just before its memory is
    /// released.
    ///
    /// The store must be atomic, for two reasons:
    /// - Only shared references reach the object here: the `&AbiWorker` from
    ///   the handle check, or the context's `Arc`. Writing a plain field
    ///   through them is undefined behavior. A check that races on another
    ///   thread, which is the kind of host bug this catches, would also be a
    ///   data race. `AtomicU64` makes the write and the racing read defined.
    /// - Nothing reads the memory between this store and the free, so a plain
    ///   store is a dead store that the optimizer may delete. The freed block
    ///   would then keep the live magic, and a call with the stale handle
    ///   would pass the check. The optimizer does not delete atomic stores.
    pub fn kill(&self) {
        self.0.store(DEAD_MAGIC, Ordering::Relaxed);
    }

    /// Restores the magic after [`kill`](Self::kill) when the object is not
    /// freed after all.
    pub fn revive(&self, kind: HandleKind) {
        self.0.store(kind as u64, Ordering::Relaxed);
    }
}

/// Fails fast unless `handle` is aligned and its magic is `kind`.
///
/// # Safety
///
/// `handle` must be non-null and must be a handle of type `kind` that the ABI
/// contract requires to be live. A host that breaks the contract makes this
/// read undefined behavior; the check exists to stop such a host at the bad
/// call.
pub unsafe fn check(handle: *const c_void, kind: HandleKind) {
    if !handle.cast::<HandleMagic>().is_aligned() {
        fail_fast(handle, kind, 0);
    }
    // SAFETY: Guaranteed by the caller. The object is `#[repr(C)]` with its
    // `HandleMagic` first.
    let found = unsafe { &*handle.cast::<HandleMagic>() }
        .0
        .load(Ordering::Relaxed);
    if found != kind as u64 {
        fail_fast(handle, kind, found);
    }
}

/// Terminates the process with a crash dump. It does not unwind, so the FFI
/// panic boundary cannot turn it into an HRESULT.
///
/// It writes no trace: the context's ETW provider lives in the object that
/// failed the check. The exception record holds the handle, the expected
/// magic, and the value found (0 for a misaligned handle).
#[cold]
#[inline(never)]
fn fail_fast(handle: *const c_void, kind: HandleKind, found: u64) -> ! {
    let mut information = [0; 15];
    information[0] = handle as usize;
    information[1] = kind as u64 as usize;
    information[2] = found as usize;
    let record = EXCEPTION_RECORD {
        ExceptionCode: STATUS_FAIL_FAST_EXCEPTION,
        ExceptionFlags: 0,
        ExceptionRecord: std::ptr::null_mut(),
        ExceptionAddress: std::ptr::null_mut(),
        NumberParameters: 3,
        ExceptionInformation: information,
    };
    // SAFETY: `record` is a valid exception record, and a null context
    // record is allowed.
    unsafe {
        RaiseFailFastException(
            &record,
            std::ptr::null(),
            FAIL_FAST_GENERATE_EXCEPTION_ADDRESS,
        );
    }
    // `RaiseFailFastException` does not return.
    std::process::abort()
}
