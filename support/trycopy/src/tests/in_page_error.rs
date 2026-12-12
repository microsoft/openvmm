// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::UNMAPPED;
use crate::MemoryError;
use crate::MemoryErrorKind;
use crate::initialize_try_copy;
use std::error::Error;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION;
use windows_sys::Win32::Foundation::EXCEPTION_IN_PAGE_ERROR;
use windows_sys::Win32::Foundation::STATUS_DEVICE_NOT_CONNECTED;
use windows_sys::Win32::System::Diagnostics::Debug::AddVectoredExceptionHandler;
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_CONTINUE_SEARCH;
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS;
use windows_sys::Win32::System::Diagnostics::Debug::RemoveVectoredExceptionHandler;

thread_local! {
    static INJECT_IN_PAGE_ERROR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

extern "system" fn inject_in_page_error(pointers: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows supplies a valid, writable exception record.
    let record = unsafe { &mut *(*pointers).ExceptionRecord };
    if INJECT_IN_PAGE_ERROR.get()
        && record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION
        && record.NumberParameters >= 2
        && record.ExceptionInformation[1] == UNMAPPED.addr()
    {
        // Exercise real recovery descriptors without requiring a failed disk.
        record.ExceptionCode = EXCEPTION_IN_PAGE_ERROR;
        record.NumberParameters = 3;
        record.ExceptionInformation[2] = STATUS_DEVICE_NOT_CONNECTED as usize;
    }
    EXCEPTION_CONTINUE_SEARCH
}

fn with_in_page_error(op: impl FnOnce() -> MemoryError) {
    initialize_try_copy();
    // SAFETY: the callback handles only this thread's test access and lives
    // until the handler is removed below.
    let handler = unsafe { AddVectoredExceptionHandler(1, Some(inject_in_page_error)) };
    assert!(!handler.is_null());
    struct Handler(*mut std::ffi::c_void);
    impl Drop for Handler {
        fn drop(&mut self) {
            INJECT_IN_PAGE_ERROR.set(false);
            // SAFETY: this is the handle returned by registration above.
            unsafe { RemoveVectoredExceptionHandler(self.0) };
        }
    }
    let _handler = Handler(handler);
    INJECT_IN_PAGE_ERROR.set(true);
    let error = op();
    assert_eq!(error.kind(), MemoryErrorKind::AccessViolation);
    assert_eq!(error.offset(), 0);
    assert_eq!(
        error.source().unwrap().to_string(),
        "in-page I/O error (NTSTATUS 0xc000009d)"
    );
}

#[test]
fn read_reports_in_page_io_error() {
    with_in_page_error(|| {
        // SAFETY: the low address is reserved by Windows and is inaccessible.
        unsafe { crate::try_read_volatile::<u8>(UNMAPPED) }.unwrap_err()
    });
}

#[test]
fn compare_exchange_reports_in_page_io_error() {
    with_in_page_error(|| {
        // SAFETY: the low address is reserved by Windows and is inaccessible.
        unsafe { crate::try_compare_exchange(UNMAPPED, 0u8, 0) }.unwrap_err()
    });
}
