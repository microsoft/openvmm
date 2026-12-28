// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! **External C ABI entry points.** These functions fill the
//! [`OpenVmmHyperVWorkerApiV1`](super::OpenVmmHyperVWorkerApiV1) table that
//! [`OpenVmmHyperVGetApi`](super::OpenVmmHyperVGetApi) returns. The host calls
//! them through that table's function pointers, as declared in
//! `include/openvmm_hyperv_abi.h`. They are not exported by name.
//!
//! Every `extern "system"` function here is a trust boundary and must:
//! - keep its signature in sync with the header;
//! - treat every pointer and value from the host as untrusted, and check it
//!   before use;
//! - never unwind into the host: wrap its body in [`ffi::try_hr`], or use
//!   [`with_worker`] or [`submit_op`], which do;
//! - return an `HRESULT` and leave per-worker logic to [`AbiWorker`].

use super::OpenVmmHyperVGuestPowerOp;
use super::OpenVmmHyperVOnCompleteFn;
use super::OpenVmmHyperVOnStateFn;
use super::OpenVmmHyperVWorker;
use super::abi_worker::AbiWorker;
use super::callback::HostContext;
use super::ffi;
use crate::win32;
use crate::worker::HandleError;
use crate::worker::WorkerOp;
use std::ffi::c_void;
use std::ptr;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Defines the entry point for an operation without extra arguments.
macro_rules! simple_op {
    ($name:ident, $op:expr) => {
        #[doc = concat!("Implements [`OpenVmmHyperVWorkerApiV1::", stringify!($name), "`].")]
        ///
        /// # Safety
        ///
        /// Same contract as [`submit_op`].
        ///
        #[doc = concat!("[`OpenVmmHyperVWorkerApiV1::", stringify!($name), "`]: ")]
        #[doc = concat!("super::OpenVmmHyperVWorkerApiV1::", stringify!($name))]
        pub(super) unsafe extern "system" fn $name(
            worker: *mut OpenVmmHyperVWorker,
            on_complete: Option<OpenVmmHyperVOnCompleteFn>,
            context: *mut c_void,
            operation_id: *mut u64,
        ) -> HRESULT {
            // SAFETY: Guaranteed by the caller.
            unsafe { submit_op(worker, on_complete, context, operation_id, || Ok($op)) }
        }
    };
}

simple_op!(initialize, WorkerOp::Initialize);
simple_op!(start, WorkerOp::Start);
simple_op!(pause, WorkerOp::Pause);
simple_op!(resume, WorkerOp::Resume);
simple_op!(power_off, WorkerOp::PowerOff);

/// Implements [`OpenVmmHyperVWorkerApiV1::destroy`](super::OpenVmmHyperVWorkerApiV1::destroy).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker` that no
/// other thread uses.
pub(super) unsafe extern "system" fn destroy(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let Some(abi) = (unsafe { AbiWorker::from_handle(worker) }) else {
        return win32::HR_POINTER;
    };
    // Unlike `with_worker`, clone the trace first: the closure frees the
    // worker.
    let trace = abi.trace().clone();
    ffi::try_hr(Some(&trace), || {
        let Some(on_complete) = on_complete else {
            return win32::HR_POINTER;
        };
        // SAFETY: Guaranteed by the caller. `abi` is not used again.
        let abi = unsafe { AbiWorker::take_handle(worker) };
        abi.destroy(on_complete, HostContext::new(context));
        win32::HR_OK
    })
}

/// Implements [`OpenVmmHyperVWorkerApiV1::duplicate_process_handle`](super::OpenVmmHyperVWorkerApiV1::duplicate_process_handle).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`, and
/// `process_handle` must be null or writable.
pub(super) unsafe extern "system" fn duplicate_process_handle(
    worker: *const OpenVmmHyperVWorker,
    process_handle: *mut HANDLE,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    unsafe { clear_handle(process_handle) };
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(process_handle, || abi.duplicate_process_handle()) }
    })
}

/// Implements [`OpenVmmHyperVWorkerApiV1::duplicate_job_handle`](super::OpenVmmHyperVWorkerApiV1::duplicate_job_handle).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`, and
/// `job_handle` must be null or writable.
pub(super) unsafe extern "system" fn duplicate_job_handle(
    worker: *const OpenVmmHyperVWorker,
    job_handle: *mut HANDLE,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    unsafe { clear_handle(job_handle) };
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(job_handle, || abi.duplicate_job_handle()) }
    })
}

/// Implements [`OpenVmmHyperVWorkerApiV1::get_process_id`](super::OpenVmmHyperVWorkerApiV1::get_process_id).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`, and
/// `process_id` must be null or writable.
pub(super) unsafe extern "system" fn get_process_id(
    worker: *const OpenVmmHyperVWorker,
    process_id: *mut u32,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        if process_id.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `process_id` is non-null and writable.
        unsafe { process_id.write(abi.process_id()) };
        win32::HR_OK
    })
}

/// Implements [`OpenVmmHyperVWorkerApiV1::shutdown`](super::OpenVmmHyperVWorkerApiV1::shutdown).
///
/// # Safety
///
/// Same contract as [`submit_op`].
pub(super) unsafe extern "system" fn shutdown(
    worker: *mut OpenVmmHyperVWorker,
    force: u8,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    let op = || Ok(WorkerOp::Shutdown { force: force != 0 });
    // SAFETY: Guaranteed by the caller.
    unsafe { submit_op(worker, on_complete, context, operation_id, op) }
}

/// Implements [`OpenVmmHyperVWorkerApiV1::guest_shutdown`](super::OpenVmmHyperVWorkerApiV1::guest_shutdown).
///
/// # Safety
///
/// Same contract as [`submit_op`].
pub(super) unsafe extern "system" fn guest_shutdown(
    worker: *mut OpenVmmHyperVWorker,
    operation: u32,
    force: u8,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    let op = || {
        let operation =
            OpenVmmHyperVGuestPowerOp::try_from(operation).map_err(|_| win32::HR_INVALIDARG)?;
        Ok(WorkerOp::GuestShutdown {
            operation: operation.into(),
            force: force != 0,
        })
    };
    // SAFETY: Guaranteed by the caller.
    unsafe { submit_op(worker, on_complete, context, operation_id, op) }
}

/// Implements [`OpenVmmHyperVWorkerApiV1::cancel`](super::OpenVmmHyperVWorkerApiV1::cancel).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`.
pub(super) unsafe extern "system" fn cancel(
    worker: *mut OpenVmmHyperVWorker,
    operation_id: u64,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        abi.cancel(operation_id);
        win32::HR_OK
    })
}

/// Implements [`OpenVmmHyperVWorkerApiV1::query_state`](super::OpenVmmHyperVWorkerApiV1::query_state).
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`.
pub(super) unsafe extern "system" fn query_state(
    worker: *mut OpenVmmHyperVWorker,
    on_state: Option<OpenVmmHyperVOnStateFn>,
    context: *mut c_void,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        let Some(on_state) = on_state else {
            return win32::HR_POINTER;
        };
        abi.query_state(on_state, HostContext::new(context));
        win32::HR_OK
    })
}

/// Checks the arguments shared by every operation entry point, builds the
/// operation with `op`, and submits it. Arguments are checked in order:
/// `worker`, then `op`'s own arguments, then `on_complete` and
/// `operation_id`.
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `create_worker`, and
/// `operation_id` must be null or valid for writes, aligned, and not accessed
/// by anything else during the call.
unsafe fn submit_op(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
    op: impl FnOnce() -> Result<WorkerOp, HRESULT>,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { AbiWorker::from_handle(worker) };
    with_worker(abi, |abi| {
        let op = match op() {
            Ok(op) => op,
            Err(hr) => return hr,
        };
        let Some(on_complete) = on_complete else {
            return win32::HR_POINTER;
        };
        // SAFETY: Guaranteed by the caller.
        let Some(operation_id) = (unsafe { operation_id.as_mut() }) else {
            return win32::HR_POINTER;
        };
        abi.submit(op, on_complete, HostContext::new(context), operation_id);
        win32::HR_OK
    })
}

/// Runs `f` with the worker, or returns `E_POINTER` if the handle was null. A
/// panic in `f` returns `E_UNEXPECTED` and goes to the worker's trace.
fn with_worker(abi: Option<&AbiWorker>, f: impl FnOnce(&AbiWorker) -> HRESULT) -> HRESULT {
    let Some(abi) = abi else {
        return win32::HR_POINTER;
    };
    ffi::try_hr(Some(abi.trace()), || f(abi))
}

/// Sets `*out` to null when `out` is non-null, so that a failure before or
/// inside the duplication (a null worker or a panic) leaves it null.
///
/// # Safety
///
/// `out` must be null or writable.
unsafe fn clear_handle(out: *mut HANDLE) {
    if !out.is_null() {
        // SAFETY: `out` is non-null and writable.
        unsafe { out.write(ptr::null_mut()) };
    }
}

/// Writes the handle from `duplicate` to `out`. Checks `out` first, so a null
/// pointer duplicates nothing.
///
/// # Safety
///
/// `out` must be null or writable.
unsafe fn write_handle(
    out: *mut HANDLE,
    duplicate: impl FnOnce() -> Result<HANDLE, HandleError>,
) -> HRESULT {
    if out.is_null() {
        return win32::HR_POINTER;
    }
    let (handle, hr) = match duplicate() {
        Ok(handle) => (handle, win32::HR_OK),
        Err(err) => (ptr::null_mut(), err.hr()),
    };
    // SAFETY: `out` is non-null and writable.
    unsafe { out.write(handle) };
    hr
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: `write_handle` with a null output pointer.
    // Expected: It returns `E_POINTER` and does not duplicate a handle.
    #[test]
    fn write_handle_checks_output_before_duplicating() {
        // SAFETY: `write_handle` accepts a null output pointer.
        let hr = unsafe {
            write_handle(ptr::null_mut(), || {
                panic!("duplicated a handle for a null output pointer")
            })
        };
        assert_eq!(hr, win32::HR_POINTER);
    }

    // Test: Duplicate the process and job handles of a null worker.
    // Expected: Both calls return `E_POINTER` and set the output to null.
    #[test]
    fn duplicate_handles_of_null_worker_null_the_output() {
        type Duplicate =
            unsafe extern "system" fn(*const OpenVmmHyperVWorker, *mut HANDLE) -> HRESULT;
        for duplicate in [
            duplicate_process_handle as Duplicate,
            duplicate_job_handle as Duplicate,
        ] {
            let mut handle: HANDLE = ptr::dangling_mut();
            // SAFETY: A null worker is allowed and `handle` is writable.
            let hr = unsafe { duplicate(ptr::null(), &mut handle) };
            assert_eq!(hr, win32::HR_POINTER);
            assert!(handle.is_null());
        }
    }
}
