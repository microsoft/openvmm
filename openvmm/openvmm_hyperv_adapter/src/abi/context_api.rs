// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! **External C ABI entry points.** These functions fill the context and
//! worker-creation entries of the
//! [`OpenVmmHyperVApiV1`](super::OpenVmmHyperVApiV1) table that
//! [`OpenVmmHyperVGetApi`](super::OpenVmmHyperVGetApi) returns. The host calls
//! them through that table's function pointers, as declared in
//! `include/openvmm_hyperv_abi.h`. They are not exported by name.
//!
//! Every `extern "system"` function here is a trust boundary and must:
//! - keep its signature in sync with the header;
//! - treat every pointer and value from the host as untrusted, and check it
//!   before use;
//! - never unwind into the host: wrap its body in [`ffi::try_hr`];
//! - return an `HRESULT` and leave the work to [`AdapterContext`] and [`create`].

use super::OpenVmmHyperVContext;
use super::OpenVmmHyperVCreateParams;
use super::OpenVmmHyperVHostParams;
use super::OpenVmmHyperVWorker;
use super::create;
use super::ffi;
use super::strings::read_provider_name;
use crate::context::AdapterContext;
use crate::error::ErrorChain;
use crate::magic;
use crate::magic::HandleKind;
use crate::runtime::CloseError;
use crate::trace::HostProvider;
use crate::win32;
use guid::Guid;
use std::os::windows::io::IntoRawHandle as _;
use std::ptr;
use std::sync::Arc;
use windows_sys::Win32::Foundation::ERROR_BUSY;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::RPC_E_WRONG_THREAD;
use windows_sys::core::HRESULT;

/// Implements [`OpenVmmHyperVApiV1::create_context`](super::OpenVmmHyperVApiV1::create_context).
///
/// # Safety
///
/// `host_params` must be null or point to a properly aligned, readable
/// [`OpenVmmHyperVHostParams`] whose `trace_provider_name` is null or points
/// to a NUL-terminated string. `handle` must be null or writable.
pub(super) unsafe extern "system" fn create_context(
    host_params: *const OpenVmmHyperVHostParams,
    handle: *mut *mut OpenVmmHyperVContext,
) -> HRESULT {
    ffi::try_hr(None, || {
        if handle.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `handle` is non-null and the caller guarantees that it is
        // writable.
        unsafe { handle.write(ptr::null_mut()) };
        if host_params.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: The caller guarantees that `host_params` is aligned and
        // readable.
        let host = match unsafe { read_host_params(host_params) } {
            Ok(host) => host,
            Err(hr) => return hr,
        };
        // SAFETY: As above.
        unsafe { handle.write(AdapterContext::new(&host).into_handle()) };
        win32::HR_OK
    })
}

/// Implements [`OpenVmmHyperVApiV1::close_context`](super::OpenVmmHyperVApiV1::close_context).
///
/// Writes null to `*wait_handle` unless it returns `E_PENDING`, in which case
/// the host owns the handle written there.
///
/// # Safety
///
/// `handle` must be null or a live context returned by `create_context` that
/// no other thread passes to an adapter function during this call.
/// `wait_handle` must be null or writable.
pub(super) unsafe extern "system" fn close_context(
    handle: *mut OpenVmmHyperVContext,
    wait_handle: *mut HANDLE,
) -> HRESULT {
    ffi::try_hr(None, || {
        if wait_handle.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `wait_handle` is non-null and the caller guarantees that it
        // is writable.
        unsafe { wait_handle.write(ptr::null_mut()) };
        // SAFETY: Guaranteed by the caller.
        let Some(context) = (unsafe { AdapterContext::clone_from_handle(handle) }) else {
            return win32::HR_POINTER;
        };
        match context.join_stopped() {
            Ok(()) => {}
            Err(CloseError::OnRuntimeThread) => return RPC_E_WRONG_THREAD,
            Err(CloseError::WorkersAlive) => return win32::hr_from_win32(ERROR_BUSY),
            Err(CloseError::Pending(thread)) => {
                // SAFETY: As above. The host takes ownership of the handle.
                unsafe { wait_handle.write(thread.into_raw_handle() as HANDLE) };
                return win32::HR_PENDING;
            }
            Err(err @ CloseError::Duplicate(_)) => {
                context
                    .etw
                    .error(format_args!("closeContext failed: {}", ErrorChain(&err)));
                return win32::hr_from_error(&err);
            }
        }
        drop(context);
        // SAFETY: Guaranteed by the caller, and the clone above is gone.
        match unsafe { AdapterContext::take_handle(handle) } {
            Some(context) => {
                drop(context);
                win32::HR_OK
            }
            // Something other than the host, such as a trace, still holds a
            // reference.
            None => win32::hr_from_win32(ERROR_BUSY),
        }
    })
}

/// Implements [`OpenVmmHyperVApiV1::create_worker`](super::OpenVmmHyperVApiV1::create_worker).
///
/// # Safety
///
/// `handle` must be null or a live context returned by `create_context`.
/// `params` must point to a valid [`OpenVmmHyperVCreateParams`] whose non-null
/// string pointers are NUL-terminated UTF-16, and `worker` must be writable.
pub(super) unsafe extern "system" fn create_worker(
    handle: *mut OpenVmmHyperVContext,
    params: *const OpenVmmHyperVCreateParams,
    worker: *mut *mut OpenVmmHyperVWorker,
) -> HRESULT {
    // Outside `try_hr` so that panics below are traced to the context's
    // provider. Neither call panics.
    // SAFETY: Guaranteed by the caller.
    let Some(context) = (unsafe { AdapterContext::clone_from_handle(handle) }) else {
        if !worker.is_null() {
            // SAFETY: `worker` is non-null and the caller guarantees that it
            // is writable.
            unsafe { worker.write(ptr::null_mut()) };
        }
        return win32::HR_POINTER;
    };
    let trace = context.trace();
    ffi::try_hr(Some(&trace), || {
        // SAFETY: Guaranteed by the caller.
        match unsafe { create::try_create_worker(&context, params, worker) } {
            Ok(()) => win32::HR_OK,
            Err(err) => err.trace(&trace),
        }
    })
}

/// Conversions between an [`AdapterContext`] and the [`OpenVmmHyperVContext`] handle
/// that the host holds. The handle is the host's `Arc` reference, converted
/// with `Arc::into_raw`.
impl AdapterContext {
    /// Converts the host's reference into its handle. The host owns it until
    /// `close_context` succeeds.
    fn into_handle(self: Arc<Self>) -> *mut OpenVmmHyperVContext {
        Arc::into_raw(self).cast_mut().cast()
    }

    /// Returns a new reference to the context behind a handle, or `None` if
    /// the handle is null. Fails fast if the handle's magic does not identify
    /// a live context.
    ///
    /// # Safety
    ///
    /// `handle` must be null or a live context returned by `create_context`.
    unsafe fn clone_from_handle(handle: *mut OpenVmmHyperVContext) -> Option<Arc<Self>> {
        if handle.is_null() {
            return None;
        }
        let context = handle.cast_const().cast::<Self>();
        // SAFETY: Guaranteed by the caller.
        unsafe { magic::check(context.cast(), HandleKind::Context) };
        // SAFETY: The pointer came from `Arc::into_raw`, and the host's
        // reference keeps it alive for this call. The new reference is owned
        // by the result.
        unsafe {
            Arc::increment_strong_count(context);
            Some(Arc::from_raw(context))
        }
    }

    /// Takes back the host's reference and invalidates the handle, if that
    /// reference is the last one. Otherwise leaves the handle live and returns
    /// `None`.
    ///
    /// # Safety
    ///
    /// `handle` must be a live context returned by `create_context` that no
    /// other thread uses.
    unsafe fn take_handle(handle: *mut OpenVmmHyperVContext) -> Option<Self> {
        // SAFETY: The pointer came from `Arc::into_raw` in `into_handle`, and
        // the caller transfers the host's reference.
        let context = unsafe { Arc::from_raw(handle.cast_const().cast::<Self>()) };
        // `try_unwrap` frees the allocation that the handle points to when it
        // moves the context out, so the magic must die first.
        context.magic.kill();
        match Arc::try_unwrap(context) {
            Ok(context) => Some(context),
            Err(context) => {
                context.magic.revive(HandleKind::Context);
                // Give the host's reference back.
                let _ = context.into_handle();
                None
            }
        }
    }
}

/// Reads and validates [`OpenVmmHyperVHostParams`]. Returns `HR_INVALIDARG`
/// without tracing the reason, since no provider exists yet.
///
/// # Safety
///
/// `params` must be aligned, and its `struct_size` field must be readable. If
/// `struct_size` is correct, the whole structure must be readable, and
/// `trace_provider_name` must be null or point to a NUL-terminated string.
unsafe fn read_host_params(
    params: *const OpenVmmHyperVHostParams,
) -> Result<HostProvider, HRESULT> {
    // SAFETY: The caller guarantees that `struct_size` is aligned and
    // readable.
    let struct_size = unsafe { (&raw const (*params).struct_size).read() };
    if struct_size != size_of::<OpenVmmHyperVHostParams>() as u32 {
        return Err(win32::HR_INVALIDARG);
    }
    // SAFETY: The size check passed, so the caller guarantees that the whole
    // structure is readable.
    let params = unsafe { &*params };
    if params.reserved != 0 || params.trace_provider_id == Guid::ZERO {
        return Err(win32::HR_INVALIDARG);
    }
    // SAFETY: The caller guarantees that `trace_provider_name` is null or
    // points to a NUL-terminated string.
    let name = unsafe { read_provider_name(params.trace_provider_name) }
        .map_err(|_| win32::HR_INVALIDARG)?;
    Ok(HostProvider {
        id: params.trace_provider_id,
        name,
        keyword: params.trace_keyword,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::test_host_provider;
    use test_with_tracing::test;

    // Test: Close a context while something other than the host still holds
    // a reference to it, then again once that reference is gone.
    // Expected: The first close reports `ERROR_BUSY` with no wait handle and
    // leaves the handle valid for later calls; the second close succeeds.
    #[test]
    fn close_context_with_extra_reference_leaves_handle_valid() {
        let handle = AdapterContext::new(&test_host_provider()).into_handle();
        let mut wait: HANDLE = ptr::dangling_mut();
        // SAFETY: `handle` is live and used only by this thread, and `wait`
        // is writable.
        unsafe {
            let extra = AdapterContext::clone_from_handle(handle).expect("context");
            assert_eq!(
                close_context(handle, &mut wait),
                win32::hr_from_win32(ERROR_BUSY)
            );
            assert!(wait.is_null());
            // Fails fast unless the failed close revived the handle.
            drop(AdapterContext::clone_from_handle(handle).expect("context"));
            drop(extra);
            assert_eq!(close_context(handle, &mut wait), win32::HR_OK);
        }
    }
}
