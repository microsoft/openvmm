// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_hyperv_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `include/openvmm_hyperv_abi.h`.
//!
//! - `types`: the `#[repr(C)]` types that mirror the header.
//! - `context_api`: the context functions in [`OpenVmmHyperVApiV1`].
//! - `worker_api`: the functions in [`OpenVmmHyperVWorkerApiV1`].
//! - `create`, `abi_worker`, `callback`, `strings`: their implementation.
//! - `ffi`: panic containment shared by every entry point and callback.

// UNSAFETY: Exports `OpenVmmHyperVGetApi` and implements the `extern "system"`
// functions in its tables, which dereference caller-supplied C pointers after
// checking them.
#![expect(unsafe_code)]

mod abi_worker;
mod callback;
mod context_api;
mod create;
mod ffi;
mod strings;
mod types;
mod worker_api;

pub use types::*;

use crate::win32;
use std::ptr;
use windows_sys::core::HRESULT;

/// Primary DLL entry point returning the versioned [`OpenVmmHyperVApiV1`] table.
///
/// The host finds this export with `GetProcAddress` and calls it before any
/// other adapter function. The call has no side effects other than writing
/// `api`; the host then calls `create_context`.
///
/// # Errors
///
/// - `E_POINTER` if `api` is null.
/// - `E_NOINTERFACE` if `requested_abi_version` is not
///   [`OPENVMM_HYPERV_ABI_VERSION_1`].
/// - `E_INVALIDARG` if `struct_size` is smaller than the V1 table.
///
/// On failure, `api` is unchanged.
///
/// # Safety
///
/// `api` must point to properly aligned writable storage for an
/// [`OpenVmmHyperVApiV1`]. Its `struct_size` field must be initialized and
/// readable; the remaining fields may be uninitialized.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenVmmHyperVGetApi(
    requested_abi_version: u32,
    api: *mut OpenVmmHyperVApiV1,
) -> HRESULT {
    ffi::try_hr(None, || {
        if api.is_null() {
            return win32::HR_POINTER;
        }
        if requested_abi_version != OPENVMM_HYPERV_ABI_VERSION_1 {
            return win32::HR_NOINTERFACE;
        }
        // SAFETY: The caller guarantees that `api` is aligned and that its
        // `struct_size` field is initialized and readable.
        let struct_size = unsafe { (&raw const (*api).struct_size).read() };
        if struct_size < OpenVmmHyperVApiV1::V1.struct_size {
            return win32::HR_INVALIDARG;
        }
        // SAFETY: The caller guarantees writable storage for the full ABI
        // table, and the size check above confirms it is large enough.
        unsafe { api.write(OpenVmmHyperVApiV1::V1) };
        win32::HR_OK
    })
}

impl OpenVmmHyperVApiV1 {
    /// The V1 table.
    const V1: Self = Self {
        struct_size: size_of::<Self>() as u32,
        abi_version: OPENVMM_HYPERV_ABI_VERSION_1,
        create_context: context_api::create_context,
        close_context: context_api::close_context,
        create_worker: context_api::create_worker,
        worker: OpenVmmHyperVWorkerApiV1::V1,
    };
}

impl OpenVmmHyperVWorkerApiV1 {
    /// The V1 worker table.
    const V1: Self = Self {
        initialize: worker_api::initialize,
        destroy: worker_api::destroy,
        duplicate_process_handle: worker_api::duplicate_process_handle,
        duplicate_job_handle: worker_api::duplicate_job_handle,
        get_process_id: worker_api::get_process_id,
        start: worker_api::start,
        pause: worker_api::pause,
        resume: worker_api::resume,
        shutdown: worker_api::shutdown,
        guest_shutdown: worker_api::guest_shutdown,
        power_off: worker_api::power_off,
        cancel: worker_api::cancel,
        query_state: worker_api::query_state,
        reserved_detach: ptr::null(),
        reserved_attach: ptr::null(),
        reserved_modify: ptr::null(),
    };
}

#[cfg(test)]
mod tests;
