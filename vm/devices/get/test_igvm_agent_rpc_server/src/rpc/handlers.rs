// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::rpc::igvm_agent;
use guid::Guid;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::slice;
use widestring::U16CStr;
use widestring::U16Str;
use windows_sys::Win32::Foundation::E_FAIL;
use windows_sys::Win32::Foundation::E_INVALIDARG;
use windows_sys::Win32::Foundation::E_OUTOFMEMORY;
use windows_sys::Win32::Foundation::E_POINTER;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::System::Rpc::RPC_S_SERVER_UNAVAILABLE;
use windows_sys::Win32::System::Rpc::RPC_STATUS;
use windows_sys::Win32::System::Rpc::RpcRaiseException;
use windows_sys::core::HRESULT;

/// Allocator shim invoked by the generated MIDL stubs.
// SAFETY: No other symbol in the final binary defines `MIDL_user_allocate`,
// and the signature matches the MIDL-generated declaration.
#[unsafe(no_mangle)]
pub extern "C" fn MIDL_user_allocate(size: usize) -> *mut c_void {
    use windows_sys::Win32::System::Com::CoTaskMemAlloc;
    // SAFETY: CoTaskMemAlloc has no preconditions; it returns null on failure,
    // which the MIDL stubs handle.
    unsafe { CoTaskMemAlloc(size) }
}

/// Deallocator shim invoked by the generated MIDL stubs.
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by [`MIDL_user_allocate`] that has
/// not already been freed.
// SAFETY: No other symbol in the final binary defines `MIDL_user_free`, and
// the signature matches the MIDL-generated declaration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn MIDL_user_free(ptr: *mut c_void) {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    if !ptr.is_null() {
        // SAFETY: The caller guarantees `ptr` came from `MIDL_user_allocate`
        // (i.e. `CoTaskMemAlloc`) and has not been freed.
        unsafe {
            CoTaskMemFree(ptr);
        }
    }
}

// Constants from IDL
const GSP_MAX_CLEAR_SIZE: usize = 64;
const GSP_MAX_CIPHER_SIZE: usize = 512;
const GSP_MAX_COUNT: usize = 2;
/// IDL `StatusFlagStateRefreshRequest` — request a TPM state refresh.
/// Maps to `GspExtendedStatusFlags::state_refresh_request` (bit 0).
const STATUS_FLAG_STATE_REFRESH_REQUEST: u32 = 0x1;

/// GSP clear text buffer (matches IDL GspClear)
#[repr(C)]
pub struct GspClear {
    pub length: u32,
    pub buffer: [u8; GSP_MAX_CLEAR_SIZE],
}

/// GSP encrypted buffer (matches IDL GspCipher)
#[repr(C)]
pub struct GspCipher {
    pub length: u32,
    pub buffer: [u8; GSP_MAX_CIPHER_SIZE],
}

/// VM GSP request payload descriptor provided by the RPC caller (matches IDL GspRequestInfo).
#[repr(C)]
pub struct GspRequestInfo {
    pub new_gsp: GspClear,
    pub encrypted_gsp: [GspCipher; GSP_MAX_COUNT],
    pub supported_status_flags: u32,
}

/// VM GSP response buffer descriptor owned by the RPC caller (matches IDL GspResponseInfo).
#[repr(C)]
pub struct GspResponseInfo {
    pub encrypted_gsp: GspCipher,
    pub decrypted_gsp: [GspClear; GSP_MAX_COUNT],
    pub response_status_flags: u32,
}

// Compile-time size checks to ensure structures match IDL definitions
// GspClear: 4 (length) + 64 (buffer) = 68 bytes
const _: () = assert!(size_of::<GspClear>() == 68);
// GspCipher: 4 (length) + 512 (buffer) = 516 bytes
const _: () = assert!(size_of::<GspCipher>() == 516);
// GspRequestInfo: 68 (GspClear) + 1032 (2 x GspCipher) + 4 (flags) = 1104 bytes
const _: () = assert!(size_of::<GspRequestInfo>() == 1104);
// GspResponseInfo: 516 (GspCipher) + 136 (2 x GspClear) + 4 (flags) = 656 bytes
const _: () = assert!(size_of::<GspResponseInfo>() == 656);

/// Writes `value` to the `[out]` size parameter `ptr`.
///
/// # Safety
///
/// `ptr` must be null or valid and aligned for a `u32` write.
unsafe fn write_response_size(ptr: *mut u32, value: u32) -> Result<(), HRESULT> {
    if ptr.is_null() {
        Err(E_POINTER)
    } else {
        // SAFETY: The caller guarantees non-null `ptr` is valid for writes.
        unsafe { ptr.write(value) };
        Ok(())
    }
}

fn format_hresult(hr: HRESULT) -> String {
    format!("{:#010x}", hr as u32)
}

/// Reads a `[string]` UTF-16 parameter, truncating at 1023 code units.
///
/// # Safety
///
/// `ptr` must be null or point to a readable, NUL-terminated UTF-16 string.
unsafe fn read_utf16(ptr: *const u16) -> Option<String> {
    const MAX_LEN: usize = 1024;

    if ptr.is_null() {
        return None;
    }

    // Truncate if no null terminator is found within MAX_LEN.
    //
    // SAFETY: The caller guarantees `ptr` is NUL-terminated, so both reading up
    // to the first NUL (bounded by `MAX_LEN - 1`) and, when no NUL occurs
    // within that bound, reading exactly `MAX_LEN - 1` units stay in bounds.
    let s = unsafe {
        U16CStr::from_ptr_truncate(ptr, MAX_LEN - 1)
            .map(U16CStr::as_ustr)
            .unwrap_or_else(|_| U16Str::from_ptr(ptr, MAX_LEN - 1))
    };
    s.to_string().ok()
}

/// Entry point that services `RpcIGVmAttest` requests for the test agent.
///
/// # Safety
///
/// Must only be called by the MIDL-generated server stub, which guarantees the
/// pointer parameters satisfy the IDL: `vm_name` is a NUL-terminated string,
/// `report` is readable for `report_size` bytes, `response_written_size` is
/// writable, and `response` is writable for `response_buffer_size` bytes.
// SAFETY: No other symbol in the final binary is named `RpcIGVmAttest`, and
// the signature matches the MIDL-generated server prototype (the by-value
// `GUID`s use the same ABI as `Guid`, which is `repr(C)` with GUID's layout).
#[unsafe(export_name = "RpcIGVmAttest")]
pub unsafe extern "system" fn rpc_igvm_attest(
    _binding_handle: *mut c_void,
    vm_id: Guid,
    request_id: Guid,
    vm_name: *const u16,
    agent_data_size: u32,
    _agent_data: *const u8,
    report_size: u32,
    report: *const u8,
    response_buffer_size: u32,
    response_written_size: *mut u32,
    response: *mut u8,
) -> HRESULT {
    // SAFETY: The stub passes a NUL-terminated `[string]` (or null).
    let vm_name_str = unsafe { read_utf16(vm_name) };

    tracing::info!(
        vm_id = %vm_id,
        request_id = %request_id,
        vm_name = vm_name_str.as_deref().unwrap_or("<unknown>"),
        agent_data_size,
        report_size,
        response_buffer_size,
        "RpcIGVmAttest request received"
    );

    // SAFETY: The stub passes a writable `[out]` pointer (or null).
    if let Err(err) = unsafe { write_response_size(response_written_size, 0) } {
        tracing::error!(
            hresult = format_hresult(err),
            "failed to clear response size"
        );
        return err;
    }

    let report_slice = if report_size == 0 {
        &[][..]
    } else if report.is_null() {
        tracing::error!("report pointer is null while report_size > 0");
        return E_INVALIDARG;
    } else {
        // SAFETY: The stub guarantees the non-null `report` is readable for
        // `report_size` bytes (`size_is(ReportSize)`) for the duration of the
        // call, and nothing writes to it meanwhile.
        unsafe { slice::from_raw_parts(report, report_size as usize) }
    };

    tracing::debug!(
        payload_bytes = report_slice.len(),
        "invoking attest igvm_agent"
    );

    let vm_name_ref = vm_name_str.as_deref().unwrap_or("");
    let payload = match igvm_agent::process_igvm_attest(Some(vm_id), vm_name_ref, report_slice) {
        Ok(payload) => payload,
        Err(err) => {
            tracing::error!(?err, "igvm_agent::process_igvm_attest failed");
            return E_FAIL;
        }
    };

    let payload_len = match u32::try_from(payload.len()) {
        Ok(len) if len <= response_buffer_size => len,
        _ => {
            tracing::warn!(
                required = payload.len(),
                available = response_buffer_size,
                "response buffer too small for attest payload"
            );
            return E_OUTOFMEMORY;
        }
    };

    if payload_len > 0 {
        if response.is_null() {
            tracing::error!("response buffer pointer is null while payload_len > 0");
            return E_INVALIDARG;
        }
        // SAFETY: The stub guarantees the non-null `response` is writable for
        // `response_buffer_size` bytes (`size_is(ResponseBufferSize)`), which
        // is at least `payload.len()` as checked above, and it cannot overlap
        // the newly allocated `payload`.
        unsafe { ptr::copy_nonoverlapping(payload.as_ptr(), response, payload.len()) };
    }

    // SAFETY: As above.
    if let Err(err) = unsafe { write_response_size(response_written_size, payload_len) } {
        tracing::error!(hresult = format_hresult(err), "failed to set response size");
        return err;
    }

    tracing::info!(
        response_size = payload_len,
        "RpcIGVmAttest completed successfully"
    );

    S_OK
}

/// Entry point that services `RpcVmGspRequest` calls for the test agent.
///
/// By default this is disabled and raises `RPC_S_SERVER_UNAVAILABLE`, so the
/// host falls back to its own GSP handling (the original behavior).
///
/// When the VM's resolved test config is `IgvmAttestTestConfig::StateRefresh`,
/// the handler instead returns `S_OK` with `response_status_flags` carrying
/// `StatusFlagStateRefreshRequest`. OpenHCL propagates this into
/// `refresh_tpm_seeds`, regenerating the vTPM seeds (and the AK) on the next
/// boot.
///
/// NOTE: This is a test stub that acts as the GSP authority using an *identity
/// cipher*: the new cleartext seed is echoed back verbatim as the "encrypted"
/// blob, and each previously-stored "encrypted" blob is echoed back verbatim as
/// its "decrypted" seed. This is self-consistent across boots because this stub
/// is the sole producer and consumer of those blobs. Returning real, non-empty
/// GSP seed data is required: OpenHCL treats an empty `encrypted_gsp` as
/// "GSP-by-key unavailable" (`no_gsp_available = encrypted_gsp.length == 0`),
/// which would both drop the `state_refresh_request` flag from the GSP-by-key
/// response and prevent the VMGS from being unlocked across boots.
///
/// # Safety
///
/// Must only be called by the MIDL-generated server stub, which guarantees the
/// pointer parameters satisfy the IDL: `vm_name` is a NUL-terminated string,
/// `request_data` points to an initialized `GspRequestInfo`, and
/// `response_data` is writable for a `GspResponseInfo`.
///
/// The function uses the `system-unwind` ABI because it raises an SEH
/// exception that must unwind back into the RPC runtime.
// SAFETY: No other symbol in the final binary is named `RpcVmGspRequest`, and
// the signature matches the MIDL-generated server prototype (the by-value
// `GUID` uses the same ABI as `Guid`, which is `repr(C)` with GUID's layout).
#[unsafe(export_name = "RpcVmGspRequest")]
pub unsafe extern "system-unwind" fn rpc_vm_gsp_request(
    _binding_handle: *mut c_void,
    vm_id: Guid,
    vm_name: *const u16,
    request_data: *const GspRequestInfo,
    response_data: *mut GspResponseInfo,
) -> HRESULT {
    // SAFETY: The stub passes a NUL-terminated `[string]` (or null).
    let vm_name_str = unsafe { read_utf16(vm_name) };

    // SAFETY: The stub passes either null or a pointer to an initialized
    // `GspRequestInfo` (whose layout matches the IDL) that is not written
    // during the call.
    let request = unsafe { request_data.as_ref() };

    let (new_gsp_len, encrypted_gsp_count, supported_flags) = match request {
        Some(request) => (
            request.new_gsp.length,
            request
                .encrypted_gsp
                .iter()
                .filter(|gsp| gsp.length > 0)
                .count(),
            request.supported_status_flags,
        ),
        None => (0, 0, 0),
    };

    // Determine whether the resolved test config wants a state refresh.
    //
    // The GSP RPC's `VmName` is the VM's runtime GUID rather than the
    // descriptive Hyper-V name, so the config is looked up by `VmId` (recorded
    // by the IGVM attest path, which runs earlier in the same boot).
    let gsp_state_refresh = igvm_agent::gsp_state_refresh_requested(&vm_id);

    if !gsp_state_refresh {
        tracing::warn!(
            vm_id = %vm_id,
            vm_name = vm_name_str.as_deref().unwrap_or("<unknown>"),
            new_gsp_length = new_gsp_len,
            encrypted_gsp_count = encrypted_gsp_count,
            supported_status_flags = supported_flags,
            "RpcVmGspRequest called but support is disabled - raising RPC_S_SERVER_UNAVAILABLE"
        );

        // SAFETY: Raising an RPC exception from a manager routine is the
        // documented way to fail the call; the exception unwinds (running
        // destructors) through this `system-unwind` frame to the RPC runtime.
        unsafe { RpcRaiseException(RPC_S_SERVER_UNAVAILABLE) };

        // This line is never reached due to RpcRaiseException
        unreachable!();
    }

    let Some(request) = request else {
        tracing::error!("request_data pointer is null");
        return E_POINTER;
    };

    if response_data.is_null() {
        tracing::error!("response_data pointer is null");
        return E_POINTER;
    }

    let response = build_gsp_response(request);
    // SAFETY: The stub guarantees the non-null `response_data` is valid and
    // aligned for writing a `GspResponseInfo` (whose layout matches the IDL).
    // The write does not read the possibly-uninitialized previous contents.
    unsafe { response_data.write(response) };

    tracing::info!(
        vm_id = %vm_id,
        vm_name = vm_name_str.as_deref().unwrap_or("<unknown>"),
        new_gsp_length = new_gsp_len,
        encrypted_gsp_count = encrypted_gsp_count,
        supported_status_flags = supported_flags,
        "RpcVmGspRequest returning state_refresh_request per test config"
    );

    S_OK
}

/// Builds a self-consistent GSP-by-key response using an identity cipher so
/// that OpenHCL sees GSP-by-key as available, carries the state-refresh flag
/// through the GSP-by-key response, and can unlock the VMGS across boots.
///
/// A real IGVM agent encrypts the request's `new_gsp` seed and decrypts the
/// request's stored `encrypted_gsp` blobs. Here we use an identity transform
/// (ciphertext == cleartext), which round-trips correctly because this stub is
/// the only entity that produces and consumes these blobs.
fn build_gsp_response(request: &GspRequestInfo) -> GspResponseInfo {
    let mut response = GspResponseInfo {
        encrypted_gsp: GspCipher {
            length: 0,
            buffer: [0; GSP_MAX_CIPHER_SIZE],
        },
        decrypted_gsp: std::array::from_fn(|_| GspClear {
            length: 0,
            buffer: [0; GSP_MAX_CLEAR_SIZE],
        }),
        response_status_flags: STATUS_FLAG_STATE_REFRESH_REQUEST,
    };

    // "Encrypt" the new cleartext seed: echo it back verbatim as the
    // ciphertext blob that OpenHCL persists and replays next boot.
    let new_gsp_copy_len = (request.new_gsp.length as usize).min(GSP_MAX_CLEAR_SIZE);
    response.encrypted_gsp.length = new_gsp_copy_len as u32;
    response.encrypted_gsp.buffer[..new_gsp_copy_len]
        .copy_from_slice(&request.new_gsp.buffer[..new_gsp_copy_len]);

    // "Decrypt" each previously-stored ciphertext back into its cleartext seed
    // (identity transform).
    for (clear, cipher) in response
        .decrypted_gsp
        .iter_mut()
        .zip(request.encrypted_gsp.iter())
    {
        let len = (cipher.length as usize).min(GSP_MAX_CLEAR_SIZE);
        clear.length = len as u32;
        clear.buffer[..len].copy_from_slice(&cipher.buffer[..len]);
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn clear(data: &[u8]) -> GspClear {
        let mut buffer = [0; GSP_MAX_CLEAR_SIZE];
        buffer[..data.len()].copy_from_slice(data);
        GspClear {
            length: data.len() as u32,
            buffer,
        }
    }

    fn cipher(length: u32, fill: u8) -> GspCipher {
        GspCipher {
            length,
            buffer: [fill; GSP_MAX_CIPHER_SIZE],
        }
    }

    #[test]
    fn gsp_response_is_identity_cipher() {
        let request = GspRequestInfo {
            new_gsp: clear(b"new seed"),
            encrypted_gsp: [cipher(3, 0xaa), cipher(0, 0xbb)],
            supported_status_flags: 0,
        };
        let response = build_gsp_response(&request);

        assert_eq!(response.encrypted_gsp.length, 8);
        assert_eq!(&response.encrypted_gsp.buffer[..8], b"new seed");
        assert!(response.encrypted_gsp.buffer[8..].iter().all(|&b| b == 0));

        assert_eq!(response.decrypted_gsp[0].length, 3);
        assert_eq!(response.decrypted_gsp[0].buffer[..3], [0xaa; 3]);
        assert!(
            response.decrypted_gsp[0].buffer[3..]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(response.decrypted_gsp[1].length, 0);
        assert!(response.decrypted_gsp[1].buffer.iter().all(|&b| b == 0));

        assert_eq!(
            response.response_status_flags,
            STATUS_FLAG_STATE_REFRESH_REQUEST
        );
    }

    #[test]
    fn gsp_response_clamps_oversized_lengths() {
        let mut request = GspRequestInfo {
            new_gsp: clear(&[0x11; GSP_MAX_CLEAR_SIZE]),
            encrypted_gsp: [
                cipher(u32::MAX, 0x22),
                cipher(GSP_MAX_CIPHER_SIZE as u32, 0x33),
            ],
            supported_status_flags: 0,
        };
        // A length beyond the buffer must be clamped, not trusted.
        request.new_gsp.length = u32::MAX;
        let response = build_gsp_response(&request);

        assert_eq!(response.encrypted_gsp.length, GSP_MAX_CLEAR_SIZE as u32);
        assert_eq!(
            response.encrypted_gsp.buffer[..GSP_MAX_CLEAR_SIZE],
            [0x11; GSP_MAX_CLEAR_SIZE]
        );
        for (clear, fill) in response.decrypted_gsp.iter().zip([0x22, 0x33]) {
            assert_eq!(clear.length, GSP_MAX_CLEAR_SIZE as u32);
            assert_eq!(clear.buffer, [fill; GSP_MAX_CLEAR_SIZE]);
        }
    }
}
