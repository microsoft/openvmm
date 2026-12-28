// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for the exported C ABI layout, validation, and callbacks.

use super::abi_worker::AbiWorker;
use super::callback::HostCallback;
use super::callback::HostContext;
use super::callback::c_event_forwarder;
use super::create::CreateError;
use super::*;
use crate::context::tests::test_context;
use crate::context::tests::test_trace;
use crate::error::ErrorChain;
use crate::hcs_schema::MAX_HCS_JSON_BYTES;
use crate::trace;
use crate::trace::HostProvider;
use crate::win32;
use crate::worker::test_support::MockServerHarness;
use guid::Guid;
use pal_async::task::Spawn as _;
use std::ffi::OsStr;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::mem::offset_of;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::ptr;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;
use std::time::Instant;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_BUSY;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::RPC_E_WRONG_THREAD;
use windows_sys::Win32::Foundation::STATUS_FAIL_FAST_EXCEPTION;
use windows_sys::core::HRESULT;

const HEADER_U32_SIZE_ALIGN: [usize; 2] = [4, 4];
const HEADER_HOST_PARAMS_SIZE_ALIGN: [usize; 2] = [40, 8];
const HEADER_HOST_PARAMS_OFFSETS: [usize; 5] = [0, 4, 20, 24, 32];
const HEADER_CREATE_PARAMS_SIZE_ALIGN: [usize; 2] = [80, 8];
const HEADER_CREATE_PARAMS_OFFSETS: [usize; 12] = [0, 8, 16, 24, 32, 40, 48, 52, 53, 56, 64, 72];
const HEADER_API_V1_SIZE_ALIGN: [usize; 2] = [160, 8];
const HEADER_API_V1_OFFSETS: [usize; 6] = [0, 4, 8, 16, 24, 32];
const HEADER_WORKER_API_V1_SIZE_ALIGN: [usize; 2] = [128, 8];
const HEADER_WORKER_API_V1_OFFSETS: [usize; 16] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120,
];
const HEADER_EVENT_SIZE_ALIGN: [usize; 2] = [24, 8];
const HEADER_EVENT_OFFSETS: [usize; 6] = [0, 4, 8, 16, 20, 21];
const VALID_HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"ComputeTopology":{"Memory":{"SizeInMB":1024},"Processor":{"Count":2}}}}"#;
const INVALID_HCS_JSON: &[u8] = b"{not valid json";
const INVALID_PIPE_HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"Devices":{"ComPorts":{"0":{"NamedPipe":"C:\\Windows\\win.ini"}}}}}"#;
const OVERSIZED_JSON_BYTES: u32 = MAX_HCS_JSON_BYTES as u32 + 1;
const ERR_PARAMS_NULL: &str = "params must not be null";
const ERR_RESERVED_BYTES: &str = "params.reserved bytes must be zero";
const ERR_PIPE_MODE: &str = "params.com1PipeMode must be";
const ERR_JSON_NULL: &str = "params.vmConfigJson must not be null";
const ERR_JSON_EMPTY: &str = "vmConfigJson must not be empty";
const ERR_JSON_TOO_LARGE: &str = "exceeds maximum allowed";
const ERR_JSON_PARSE: &str = "failed to parse HCS ComputeSystem JSON";
const ERR_VM_ID: &str = "vmId must be a GUID without braces";
const ERR_INVALID_PIPE: &str = "invalid COM1 pipe path (ComPorts['0'].NamedPipe)";
const ERR_STRUCT_SIZE: &str = "params.structSize does not match";
const ERR_DUPLICATE_TOKEN: &str = "failed to duplicate params.workerProcessToken";
const TOO_SMALL_API_SIZE: u32 = 4;
const UNSUPPORTED_ABI_VERSION: u32 = 99;
const UNWRITTEN_ABI_VERSION: u32 = 0xDEAD_BEEF;
const TEST_VM_ID: &str = "921FBD7E-0437-4136-A386-B25AC2F562FF";
const TEST_OPENVMM_PATH: &str = r"C:\test\openvmm.exe";
const TEST_FIRMWARE_PATH: &str = r"C:\test\MSVM.fd";
const TEST_LOG_DIRECTORY: &str = r"C:\test\logs";
const INVALID_VM_ID: &str = r"..\escape";
const AUTO_PIPE_MODE: u8 = 0;
const INVALID_PIPE_MODE: u8 = 3;
const EXTRA_STRUCT_SIZE_BYTES: u32 = 8;
const TABLE_TAIL_BYTE: u8 = 0xA5;
const CANCEL_TEST_PROCESS_ID: u32 = 4545;
const GUEST_HALT_TEST_PROCESS_ID: u32 = 4646;
const RESERVED_BYTE_COUNT: usize = 3;
const NO_FORCE: u8 = 0;
const FORCE: u8 = 1;
const POWER_OFF_REPEAT_COUNT: usize = 2;
const SEQUENCE_PAIR_SIZE: usize = 2;
const PANIC_TEST_MESSAGE: &str = "boom across ffi";
const PANIC_TEST_PROCESS_ID: u32 = 4747;
const HOST_CALLBACK_ID: u64 = 44;
const PANIC_SEQUENCE: u64 = 99;
fn wide(s: &str) -> Vec<u16> {
    win32::encode_wide_nul(OsStr::new(s))
}

struct HostParamsFixture {
    provider: HostProvider,
    name: Vec<u8>,
}

impl HostParamsFixture {
    fn new() -> Self {
        let provider = trace::test_host_provider();
        let name = [provider.name.as_bytes(), b"\0"].concat();
        Self { provider, name }
    }

    fn params(&self) -> OpenVmmHyperVHostParams {
        OpenVmmHyperVHostParams {
            struct_size: size_of::<OpenVmmHyperVHostParams>() as u32,
            trace_provider_id: self.provider.id,
            reserved: 0,
            trace_provider_name: self.name.as_ptr().cast(),
            trace_keyword: self.provider.keyword,
        }
    }
}

/// Calls `create_context` and checks that it returns a context only when it
/// succeeds.
///
/// # Safety
///
/// `host_params` must meet the preconditions of `create_context`.
unsafe fn create_context(
    host_params: *const OpenVmmHyperVHostParams,
) -> Result<*mut OpenVmmHyperVContext, HRESULT> {
    let mut context = NonNull::dangling().as_ptr();
    // SAFETY: The caller guarantees `host_params`, and `context` is writable.
    let hr = unsafe { context_api::create_context(host_params, &mut context) };
    if hr == win32::HR_OK {
        assert!(!context.is_null());
        Ok(context)
    } else {
        assert!(context.is_null());
        Err(hr)
    }
}

struct CreateParamsFixture {
    vm_id: Vec<u16>,
    openvmm_path: Vec<u16>,
    firmware_path: Vec<u16>,
    log_directory: Vec<u16>,
    json: Vec<u8>,
}

impl CreateParamsFixture {
    fn new() -> Self {
        Self {
            vm_id: wide(TEST_VM_ID),
            openvmm_path: wide(TEST_OPENVMM_PATH),
            firmware_path: wide(TEST_FIRMWARE_PATH),
            log_directory: wide(TEST_LOG_DIRECTORY),
            json: VALID_HCS_JSON.to_vec(),
        }
    }

    fn params(&self) -> OpenVmmHyperVCreateParams {
        OpenVmmHyperVCreateParams {
            struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32,
            vm_id: self.vm_id.as_ptr(),
            openvmm_path: self.openvmm_path.as_ptr(),
            firmware_path: self.firmware_path.as_ptr(),
            log_directory: self.log_directory.as_ptr(),
            vm_config_json: self.json.as_ptr(),
            vm_config_json_bytes: self.json.len() as u32,
            com1_pipe_mode: AUTO_PIPE_MODE,
            reserved: [0; RESERVED_BYTE_COUNT],
            worker_process_token: ptr::null_mut(),
            on_event: None,
            on_event_context: ptr::null_mut(),
        }
    }
}

/// Calls `create::try_create_worker` and returns its error.
fn create_worker_error(params: *const OpenVmmHyperVCreateParams) -> CreateError {
    let mut worker = ptr::null_mut();
    // SAFETY: The caller passes null or a fixture that owns all parameter
    // strings and JSON bytes, and `worker` is writable.
    let result = unsafe { create::try_create_worker(&test_context(), params, &mut worker) };
    assert!(worker.is_null());
    match result {
        Ok(()) => panic!("create_worker accepted invalid parameters"),
        Err(err) => err,
    }
}

fn assert_create_worker_rejected(params: &OpenVmmHyperVCreateParams, expected_error: &str) {
    let err = create_worker_error(params);

    let message = ErrorChain(&err.kind).to_string();
    assert_eq!(err.hr(), win32::HR_INVALIDARG);
    assert!(message.contains(expected_error), "{message}");
}

fn assert_enum_layout() {
    let vm_state = [
        size_of::<OpenVmmHyperVVmState>(),
        align_of::<OpenVmmHyperVVmState>(),
    ];
    let guest_power = [
        size_of::<OpenVmmHyperVGuestPowerOp>(),
        align_of::<OpenVmmHyperVGuestPowerOp>(),
    ];
    let serial_pipe_mode = [
        size_of::<OpenVmmHyperVSerialPipeMode>(),
        align_of::<OpenVmmHyperVSerialPipeMode>(),
    ];

    assert_eq!(vm_state, HEADER_U32_SIZE_ALIGN);
    assert_eq!(guest_power, HEADER_U32_SIZE_ALIGN);
    assert_eq!(serial_pipe_mode, HEADER_U32_SIZE_ALIGN);
}

#[cfg(target_pointer_width = "64")]
fn assert_host_params_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVHostParams>(),
        align_of::<OpenVmmHyperVHostParams>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVHostParams, struct_size),
        offset_of!(OpenVmmHyperVHostParams, trace_provider_id),
        offset_of!(OpenVmmHyperVHostParams, reserved),
        offset_of!(OpenVmmHyperVHostParams, trace_provider_name),
        offset_of!(OpenVmmHyperVHostParams, trace_keyword),
    ];

    assert_eq!(size_align, HEADER_HOST_PARAMS_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_HOST_PARAMS_OFFSETS);
}

#[cfg(target_pointer_width = "64")]
fn assert_create_params_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVCreateParams>(),
        align_of::<OpenVmmHyperVCreateParams>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVCreateParams, struct_size),
        offset_of!(OpenVmmHyperVCreateParams, vm_id),
        offset_of!(OpenVmmHyperVCreateParams, openvmm_path),
        offset_of!(OpenVmmHyperVCreateParams, firmware_path),
        offset_of!(OpenVmmHyperVCreateParams, log_directory),
        offset_of!(OpenVmmHyperVCreateParams, vm_config_json),
        offset_of!(OpenVmmHyperVCreateParams, vm_config_json_bytes),
        offset_of!(OpenVmmHyperVCreateParams, com1_pipe_mode),
        offset_of!(OpenVmmHyperVCreateParams, reserved),
        offset_of!(OpenVmmHyperVCreateParams, worker_process_token),
        offset_of!(OpenVmmHyperVCreateParams, on_event),
        offset_of!(OpenVmmHyperVCreateParams, on_event_context),
    ];

    assert_eq!(size_align, HEADER_CREATE_PARAMS_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_CREATE_PARAMS_OFFSETS);
}

#[cfg(target_pointer_width = "64")]
fn assert_api_v1_size_align() {
    let size_align = [
        size_of::<OpenVmmHyperVApiV1>(),
        align_of::<OpenVmmHyperVApiV1>(),
    ];
    assert_eq!(size_align, HEADER_API_V1_SIZE_ALIGN);
    let worker_size_align = [
        size_of::<OpenVmmHyperVWorkerApiV1>(),
        align_of::<OpenVmmHyperVWorkerApiV1>(),
    ];
    assert_eq!(worker_size_align, HEADER_WORKER_API_V1_SIZE_ALIGN);
}

#[cfg(target_pointer_width = "64")]
fn assert_api_v1_offsets() {
    let offsets = [
        offset_of!(OpenVmmHyperVApiV1, struct_size),
        offset_of!(OpenVmmHyperVApiV1, abi_version),
        offset_of!(OpenVmmHyperVApiV1, create_context),
        offset_of!(OpenVmmHyperVApiV1, close_context),
        offset_of!(OpenVmmHyperVApiV1, create_worker),
        offset_of!(OpenVmmHyperVApiV1, worker),
    ];
    let worker_offsets = [
        offset_of!(OpenVmmHyperVWorkerApiV1, initialize),
        offset_of!(OpenVmmHyperVWorkerApiV1, destroy),
        offset_of!(OpenVmmHyperVWorkerApiV1, duplicate_process_handle),
        offset_of!(OpenVmmHyperVWorkerApiV1, duplicate_job_handle),
        offset_of!(OpenVmmHyperVWorkerApiV1, get_process_id),
        offset_of!(OpenVmmHyperVWorkerApiV1, start),
        offset_of!(OpenVmmHyperVWorkerApiV1, pause),
        offset_of!(OpenVmmHyperVWorkerApiV1, resume),
        offset_of!(OpenVmmHyperVWorkerApiV1, shutdown),
        offset_of!(OpenVmmHyperVWorkerApiV1, guest_shutdown),
        offset_of!(OpenVmmHyperVWorkerApiV1, power_off),
        offset_of!(OpenVmmHyperVWorkerApiV1, cancel),
        offset_of!(OpenVmmHyperVWorkerApiV1, query_state),
        offset_of!(OpenVmmHyperVWorkerApiV1, reserved_detach),
        offset_of!(OpenVmmHyperVWorkerApiV1, reserved_attach),
        offset_of!(OpenVmmHyperVWorkerApiV1, reserved_modify),
    ];

    assert_eq!(offsets, HEADER_API_V1_OFFSETS);
    assert_eq!(worker_offsets, HEADER_WORKER_API_V1_OFFSETS);
}

fn assert_event_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVEvent>(),
        align_of::<OpenVmmHyperVEvent>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVEvent, struct_size),
        offset_of!(OpenVmmHyperVEvent, kind),
        offset_of!(OpenVmmHyperVEvent, sequence),
        offset_of!(OpenVmmHyperVEvent, exit_code),
        offset_of!(OpenVmmHyperVEvent, has_exit_code),
        offset_of!(OpenVmmHyperVEvent, reserved),
    ];

    assert_eq!(size_align, HEADER_EVENT_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_EVENT_OFFSETS);
}

// Test: Rust ABI structs match the layout required by the C header.
// Expected: Sizes, alignments, and field offsets match the ABI contract.
#[test]
fn abi_layout_matches_c_header_contract() {
    assert_enum_layout();
    assert_host_params_layout();
    assert_create_params_layout();
    assert_api_v1_size_align();
    assert_api_v1_offsets();
    assert_event_layout();
}

// Test: API lookup validates pointers, ABI versions, and caller-provided size.
// Expected: Invalid inputs are rejected; a valid table is fully initialized.
#[test]
fn get_api_validates_version_and_struct_size() {
    let mut api = MaybeUninit::<OpenVmmHyperVApiV1>::uninit();
    // SAFETY: Passing null explicitly to verify E_POINTER validation.
    let hr = unsafe { OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, ptr::null_mut()) };
    assert_eq!(hr, win32::HR_POINTER);

    // SAFETY: The API reads this initialized field, and the final call writes
    // the complete table before `assume_init`.
    unsafe {
        ptr::addr_of_mut!((*api.as_mut_ptr()).struct_size).write(TOO_SMALL_API_SIZE);
        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, api.as_mut_ptr()),
            win32::HR_INVALIDARG
        );

        ptr::addr_of_mut!((*api.as_mut_ptr()).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32);
        ptr::addr_of_mut!((*api.as_mut_ptr()).abi_version).write(UNWRITTEN_ABI_VERSION);
        assert_eq!(
            OpenVmmHyperVGetApi(UNSUPPORTED_ABI_VERSION, api.as_mut_ptr()),
            win32::HR_NOINTERFACE
        );
        assert_eq!(
            ptr::addr_of!((*api.as_ptr()).abi_version).read(),
            UNWRITTEN_ABI_VERSION
        );

        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, api.as_mut_ptr()),
            win32::HR_OK
        );
        let initialized = api.assume_init();
        assert_eq!(initialized.abi_version, OPENVMM_HYPERV_ABI_VERSION_1);
        assert!(initialized.worker.reserved_detach.is_null());
        assert!(initialized.worker.reserved_attach.is_null());
        assert!(initialized.worker.reserved_modify.is_null());
        assert_eq!(
            initialized.struct_size,
            size_of::<OpenVmmHyperVApiV1>() as u32
        );
    }
}

// Test: A host built for the signature that also took host parameters calls
// `OpenVmmHyperVGetApi`. The host parameters arrive as the table.
// Expected: The size check reports `HR_INVALIDARG`, and the host parameters
// are unchanged.
#[test]
fn get_api_rejects_host_params_passed_as_table() {
    let host = HostParamsFixture::new();
    let mut params = host.params();
    // SAFETY: `params` is aligned for a table, and the call reads only its
    // `struct_size` field before it fails.
    let hr = unsafe {
        OpenVmmHyperVGetApi(
            OPENVMM_HYPERV_ABI_VERSION_1,
            ptr::from_mut(&mut params).cast(),
        )
    };
    assert_eq!(hr, win32::HR_INVALIDARG);
    let fields = |p: &OpenVmmHyperVHostParams| {
        (
            p.struct_size,
            p.trace_provider_id,
            p.reserved,
            p.trace_provider_name,
            p.trace_keyword,
        )
    };
    assert_eq!(fields(&params), fields(&host.params()));
}

// Test: API lookup with a caller table that is larger than the V1 table.
// Expected: The call fills the V1 table, sets `struct_size` to the V1 size,
// and does not write past the V1 table.
#[test]
fn get_api_fills_v1_into_larger_table() {
    #[repr(C)]
    struct LargerTable {
        api: MaybeUninit<OpenVmmHyperVApiV1>,
        tail: [u8; EXTRA_STRUCT_SIZE_BYTES as usize],
    }

    let mut table = LargerTable {
        api: MaybeUninit::uninit(),
        tail: [TABLE_TAIL_BYTE; EXTRA_STRUCT_SIZE_BYTES as usize],
    };
    let api = table.api.as_mut_ptr();
    // SAFETY: `api` points to writable storage larger than the V1 table, and
    // its `struct_size` field is initialized before the call. The fields read
    // back are initialized by the successful call.
    unsafe {
        ptr::addr_of_mut!((*api).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32 + EXTRA_STRUCT_SIZE_BYTES);
        ptr::addr_of_mut!((*api).abi_version).write(UNWRITTEN_ABI_VERSION);
        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, api),
            win32::HR_OK
        );
        assert_eq!(
            ptr::addr_of!((*api).struct_size).read(),
            size_of::<OpenVmmHyperVApiV1>() as u32
        );
        assert_eq!(
            ptr::addr_of!((*api).abi_version).read(),
            OPENVMM_HYPERV_ABI_VERSION_1
        );
    }
    assert_eq!(
        table.tail,
        [TABLE_TAIL_BYTE; EXTRA_STRUCT_SIZE_BYTES as usize]
    );
}

// Test: Context functions called with null pointers.
// Expected: Each call reports `HR_POINTER`, and `create_context` and
// `close_context` clear a valid output pointer. A close rejected for a null
// wait-handle pointer leaves the context valid.
#[test]
fn context_functions_reject_null_pointers() {
    let host = HostParamsFixture::new();
    // SAFETY: Null pointers deliberately exercise FFI validation.
    unsafe {
        assert_eq!(
            context_api::create_context(&host.params(), ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(create_context(ptr::null()), Err(win32::HR_POINTER));
        let mut wait: HANDLE = ptr::dangling_mut();
        assert_eq!(
            context_api::close_context(ptr::null_mut(), &mut wait),
            win32::HR_POINTER
        );
        assert!(wait.is_null());
        let context = create_context(&host.params()).expect("context");
        assert_eq!(
            context_api::close_context(context, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(close(context).0, win32::HR_OK);
    }
}

// Test: Creating a context with invalid host parameters.
// Expected: Each call reports `HR_INVALIDARG` and returns no context.
#[test]
fn create_context_rejects_invalid_host_params() {
    let host = HostParamsFixture::new();
    let mut too_long = vec![b'a'; trace::MAX_PROVIDER_NAME_BYTES + 1];
    too_long.push(0);
    let bad_names: [&[u8]; 3] = [b"\0", b"\xff\0", &too_long];
    let mut cases = vec![
        OpenVmmHyperVHostParams {
            struct_size: size_of::<OpenVmmHyperVHostParams>() as u32 + EXTRA_STRUCT_SIZE_BYTES,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            reserved: 1,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_provider_id: Guid::ZERO,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_provider_name: ptr::null(),
            ..host.params()
        },
    ];
    cases.extend(bad_names.map(|name| OpenVmmHyperVHostParams {
        trace_provider_name: name.as_ptr().cast(),
        ..host.params()
    }));
    for params in &cases {
        // SAFETY: Each name is null or NUL-terminated and outlives the call.
        let result = unsafe { create_context(params) };
        assert_eq!(result, Err(win32::HR_INVALIDARG));
    }
}

// Test: Two contexts with different ETW providers are open at the same time.
// Expected: Both are created, and each closes with `S_OK`.
#[test]
fn contexts_use_independent_providers() {
    let host = HostParamsFixture::new();
    let mut other_id = host.provider.id;
    other_id.data1 ^= 1;
    let other_name = b"OpenVmm.HyperVAdapter.Other\0";
    let other = OpenVmmHyperVHostParams {
        trace_provider_id: other_id,
        trace_provider_name: other_name.as_ptr().cast(),
        trace_keyword: host.provider.keyword << 1,
        ..host.params()
    };
    // SAFETY: Each name is NUL-terminated and outlives the calls. Each context
    // is closed once and not used afterwards.
    unsafe {
        let first = create_context(&host.params()).expect("first context");
        let second = create_context(&other).expect("second context");
        assert_ne!(first, second);
        assert_eq!(close(first).0, win32::HR_OK);
        assert_eq!(close(second).0, win32::HR_OK);
    }
}

const CLOSE_TEST_PROCESS_ID: u32 = 4848;
const DEAD_POOL_TEST_PROCESS_ID: u32 = 4849;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Calls `close_context` and returns its result and the wait handle, which
/// is present exactly when the result is `E_PENDING`.
///
/// # Safety
///
/// As for [`context_api::close_context`].
unsafe fn close(context: *mut OpenVmmHyperVContext) -> (HRESULT, Option<OwnedHandle>) {
    let mut wait: HANDLE = ptr::dangling_mut();
    // SAFETY: Guaranteed by the caller, and `wait` is writable.
    let hr = unsafe { context_api::close_context(context, &mut wait) };
    // SAFETY: A non-null handle is new and owned by the caller.
    let wait = (!wait.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(wait.cast()) });
    assert_eq!(wait.is_some(), hr == win32::HR_PENDING, "{hr:#x}");
    (hr, wait)
}

/// Closes `context`, waiting on each handle that a pending close returns.
///
/// # Safety
///
/// As for [`context_api::close_context`].
unsafe fn close_until_freed(context: *mut OpenVmmHyperVContext) {
    let deadline = Instant::now() + CLOSE_TIMEOUT;
    loop {
        // SAFETY: Guaranteed by the caller. The context stays valid until a
        // close succeeds.
        match unsafe { close(context) } {
            (win32::HR_OK, _) => return,
            (win32::HR_PENDING, Some(thread)) => {
                while !win32::is_signaled(thread.as_handle()).expect("poll") {
                    assert!(Instant::now() < deadline, "the thread never exited");
                    std::thread::yield_now();
                }
            }
            (hr, _) => panic!("closeContext failed: {hr:#x}"),
        }
    }
}

/// Converts the test's reference to `harness`'s context into a host handle.
fn context_handle(harness: &MockServerHarness) -> *mut OpenVmmHyperVContext {
    let context = harness.worker().trace().context().clone();
    Arc::into_raw(context)
        .cast_mut()
        .cast::<OpenVmmHyperVContext>()
}

// Test: Closing the context of a live worker from the worker's IOCP thread and
// from another thread, then again after the worker is destroyed.
// Expected: `RPC_E_WRONG_THREAD` on the IOCP thread and `ERROR_BUSY` with no
// wait handle on the other thread while the worker lives. After destroy,
// close returns a wait handle until the thread exits, then `S_OK`.
#[test]
fn close_context_waits_for_its_workers() {
    let mut harness = MockServerHarness::start(CLOSE_TEST_PROCESS_ID, true);
    // The test holds this reference in place of the host.
    let handle = context_handle(&harness);
    let address = handle as usize;
    let (tx, rx) = mpsc::channel();
    harness
        .worker()
        .driver()
        .spawn("test-close-on-runtime-thread", async move {
            // SAFETY: The test keeps the context alive, and this close fails.
            let result = unsafe { close(address as *mut OpenVmmHyperVContext) };
            let _ = tx.send(result.0);
        })
        .detach();
    assert_eq!(rx.recv_timeout(WAIT).expect("close"), RPC_E_WRONG_THREAD);

    let raw = into_raw(&mut harness);
    // SAFETY: The worker is live, so this close fails.
    let (hr, _) = unsafe { close(handle) };
    assert_eq!(hr, win32::hr_from_win32(ERROR_BUSY));

    Calls::new().destroy(raw);
    // SAFETY: The context stays valid until a close succeeds.
    unsafe { close_until_freed(handle) };
    harness.shutdown_server();
}

// Test: A task spawned without panic containment panics on a live worker's
// IOCP thread, and the host then destroys the worker and closes the context.
// Expected: The destroy completion reports `E_ABORT`, and the context then
// closes.
#[test]
fn destroy_and_close_after_runtime_thread_panic() {
    thread_local! {
        static ON_EXIT: std::cell::OnceCell<mpsc::Sender<()>> = const { std::cell::OnceCell::new() };
    }

    let mut harness = MockServerHarness::start(DEAD_POOL_TEST_PROCESS_ID, true);
    let handle = context_handle(&harness);
    let (exit_tx, exit_rx) = mpsc::channel();
    harness
        .worker()
        .driver()
        .spawn("test-uncontained-panic", async move {
            ON_EXIT.with(|cell| cell.set(exit_tx).expect("new VM thread"));
            panic!("uncontained test panic");
        })
        .detach();
    // The sender drops with the thread's locals, after its pool has gone.
    assert_eq!(
        exit_rx.recv_timeout(WAIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );

    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    // SAFETY: `raw` is live and not used afterwards, and `calls` outlives
    // the callback.
    let hr = unsafe { worker_api::destroy(raw, Some(record_done), calls.ctx()) };
    assert_eq!(hr, win32::HR_OK);
    let done = calls.done();
    assert_eq!((done.id, done.hr), (0, E_ABORT));
    // SAFETY: The context stays valid until a close succeeds.
    unsafe { close_until_freed(handle) };
    harness.shutdown_server();
}

// Test: Creating a worker with a null context, parameters, or output storage.
// Expected: The call reports `HR_POINTER`, clears a valid output pointer, and
// reports the null-parameter error when the output pointer is valid. The
// failed calls leave the context free to close.
#[test]
fn abi_create_worker_rejects_null_parameters() {
    let host = HostParamsFixture::new();
    let fixture = CreateParamsFixture::new();
    let params = fixture.params();
    // SAFETY: Null pointers deliberately exercise FFI validation. The fixtures
    // own every string, and `worker` is valid writable output storage.
    unsafe {
        let context = create_context(&host.params()).expect("context");
        let mut worker = NonNull::dangling().as_ptr();
        assert_eq!(
            context_api::create_worker(ptr::null_mut(), &params, &mut worker),
            win32::HR_POINTER
        );
        assert!(worker.is_null());
        assert_eq!(
            context_api::create_worker(context, ptr::null(), ptr::null_mut()),
            win32::HR_POINTER
        );
        worker = NonNull::dangling().as_ptr();
        assert_eq!(
            context_api::create_worker(context, ptr::null(), &mut worker),
            win32::HR_POINTER
        );
        assert!(worker.is_null());
        assert_eq!(close(context).0, win32::HR_OK);
    }
    let err = create_worker_error(ptr::null());
    let message = ErrorChain(&err.kind).to_string();
    assert_eq!(err.hr(), win32::HR_POINTER);
    assert!(message.contains(ERR_PARAMS_NULL), "{message}");
}

// Test: Creating a worker with non-zero reserved bytes.
// Expected: The call returns `HR_INVALIDARG`, records the field error, and
// leaves the output handle null.
#[test]
fn abi_create_worker_rejects_nonzero_reserved_bytes() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        reserved: [1, 0, 0],
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_RESERVED_BYTES);
}

// Test: Creating a worker with an unknown COM1 pipe mode.
// Expected: The call returns `HR_INVALIDARG` and records the mode error.
#[test]
fn abi_create_worker_rejects_unknown_pipe_mode() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        com1_pipe_mode: INVALID_PIPE_MODE,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_PIPE_MODE);
}

// Test: Creating a worker without a JSON buffer, or with an empty one.
// Expected: Each call returns `HR_INVALIDARG`. A null buffer is rejected by
// `create_worker`, and an empty one by the HCS parser.
#[test]
fn abi_create_worker_rejects_missing_json() {
    let fixture = CreateParamsFixture::new();
    let missing = OpenVmmHyperVCreateParams {
        vm_config_json: ptr::null(),
        vm_config_json_bytes: 0,
        ..fixture.params()
    };
    let empty = OpenVmmHyperVCreateParams {
        vm_config_json_bytes: 0,
        ..fixture.params()
    };
    assert_create_worker_rejected(&missing, ERR_JSON_NULL);
    assert_create_worker_rejected(&empty, ERR_JSON_EMPTY);
}

// Test: Creating a worker with each required string parameter null in turn.
// Expected: Each call returns `HR_INVALIDARG`, and the error names the null
// field.
#[test]
fn abi_create_worker_rejects_null_strings() {
    let fixture = CreateParamsFixture::new();
    let null = ptr::null();
    let cases = [
        (
            "vmId",
            OpenVmmHyperVCreateParams {
                vm_id: null,
                ..fixture.params()
            },
        ),
        (
            "openVmmPath",
            OpenVmmHyperVCreateParams {
                openvmm_path: null,
                ..fixture.params()
            },
        ),
        (
            "firmwarePath",
            OpenVmmHyperVCreateParams {
                firmware_path: null,
                ..fixture.params()
            },
        ),
        (
            "logDirectory",
            OpenVmmHyperVCreateParams {
                log_directory: null,
                ..fixture.params()
            },
        ),
    ];
    for (field, params) in &cases {
        assert_create_worker_rejected(params, &format!("params.{field} "));
    }
}

// Test: Creating a worker with `INVALID_HANDLE_VALUE` as the process token.
// Expected: The call returns `HR_INVALIDARG` with the token duplication error.
#[test]
fn abi_create_worker_rejects_invalid_process_token() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        worker_process_token: INVALID_HANDLE_VALUE,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_DUPLICATE_TOKEN);
}

// Test: Creating a worker with a JSON buffer over the configured size limit.
// Expected: The call returns `HR_INVALIDARG`, and the HCS parser rejects the
// length before parsing the buffer.
#[test]
fn abi_create_worker_rejects_oversized_json() {
    let mut fixture = CreateParamsFixture::new();
    fixture.json.resize(OVERSIZED_JSON_BYTES as usize, 0);
    let params = OpenVmmHyperVCreateParams {
        vm_config_json_bytes: OVERSIZED_JSON_BYTES,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_JSON_TOO_LARGE);
}

// Test: Creating a worker with malformed HCS JSON.
// Expected: The call returns `HR_INVALIDARG` and preserves the parser context.
#[test]
fn abi_create_worker_rejects_malformed_json() {
    let fixture = CreateParamsFixture {
        json: INVALID_HCS_JSON.to_vec(),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_JSON_PARSE);
}

// Test: Creating a worker with a path-traversal VM ID.
// Expected: The call returns `HR_INVALIDARG` with the VM ID validation error.
#[test]
fn abi_create_worker_rejects_invalid_vm_id() {
    let fixture = CreateParamsFixture {
        vm_id: wide(INVALID_VM_ID),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_VM_ID);
}

// Test: Creating a worker with a non-pipe COM1 path in HCS JSON.
// Expected: The call returns `HR_INVALIDARG` with the COM1 path context.
#[test]
fn abi_create_worker_rejects_non_pipe_com1_path() {
    let fixture = CreateParamsFixture {
        json: INVALID_PIPE_HCS_JSON.to_vec(),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_INVALID_PIPE);
}

// Test: Creating a worker with an unsupported create-parameter structure size.
// Expected: The call returns `HR_INVALIDARG` with the size mismatch error.
#[test]
fn abi_create_worker_rejects_oversized_struct() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32 + EXTRA_STRUCT_SIZE_BYTES,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_STRUCT_SIZE);
}

/// One completion reported through the C callback.
#[derive(Debug)]
struct Done {
    id: u64,
    hr: HRESULT,
    sequence: u64,
}

/// Collects C callbacks; its address is the callback context.
struct Calls {
    done_tx: mpsc::Sender<Done>,
    done_rx: mpsc::Receiver<Done>,
    state_tx: mpsc::Sender<(HRESULT, OpenVmmHyperVVmState)>,
    state_rx: mpsc::Receiver<(HRESULT, OpenVmmHyperVVmState)>,
    event_tx: mpsc::Sender<OpenVmmHyperVEvent>,
    event_rx: mpsc::Receiver<OpenVmmHyperVEvent>,
}

const WAIT: Duration = Duration::from_secs(30);

impl Calls {
    fn new() -> Self {
        let (done_tx, done_rx) = mpsc::channel();
        let (state_tx, state_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        Self {
            done_tx,
            done_rx,
            state_tx,
            state_rx,
            event_tx,
            event_rx,
        }
    }

    fn ctx(&self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }

    fn done(&self) -> Done {
        self.done_rx.recv_timeout(WAIT).expect("completion")
    }

    /// Runs an accepted operation and waits for its completion.
    fn run(
        &self,
        f: impl FnOnce(Option<OpenVmmHyperVOnCompleteFn>, *mut c_void, *mut u64) -> HRESULT,
    ) -> Done {
        let mut id = 0;
        assert_eq!(f(Some(record_done), self.ctx(), &mut id), win32::HR_OK);
        let done = self.done();
        assert_eq!(done.id, id);
        done
    }

    fn state(&self, worker: *mut OpenVmmHyperVWorker) -> OpenVmmHyperVVmState {
        // SAFETY: `worker` is live and `self` outlives the callback.
        let hr = unsafe { worker_api::query_state(worker, Some(record_state), self.ctx()) };
        assert_eq!(hr, win32::HR_OK);
        let (hr, state) = self.state_rx.recv_timeout(WAIT).expect("state");
        assert_eq!(hr, win32::HR_OK);
        state
    }

    /// Destroys `worker` and waits for its final callback.
    fn destroy(&self, worker: *mut OpenVmmHyperVWorker) {
        // SAFETY: `worker` is live and not used afterwards.
        let hr = unsafe { worker_api::destroy(worker, Some(record_done), self.ctx()) };
        assert_eq!(hr, win32::HR_OK);
        let done = self.done();
        assert_eq!((done.id, done.hr, done.sequence), (0, win32::HR_OK, 0));
    }

    fn assert_idle(&self) {
        assert!(matches!(
            self.done_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(matches!(
            self.state_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(matches!(
            self.event_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_done(ctx: *mut c_void, id: u64, hr: HRESULT, sequence: u64) {
    // SAFETY: Tests pass a live `Calls` as the context.
    let calls = unsafe { &*ctx.cast::<Calls>() };
    let _ = calls.done_tx.send(Done { id, hr, sequence });
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_state(ctx: *mut c_void, hr: HRESULT, state: OpenVmmHyperVVmState) {
    // SAFETY: Tests pass a live `Calls` as the context.
    let calls = unsafe { &*ctx.cast::<Calls>() };
    let _ = calls.state_tx.send((hr, state));
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_event(ctx: *mut c_void, event: *const OpenVmmHyperVEvent) {
    // SAFETY: Tests pass a live `Calls` as the context, and `event` is
    // valid for the duration of the call.
    let (calls, event) = unsafe { (&*ctx.cast::<Calls>(), *event) };
    let _ = calls.event_tx.send(event);
}

fn into_raw(harness: &mut MockServerHarness) -> *mut OpenVmmHyperVWorker {
    let worker = harness.worker.take().expect("worker");
    AbiWorker::new(worker).into_handle()
}

// Test: ABI calls reject a null worker for handle and process queries.
// Expected: Each operation returns `HR_POINTER` and invokes no callback.
#[test]
fn abi_null_worker_and_callback_guards() {
    let mut handle: HANDLE = ptr::null_mut();
    let mut pid: u32 = 0;
    let calls = Calls::new();
    let cb = Some(record_done as OpenVmmHyperVOnCompleteFn);
    let ctx = calls.ctx();
    let null = ptr::null_mut();

    // SAFETY: Explicitly testing null-pointer validation across every ABI fn.
    unsafe {
        assert_eq!(worker_api::destroy(null, cb, ctx), win32::HR_POINTER);
        assert_eq!(
            worker_api::duplicate_process_handle(null, &mut handle),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::duplicate_job_handle(null, &mut handle),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::get_process_id(null, &mut pid),
            win32::HR_POINTER
        );
    }
    calls.assert_idle();
}

// Test: ABI operations reject a null worker before accepting callbacks.
// Expected: Each operation returns `HR_POINTER` and invokes no callback.
#[test]
fn abi_null_worker_operation_guards() {
    let mut id = 0;
    let calls = Calls::new();
    let cb = Some(record_done as OpenVmmHyperVOnCompleteFn);
    let ctx = calls.ctx();
    let null = ptr::null_mut();

    // SAFETY: Explicitly testing null-pointer validation across ABI operations.
    unsafe {
        assert_eq!(
            worker_api::initialize(null, cb, ctx, &mut id),
            win32::HR_POINTER
        );
        assert_eq!(worker_api::start(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(worker_api::pause(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(
            worker_api::resume(null, cb, ctx, &mut id),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::shutdown(null, 0, cb, ctx, &mut id),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::guest_shutdown(
                null,
                OpenVmmHyperVGuestPowerOp::PowerOff as u32,
                0,
                cb,
                ctx,
                &mut id
            ),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::power_off(null, cb, ctx, &mut id),
            win32::HR_POINTER
        );
        assert_eq!(worker_api::cancel(null, 1), win32::HR_POINTER);
        assert_eq!(
            worker_api::query_state(null, Some(record_state), ctx),
            win32::HR_POINTER
        );
    }
    calls.assert_idle();
}

/// Set in a child test process that is expected to fail fast.
const FAIL_FAST_CHILD_ENV: &str = "OPENVMM_HYPERV_ADAPTER_FAIL_FAST_CHILD";

fn in_fail_fast_child() -> bool {
    std::env::var_os(FAIL_FAST_CHILD_ENV).is_some()
}

/// Runs the test `name` in a child process and returns its exit code.
fn run_fail_fast_child(name: &str) -> Option<i32> {
    let exe = std::env::current_exe().expect("current_exe");
    std::process::Command::new(exe)
        .args(["--exact", &format!("abi::tests::{name}"), "--nocapture"])
        .env(FAIL_FAST_CHILD_ENV, "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run child test")
        .code()
}

// Test: Passing a context handle to a worker function.
// Expected: The worker magic check fails fast; the call does not return.
#[test]
fn a_context_handle_passed_as_a_worker_fails_fast() {
    if in_fail_fast_child() {
        let handle = Arc::into_raw(test_context())
            .cast_mut()
            .cast::<OpenVmmHyperVWorker>();
        let mut pid = 0;
        // SAFETY: Breaks the contract on purpose; the check stops the call.
        unsafe { worker_api::get_process_id(handle, &mut pid) };
        std::process::exit(0);
    }
    assert_eq!(
        run_fail_fast_child("a_context_handle_passed_as_a_worker_fails_fast"),
        Some(STATUS_FAIL_FAST_EXCEPTION)
    );
}

// Test: Passing a context whose magic is dead, as after `close_context`.
// Expected: The context magic check fails fast; the call does not return.
#[test]
fn a_dead_context_handle_fails_fast() {
    if in_fail_fast_child() {
        let context = test_context();
        context.magic.kill();
        let handle = Arc::into_raw(context)
            .cast_mut()
            .cast::<OpenVmmHyperVContext>();
        let mut worker = ptr::null_mut();
        // SAFETY: Breaks the contract on purpose; the check stops the call.
        unsafe { context_api::create_worker(handle, ptr::null(), &mut worker) };
        std::process::exit(0);
    }
    assert_eq!(
        run_fail_fast_child("a_dead_context_handle_fails_fast"),
        Some(STATUS_FAIL_FAST_EXCEPTION)
    );
}

const MOCK_PROCESS_ID: u32 = 7777;
const INVALID_GUEST_POWER_OPS: [u32; 2] = [0, 99];
const UNKNOWN_OPERATION_ID: u64 = u64::MAX;

fn assert_worker_synchronous_guards(raw: *mut OpenVmmHyperVWorker, calls: &Calls) {
    let mut pid = 0;
    // Non-null so the check below shows that a failed duplicate writes null.
    let mut job: HANDLE = ptr::without_provenance_mut(1);
    let mut id = 0;
    let ctx = calls.ctx();
    // SAFETY: `raw` is a live worker handle.
    unsafe {
        assert_eq!(worker_api::get_process_id(raw, &mut pid), win32::HR_OK);
        assert_eq!(
            worker_api::get_process_id(raw, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::duplicate_process_handle(raw, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::duplicate_job_handle(raw, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert!(worker_api::duplicate_job_handle(raw, &mut job) < 0);
        // A failed destroy leaves the handle valid; the caller keeps using it.
        assert_eq!(worker_api::destroy(raw, None, ctx), win32::HR_POINTER);
        assert_eq!(
            worker_api::start(raw, None, ctx, &mut id),
            win32::HR_POINTER
        );
        assert_eq!(
            worker_api::start(raw, Some(record_done), ctx, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(worker_api::query_state(raw, None, ctx), win32::HR_POINTER);
        for bad in INVALID_GUEST_POWER_OPS {
            assert_eq!(
                worker_api::guest_shutdown(raw, bad, 0, Some(record_done), ctx, &mut id),
                win32::HR_INVALIDARG
            );
        }
    }
    assert_eq!(pid, MOCK_PROCESS_ID);
    assert!(job.is_null());
    calls.assert_idle();
}

fn run_state_transitions(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> Vec<u64> {
    let mut sequences = Vec::new();
    for (op, state) in [
        (
            worker_api::start as OpenVmmHyperVOpFn,
            OpenVmmHyperVVmState::Running,
        ),
        (worker_api::pause, OpenVmmHyperVVmState::Paused),
        (worker_api::resume, OpenVmmHyperVVmState::Running),
    ] {
        // SAFETY: `raw` is live; Calls supplies valid callback arguments.
        let done = calls.run(|callback, context, id| unsafe { op(raw, callback, context, id) });
        assert_eq!(done.hr, win32::HR_OK);
        sequences.push(done.sequence);
        assert_eq!(calls.state(raw), state);
    }
    sequences
}

fn run_shutdown_operations(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> Vec<u64> {
    let mut sequences = Vec::new();
    // SAFETY: `raw` is live; Calls supplies valid callback arguments.
    let done = calls.run(|callback, context, id| unsafe {
        worker_api::guest_shutdown(
            raw,
            OpenVmmHyperVGuestPowerOp::Reboot as u32,
            FORCE,
            callback,
            context,
            id,
        )
    });
    assert_eq!(done.hr, win32::HR_OK);
    sequences.push(done.sequence);
    // SAFETY: `raw` is live; Calls supplies valid callback arguments.
    let done = calls.run(|callback, context, id| unsafe {
        worker_api::shutdown(raw, NO_FORCE, callback, context, id)
    });
    assert_eq!(done.hr, win32::HR_OK);
    sequences.push(done.sequence);
    for _ in 0..POWER_OFF_REPEAT_COUNT {
        // SAFETY: `raw` is live; Calls supplies valid callback arguments.
        let done = calls.run(|callback, context, id| unsafe {
            worker_api::power_off(raw, callback, context, id)
        });
        assert_eq!(done.hr, win32::HR_OK);
        sequences.push(done.sequence);
    }
    sequences
}

fn assert_rejected_after_teardown(raw: *mut OpenVmmHyperVWorker, calls: &Calls) {
    // SAFETY: `raw` is a live worker handle.
    unsafe {
        let done = calls.run(|callback, context, id| worker_api::start(raw, callback, context, id));
        assert_eq!(done.hr, win32::hr_from_win32(ERROR_INVALID_STATE));
        assert_eq!(done.sequence, 0);
        assert_eq!(worker_api::cancel(raw, UNKNOWN_OPERATION_ID), win32::HR_OK);
    }
}

// Test: A worker's lifecycle operations round-trip through the C ABI.
// Expected: State and sequence ordering are preserved; invalid operations
// report errors and synchronous rejects do not invoke callbacks.
#[test]
fn abi_full_lifecycle_roundtrip_against_mock_server() {
    let mut harness = MockServerHarness::start(MOCK_PROCESS_ID, true);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    assert_worker_synchronous_guards(raw, &calls);
    let mut sequences = run_state_transitions(raw, &calls);
    sequences.extend(run_shutdown_operations(raw, &calls));
    assert_rejected_after_teardown(raw, &calls);
    assert!(
        sequences
            .windows(SEQUENCE_PAIR_SIZE)
            .all(|pair| pair[0] < pair[1]),
        "{sequences:?}"
    );
    calls.destroy(raw);
    calls.assert_idle();
    harness.shutdown_server();
}

fn cancel_shutdown_with_queued_pause(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> (u64, u64) {
    let ctx = calls.ctx();
    let mut shutdown_id = 0;
    let mut pause_id = 0;
    // SAFETY: `raw` is live and `calls` outlives every callback.
    unsafe {
        let done = calls.run(|cb, ctx, id| worker_api::start(raw, cb, ctx, id));
        assert_eq!(done.hr, win32::HR_OK);
        assert_eq!(
            worker_api::shutdown(raw, 0, Some(record_done), ctx, &mut shutdown_id),
            win32::HR_OK
        );
        assert_eq!(
            worker_api::pause(raw, Some(record_done), ctx, &mut pause_id),
            win32::HR_OK
        );
        assert!(pause_id > shutdown_id);
        assert_eq!(worker_api::cancel(raw, shutdown_id), win32::HR_OK);
        let done = calls.done();
        assert_eq!((done.id, done.hr), (shutdown_id, E_ABORT));
    }
    (shutdown_id, pause_id)
}

fn assert_destroy_aborts_queued_pause(raw: *mut OpenVmmHyperVWorker, calls: &Calls, pause_id: u64) {
    let ctx = calls.ctx();
    // SAFETY: `raw` is live and `calls` outlives the destroy callback.
    unsafe {
        assert_eq!(
            worker_api::destroy(raw, Some(record_done), ctx),
            win32::HR_OK
        );
        let pause = calls.done();
        assert_eq!(pause.id, pause_id);
        let destroyed = calls.done();
        assert_eq!((destroyed.id, destroyed.hr), (0, win32::HR_OK));
    }
}

// Test: Cancelling graceful shutdown while a pause is queued, then destroying.
// Expected: Shutdown and pause report `E_ABORT`; destroy completes last.
#[test]
fn abi_cancel_reports_e_abort_and_destroy_completes_last() {
    let mut harness =
        MockServerHarness::start_with_options(CANCEL_TEST_PROCESS_ID, true, false, None);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    let (_, pause_id) = cancel_shutdown_with_queued_pause(raw, &calls);
    assert_destroy_aborts_queued_pause(raw, &calls, pause_id);
    calls.assert_idle();
    harness.shutdown_server();
}

// Test: A guest halt is delivered to the registered C event callback.
// Expected: The callback receives a sized `GuestHalted` event without exit
// code data.
#[test]
fn abi_guest_halt_is_forwarded_as_c_event() {
    let calls = Calls::new();
    let on_event = c_event_forwarder(
        test_trace("test"),
        record_event,
        HostContext::new(calls.ctx()),
    );
    let mut harness = MockServerHarness::start_with_options(
        GUEST_HALT_TEST_PROCESS_ID,
        true,
        true,
        Some(on_event),
    );
    harness.trigger_guest_halt();
    let event = calls.event_rx.recv_timeout(WAIT).expect("event");
    assert_eq!(event.struct_size, size_of::<OpenVmmHyperVEvent>() as u32);
    assert_eq!(event.kind, OpenVmmHyperVEventKind::GuestHalted as u32);
    assert_ne!(event.sequence, 0);
    assert_eq!(event.has_exit_code, 0);

    let raw = into_raw(&mut harness);
    calls.destroy(raw);
    harness.shutdown_server();
}

/// Records through `record_done` and panics for [`PANIC_SEQUENCE`] before
/// the C callback runs.
fn record_or_panic(context: usize) -> impl Fn(Result<u64, HRESULT>) + Send + 'static {
    move |res| {
        let (hr, sequence) = match res {
            Ok(PANIC_SEQUENCE) => panic!("{PANIC_TEST_MESSAGE}"),
            Ok(sequence) => (win32::HR_OK, sequence),
            Err(hr) => (hr, 0),
        };
        // SAFETY: Tests pass a live `Calls` as the context.
        unsafe { record_done(context as *mut c_void, HOST_CALLBACK_ID, hr, sequence) }
    }
}

async fn panicking_request() -> Result<u64, HRESULT> {
    panic!("{PANIC_TEST_MESSAGE}")
}

// Test: A callback request panics on the VM's IOCP thread.
// Expected: Its C callback reports `E_UNEXPECTED`, and the thread still
// serves a state query and the destroy completion.
#[test]
fn panicking_callback_request_reports_e_unexpected() {
    let mut harness = MockServerHarness::start(PANIC_TEST_PROCESS_ID, true);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    // SAFETY: `raw` is a live worker handle.
    let abi = unsafe { AbiWorker::from_handle(raw) }.expect("worker");
    let callback = HostCallback::new(
        abi.trace().clone(),
        "test-panicking-request",
        record_or_panic(calls.ctx() as usize),
    );
    abi.spawn_callback(panicking_request(), callback);
    let done = calls.done();
    assert_eq!((done.id, done.hr), (HOST_CALLBACK_ID, win32::HR_UNEXPECTED));
    calls.state(raw);
    calls.destroy(raw);
    calls.assert_idle();
    harness.shutdown_server();
}
