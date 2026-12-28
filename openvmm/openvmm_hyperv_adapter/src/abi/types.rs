// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `#[repr(C)]` types of the C ABI. Each one mirrors a declaration in
//! `include/openvmm_hyperv_abi.h`.

use crate::config::GuestPowerOp;
use crate::config::SerialPipeMode;
use crate::worker::VmState;
use guid::Guid;
use std::ffi::c_char;
use std::ffi::c_void;
use thiserror::Error;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Version of the `OpenVmmHyperVApiV1` ABI contract.
pub const OPENVMM_HYPERV_ABI_VERSION_1: u32 = 1;

/// Opaque handle to an adapter context, returned by
/// [`OpenVmmHyperVApiV1::create_context`].
///
/// A context registers the host's ETW provider and tracks the runtime threads
/// of the workers created from it. The adapter has no other state, so the host
/// may unload the DLL once every context is closed.
#[repr(C)]
pub struct OpenVmmHyperVContext {
    _private: [u8; 0],
}

/// Opaque handle to a worker, returned by
/// [`OpenVmmHyperVApiV1::create_worker`] and released by
/// [`OpenVmmHyperVWorkerApiV1::destroy`].
#[repr(C)]
pub struct OpenVmmHyperVWorker {
    _private: [u8; 0],
}

/// VM state values returned across the C ABI.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVVmState {
    /// VM has not yet been created or has been torn down.
    Uninitialized = 0,
    /// VM is paused.
    Paused = 1,
    /// VM is running.
    Running = 2,
    /// VM is halted.
    Halted = 3,
}

impl From<VmState> for OpenVmmHyperVVmState {
    fn from(state: VmState) -> Self {
        match state {
            VmState::Uninitialized => Self::Uninitialized,
            VmState::Paused => Self::Paused,
            VmState::Running => Self::Running,
            VmState::Halted => Self::Halted,
        }
    }
}

/// Defines a `#[repr(u32)]` enum that the host passes in, with a
/// `TryFrom<u32>` that accepts exactly the listed values. Listing each variant
/// once keeps the enum and its conversion in sync.
macro_rules! abi_input_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident = $value:literal,
            )*
        }
    ) => {
        $(#[$meta])*
        #[repr(u32)]
        #[derive(Debug, Copy, Clone, Eq, PartialEq)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant = $value,
            )*
        }

        impl TryFrom<u32> for $name {
            type Error = InvalidEnumValue;

            fn try_from(value: u32) -> Result<Self, Self::Error> {
                match value {
                    $($value => Ok(Self::$variant),)*
                    _ => Err(InvalidEnumValue {
                        name: stringify!($name),
                        value,
                    }),
                }
            }
        }
    };
}

abi_input_enum! {
    /// Named-pipe connection mode for COM1 and COM2, stored in
    /// [`OpenVmmHyperVCreateParams::com1_pipe_mode`].
    pub enum OpenVmmHyperVSerialPipeMode {
        /// Match Hyper-V: connect as a named-pipe client when the pipe already
        /// exists, otherwise create the pipe server.
        Auto = 0,
        /// Always create the named pipe as a server (`FILE_CREATE`).
        ServerOnly = 1,
        /// Always connect as a client to an already-created named pipe server.
        ClientOnly = 2,
    }
}

impl From<OpenVmmHyperVSerialPipeMode> for SerialPipeMode {
    fn from(mode: OpenVmmHyperVSerialPipeMode) -> Self {
        match mode {
            OpenVmmHyperVSerialPipeMode::Auto => Self::Auto,
            OpenVmmHyperVSerialPipeMode::ServerOnly => Self::ServerOnly,
            OpenVmmHyperVSerialPipeMode::ClientOnly => Self::ClientOnly,
        }
    }
}

abi_input_enum! {
    /// Guest power operation invoked via
    /// [`OpenVmmHyperVWorkerApiV1::guest_shutdown`].
    pub enum OpenVmmHyperVGuestPowerOp {
        /// Cooperative guest power-off via Hyper-V Shutdown IC.
        PowerOff = 1,
        /// Cooperative guest reboot via Hyper-V Shutdown IC.
        Reboot = 2,
        /// Cooperative guest hibernate via Hyper-V Shutdown IC.
        Hibernate = 3,
    }
}

impl From<OpenVmmHyperVGuestPowerOp> for GuestPowerOp {
    fn from(op: OpenVmmHyperVGuestPowerOp) -> Self {
        match op {
            OpenVmmHyperVGuestPowerOp::PowerOff => Self::PowerOff,
            OpenVmmHyperVGuestPowerOp::Reboot => Self::Reboot,
            OpenVmmHyperVGuestPowerOp::Hibernate => Self::Hibernate,
        }
    }
}

/// A value that is not one of the values a C ABI enum defines.
#[derive(Debug, Error)]
#[error("invalid {name} value {value}")]
pub struct InvalidEnumValue {
    name: &'static str,
    value: u32,
}

/// Kind of an unsolicited worker event.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVEventKind {
    /// The guest halted on its own, or during a host-requested stop that failed.
    GuestHalted = 1,
    /// The `openvmm.exe` worker process exited. The adapter terminates it with
    /// exit code 1067 (`ERROR_PROCESS_ABORTED`) when its VM fails.
    WorkerExited = 2,
}

/// Unsolicited worker event passed to [`OpenVmmHyperVOnEventFn`].
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct OpenVmmHyperVEvent {
    /// Set by the adapter to `size_of::<OpenVmmHyperVEvent>()`.
    pub struct_size: u32,
    /// An [`OpenVmmHyperVEventKind`] discriminant.
    pub kind: u32,
    /// Position in the worker's ordering of completions and events.
    pub sequence: u64,
    /// Process exit code for `WorkerExited` when `has_exit_code != 0`.
    pub exit_code: u32,
    /// Non-zero when `exit_code` is valid.
    pub has_exit_code: u8,
    /// Reserved; zero.
    pub reserved: [u8; 3],
}

/// Callback for unsolicited worker events (guest halt, worker exit).
///
/// Runs on the worker's IOCP thread, and can run concurrently for different
/// workers. `event` is valid only for the duration of the call.
/// Implementations must be thread-safe and non-blocking, and must not call
/// `close_context` or unload the adapter. Never runs after the worker's
/// `worker.destroy` completion has been invoked.
pub type OpenVmmHyperVOnEventFn =
    unsafe extern "system" fn(context: *mut c_void, event: *const OpenVmmHyperVEvent);

/// Completion callback for an accepted asynchronous operation. Invoked exactly
/// once per accepted call.
///
/// `sequence` orders the completion against other completions and events of
/// the same worker (zero on failure and for `worker.destroy`). The same
/// threading rules as [`OpenVmmHyperVOnEventFn`] apply.
pub type OpenVmmHyperVOnCompleteFn = unsafe extern "system" fn(
    context: *mut c_void,
    operation_id: u64,
    result: HRESULT,
    sequence: u64,
);

/// Completion callback for [`OpenVmmHyperVWorkerApiV1::query_state`]. Invoked
/// exactly once per accepted call; `state` is valid only when `result`
/// succeeds.
pub type OpenVmmHyperVOnStateFn =
    unsafe extern "system" fn(context: *mut c_void, result: HRESULT, state: OpenVmmHyperVVmState);

/// Signature shared by asynchronous operations without extra arguments. On
/// success, writes the operation ID (usable with
/// [`OpenVmmHyperVWorkerApiV1::cancel`]) before the completion can run.
pub type OpenVmmHyperVOpFn = unsafe extern "system" fn(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT;

/// Host information passed to [`OpenVmmHyperVApiV1::create_context`].
///
/// The adapter writes the context's TraceLogging events to the host's ETW
/// provider.
#[repr(C)]
pub struct OpenVmmHyperVHostParams {
    /// Must equal `size_of::<OpenVmmHyperVHostParams>() as u32`.
    pub struct_size: u32,
    /// Required nonzero GUID of the host's ETW provider.
    pub trace_provider_id: Guid,
    /// Reserved; must be zero.
    pub reserved: u32,
    /// Required UTF-8 NUL-terminated name of the host's ETW provider, at most
    /// 32,767 bytes long without the NUL.
    pub trace_provider_name: *const c_char,
    /// Keyword set on every adapter event.
    pub trace_keyword: u64,
}

/// Parameters passed to [`OpenVmmHyperVApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmHyperVCreateParams {
    /// Must equal `size_of::<OpenVmmHyperVCreateParams>() as u32`.
    pub struct_size: u32,
    /// Required UTF-16 NUL-terminated VM GUID string (without braces).
    pub vm_id: *const u16,
    /// Required UTF-16 NUL-terminated path to `openvmm.exe`. The image must be
    /// signed by Microsoft (see the README); otherwise `create_worker` fails
    /// with the WinTrust `HRESULT`, such as `TRUST_E_NOSIGNATURE`.
    pub openvmm_path: *const u16,
    /// Required UTF-16 NUL-terminated absolute path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: *const u16,
    /// Required UTF-16 NUL-terminated directory for logs and sockets. It must
    /// not contain a comma. Each worker's TTRPC socket is created under
    /// `run\<nonce>` in this directory, and the full socket path must fit the
    /// Win32 `AF_UNIX` limit of 107 bytes.
    pub log_directory: *const u16,
    /// Required UTF-8 Windows HCS `Schema::ComputeSystem` JSON buffer.
    pub vm_config_json: *const u8,
    /// Byte length of `vm_config_json` (must be `1..=MAX_HCS_JSON_BYTES`).
    pub vm_config_json_bytes: u32,
    /// Named-pipe connection mode for COM1 and COM2, an
    /// [`OpenVmmHyperVSerialPipeMode`] discriminant. The name predates COM2
    /// support.
    pub com1_pipe_mode: u8,
    /// Reserved padding bytes; must be zero.
    pub reserved: [u8; 3],
    /// Optional Windows access token (e.g., Hyper-V's per-VM
    /// `NT VIRTUAL MACHINE\<VM-GUID>` `WpToken`) used to launch `openvmm.exe`
    /// via `CreateProcessAsUserW`. When null, inherits the caller's token.
    pub worker_process_token: HANDLE,
    /// Optional callback for unsolicited worker events.
    pub on_event: Option<OpenVmmHyperVOnEventFn>,
    /// Opaque caller context pointer passed to `on_event`.
    pub on_event_context: *mut c_void,
}

/// Function table returned by
/// [`OpenVmmHyperVGetApi`](super::OpenVmmHyperVGetApi) for ABI version 1.
///
/// Asynchronous functions follow one contract: a call that fails returns an
/// error and never invokes its callback; a call that succeeds invokes its
/// callback exactly once, on the worker's IOCP thread, possibly before the
/// call returns to the caller. Operations on a worker run in submission order;
/// callbacks for different operations may be invoked in any order, so order
/// them by `sequence`. The callback and, where present, `operation_id` are
/// required; a null one fails the call with `E_POINTER`.
///
/// Return values and callbacks carry only an `HRESULT`. The adapter writes the
/// reason for each failure to the host's ETW provider.
#[repr(C)]
pub struct OpenVmmHyperVApiV1 {
    /// Set by the caller to the size of its table, at least
    /// `size_of::<OpenVmmHyperVApiV1>() as u32`. The adapter fills the V1
    /// table and sets this field to the V1 size.
    pub struct_size: u32,
    /// Populated with [`OPENVMM_HYPERV_ABI_VERSION_1`].
    pub abi_version: u32,
    /// Creates an adapter context that writes to the host's ETW provider in
    /// `host_params`. The host creates workers from the context and closes it
    /// with `close_context` before it unloads the DLL. Contexts are
    /// independent and may use different providers. On failure, writes null
    /// to `*context` when `context` is non-null.
    pub create_context: unsafe extern "system" fn(
        host_params: *const OpenVmmHyperVHostParams,
        context: *mut *mut OpenVmmHyperVContext,
    ) -> HRESULT,
    /// Frees the context once all of its workers are destroyed and all of
    /// its runtime threads have exited. `wait_handle` must be non-null; it
    /// receives null unless this returns `E_PENDING`. Returns:
    ///
    /// - `S_OK` when the context is freed.
    /// - `E_PENDING` while a runtime thread is still exiting.
    ///   `*wait_handle` then holds a handle, with only `SYNCHRONIZE` access,
    ///   that is signaled once that thread has exited. The host waits on it,
    ///   closes it, and calls again.
    /// - `HRESULT_FROM_WIN32(ERROR_BUSY)` while a worker of the context has
    ///   not finished `worker.destroy`, or something else still holds the
    ///   context.
    /// - `RPC_E_WRONG_THREAD` when called from an adapter callback.
    ///
    /// Any failure leaves the context valid. While this function runs, and
    /// after it returns `S_OK`, the host must not pass the context to any
    /// function.
    pub close_context: unsafe extern "system" fn(
        context: *mut OpenVmmHyperVContext,
        wait_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Spawns `openvmm.exe` and returns the worker handle. Does not wait for
    /// the VM; call `worker.initialize` next.
    pub create_worker: unsafe extern "system" fn(
        context: *mut OpenVmmHyperVContext,
        params: *const OpenVmmHyperVCreateParams,
        worker: *mut *mut OpenVmmHyperVWorker,
    ) -> HRESULT,
    /// Functions that act on one worker.
    pub worker: OpenVmmHyperVWorkerApiV1,
}

/// Functions in [`OpenVmmHyperVApiV1::worker`]. Each acts on one worker
/// returned by [`OpenVmmHyperVApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmHyperVWorkerApiV1 {
    /// Connects to `openvmm.exe` and creates the VM paused (async).
    pub initialize: OpenVmmHyperVOpFn,
    /// Destroys the worker (async). On success the handle is invalid once the
    /// call returns; on failure it stays valid. The completion (operation ID
    /// 0, sequence 0) runs after every other callback for this worker, and no
    /// callback for it runs afterwards.
    pub destroy: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Duplicates the worker's OS process handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`. On
    /// failure, sets the output handle to null unless the output pointer is
    /// null.
    pub duplicate_process_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Duplicates the worker's job object handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`. The
    /// job kills `openvmm.exe` when its last handle closes. On failure, sets
    /// the output handle to null unless the output pointer is null.
    pub duplicate_job_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        job_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Writes the OS process identifier of the worker's `openvmm.exe` child.
    /// Fails with `E_POINTER` when `process_id` is null.
    pub get_process_id: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_id: *mut u32,
    ) -> HRESULT,
    /// Transitions the initialized VM to the running state (async).
    pub start: OpenVmmHyperVOpFn,
    /// Pauses the running VM (async).
    pub pause: OpenVmmHyperVOpFn,
    /// Resumes the paused VM (async).
    pub resume: OpenVmmHyperVOpFn,
    /// Requests ACPI shutdown and waits for the guest to halt, or tears the VM
    /// down when `force != 0` (async).
    pub shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        force: u8,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Invokes the Hyper-V Shutdown Integration Component for guest power-off,
    /// reboot, or hibernate without tearing down the worker (async).
    /// `operation` is an [`OpenVmmHyperVGuestPowerOp`] discriminant.
    /// `force != 0` sets the IC's force flag, whose meaning is up to the
    /// guest; unlike `shutdown`, it never tears the VM down. Completes
    /// once the guest IC acknowledges the request, or with
    /// `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it
    /// yet, for example before its Shutdown IC connects.
    pub guest_shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        operation: u32,
        force: u8,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Tears down the guest VM while leaving `openvmm.exe` alive until
    /// `destroy` (async).
    pub power_off: OpenVmmHyperVOpFn,
    /// Aborts a queued or in-flight operation; its completion reports
    /// `E_ABORT`. A cancel for a completed or unknown operation has no effect.
    /// Abort only means the adapter stopped waiting; a command already sent to
    /// `openvmm.exe` may still take effect.
    pub cancel:
        unsafe extern "system" fn(worker: *mut OpenVmmHyperVWorker, operation_id: u64) -> HRESULT,
    /// Queries the live VM state (async diagnostic; not ordered with state
    /// operations).
    pub query_state: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_state: Option<OpenVmmHyperVOnStateFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Reserved for a future worker detach operation; null.
    pub reserved_detach: *const c_void,
    /// Reserved for a future worker attach operation; null.
    pub reserved_attach: *const c_void,
    /// Reserved for a future settings modify operation; null.
    pub reserved_modify: *const c_void,
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Values of `OpenVmmHyperVGuestPowerOp` and `OpenVmmHyperVSerialPipeMode`
    // in `openvmm_hyperv_abi.h`.
    const HEADER_POWER_OFF: u32 = 1;
    const HEADER_REBOOT: u32 = 2;
    const HEADER_HIBERNATE: u32 = 3;
    const HEADER_PIPE_AUTO: u32 = 0;
    const HEADER_PIPE_SERVER_ONLY: u32 = 1;
    const HEADER_PIPE_CLIENT_ONLY: u32 = 2;

    // Test: Conversion of each header value, and of the values just outside
    // the defined range.
    // Expected: Header values map to the matching config value; others fail.
    #[test]
    fn abi_enums_convert_only_the_header_values() {
        for (value, expected) in [
            (HEADER_POWER_OFF, GuestPowerOp::PowerOff),
            (HEADER_REBOOT, GuestPowerOp::Reboot),
            (HEADER_HIBERNATE, GuestPowerOp::Hibernate),
        ] {
            let op = OpenVmmHyperVGuestPowerOp::try_from(value).unwrap();
            assert_eq!(GuestPowerOp::from(op), expected);
        }
        for value in [HEADER_POWER_OFF - 1, HEADER_HIBERNATE + 1] {
            assert!(OpenVmmHyperVGuestPowerOp::try_from(value).is_err());
        }

        for (value, expected) in [
            (HEADER_PIPE_AUTO, SerialPipeMode::Auto),
            (HEADER_PIPE_SERVER_ONLY, SerialPipeMode::ServerOnly),
            (HEADER_PIPE_CLIENT_ONLY, SerialPipeMode::ClientOnly),
        ] {
            let mode = OpenVmmHyperVSerialPipeMode::try_from(value).unwrap();
            assert_eq!(SerialPipeMode::from(mode), expected);
        }
        let err = OpenVmmHyperVSerialPipeMode::try_from(HEADER_PIPE_CLIENT_ONLY + 1).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "invalid OpenVmmHyperVSerialPipeMode value {}",
                HEADER_PIPE_CLIENT_ONLY + 1
            )
        );
    }
}
