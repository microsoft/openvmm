// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use core::ffi::c_void;
use std::ptr;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use widestring::U16CStr;
use widestring::u16cstr;
use windows_sys::Win32::Foundation::FALSE;
use windows_sys::Win32::Foundation::TRUE;
use windows_sys::Win32::System::Console::CTRL_BREAK_EVENT;
use windows_sys::Win32::System::Console::CTRL_C_EVENT;
use windows_sys::Win32::System::Console::CTRL_CLOSE_EVENT;
use windows_sys::Win32::System::Console::CTRL_SHUTDOWN_EVENT;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Rpc::RPC_C_LISTEN_MAX_CALLS_DEFAULT;
use windows_sys::Win32::System::Rpc::RPC_C_PROTSEQ_MAX_REQS_DEFAULT;
use windows_sys::Win32::System::Rpc::RPC_S_NOT_LISTENING;
use windows_sys::Win32::System::Rpc::RPC_S_OK;
use windows_sys::Win32::System::Rpc::RPC_STATUS;
use windows_sys::Win32::System::Rpc::RpcMgmtStopServerListening;
use windows_sys::Win32::System::Rpc::RpcServerListen;
use windows_sys::Win32::System::Rpc::RpcServerRegisterIf3;
use windows_sys::Win32::System::Rpc::RpcServerUnregisterIf;
use windows_sys::Win32::System::Rpc::RpcServerUseProtseqEpW;
use windows_sys::core::BOOL;

pub const PROTOCOL_SEQUENCE: &U16CStr = u16cstr!("ncalrpc");
pub const ENDPOINT: &U16CStr = u16cstr!("IGVM_AGENT_RPC_SERVER");

pub type RpcInterfaceHandle = *mut c_void;

// SAFETY: The MIDL-generated server stub (compiled by build.rs) defines this
// interface handle with type `RPC_IF_HANDLE` (a pointer). It is initialized
// statically and never modified, so reading it is safe.
unsafe extern "C" {
    pub safe static IGVmAgentRpcApi_v1_0_s_ifspec: RpcInterfaceHandle;
}

/// Security callback that accepts every client.
extern "system" fn rpc_bind_callback(_context: *const c_void, _uuid: *const c_void) -> RPC_STATUS {
    tracing::debug!("rpc_bind_callback invoked");
    RPC_S_OK
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Console control handler that stops the RPC server on interruption.
extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
            if !STOP_REQUESTED.swap(true, Ordering::SeqCst) {
                tracing::info!("console control signal {ctrl_type} received; requesting shutdown");
                // SAFETY: A null binding handle requests that this process's
                // own server stop listening; it is safe to call from any
                // thread, including when not listening.
                let status = unsafe { RpcMgmtStopServerListening(ptr::null_mut()) };
                if status != RPC_S_OK && status != RPC_S_NOT_LISTENING {
                    tracing::error!("RpcMgmtStopServerListening failed: {status}");
                }
            }
            TRUE
        }
        _ => FALSE,
    }
}

struct ConsoleHandlerGuard;

impl ConsoleHandlerGuard {
    fn register() -> Result<Self, String> {
        // SAFETY: `console_ctrl_handler` is a `'static` function with the
        // signature required for a console control handler.
        unsafe {
            if SetConsoleCtrlHandler(Some(console_ctrl_handler), TRUE) == 0 {
                return Err("SetConsoleCtrlHandler failed".to_owned());
            }
        }
        tracing::info!("console control handler registered");

        Ok(Self)
    }
}

impl Drop for ConsoleHandlerGuard {
    fn drop(&mut self) {
        // SAFETY: Removes the handler registered by `register`; this takes no
        // pointers other than the handler function itself.
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), FALSE);
        }
    }
}

fn register_protocol_and_interface() -> Result<(), String> {
    tracing::info!(
        protocol = %PROTOCOL_SEQUENCE.display(),
        endpoint = %ENDPOINT.display(),
        "registering RPC protocol"
    );

    // SAFETY: The protocol sequence and endpoint are `'static` NUL-terminated
    // UTF-16 strings, and a null security descriptor selects the default.
    let status = unsafe {
        RpcServerUseProtseqEpW(
            PROTOCOL_SEQUENCE.as_ptr(),
            RPC_C_PROTSEQ_MAX_REQS_DEFAULT,
            ENDPOINT.as_ptr(),
            ptr::null_mut(),
        )
    };

    if status != RPC_S_OK {
        tracing::error!(status = status, "RpcServerUseProtseqEpW failed");
        return Err(format!("RpcServerUseProtseqEpW failed: {status}"));
    }

    tracing::info!("RPC protocol bound successfully");

    // SAFETY: The interface handle is the MIDL-generated server interface,
    // whose manager routines are the `export_name` handlers in this crate. Null
    // type UUID/manager EPV select the stub's defaults, `rpc_bind_callback` is
    // a `'static` callback with the required signature, and a null security
    // descriptor selects the default.
    let status = unsafe {
        RpcServerRegisterIf3(
            IGVmAgentRpcApi_v1_0_s_ifspec,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            RPC_C_LISTEN_MAX_CALLS_DEFAULT,
            0,
            Some(rpc_bind_callback),
            ptr::null_mut(),
        )
    };
    if status != RPC_S_OK {
        tracing::error!(status = status, "RpcServerRegisterIf3 failed");
        return Err(format!("RpcServerRegisterIf3 failed: {status}"));
    }

    tracing::info!("RPC interface registered");
    Ok(())
}

fn unregister_interface() {
    // SAFETY: Unregisters the interface registered by
    // `register_protocol_and_interface`; the null manager type UUID matches
    // its registration, and 0 means don't wait for calls to complete.
    unsafe {
        RpcServerUnregisterIf(IGVmAgentRpcApi_v1_0_s_ifspec, ptr::null_mut(), 0);
    }
    tracing::info!("RPC interface unregistered");
}

/// Run the IGVM agent RPC server until it is interrupted.
pub fn run_server() -> Result<(), String> {
    tracing::info!("starting IGVM agent RPC server");
    register_protocol_and_interface()?;
    let _handler = ConsoleHandlerGuard::register()?;

    // Close stdout to signal that the server is ready to accept connections.
    // The test harness waits for stdout EOF before proceeding.
    // We must close the actual file descriptor, not just drop the Rust handle.
    // SAFETY: GetStdHandle has no preconditions. The process's standard
    // output handle is cleared before it is closed so that later stdout writes
    // (which look the handle up each time) are discarded instead of using a
    // closed or reused handle value; after that nothing else refers to it.
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::GetStdHandle;
        use windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE;
        use windows_sys::Win32::System::Console::SetStdHandle;
        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if !stdout_handle.is_null() && stdout_handle != INVALID_HANDLE_VALUE {
            SetStdHandle(STD_OUTPUT_HANDLE, ptr::null_mut());
            CloseHandle(stdout_handle);
            tracing::info!("closed stdout to signal readiness");
        }
    }

    // SAFETY: Interfaces are registered above; this blocks until
    // `RpcMgmtStopServerListening` is called.
    let listen_status = unsafe { RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, 0) };

    unregister_interface();

    if listen_status != RPC_S_OK {
        tracing::error!(status = listen_status, "RpcServerListen failed");
        return Err(format!("RpcServerListen failed: {listen_status}"));
    }

    tracing::info!("IGVM agent RPC server stopped cleanly");

    Ok(())
}
