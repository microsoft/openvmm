// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Operations, VM states, events, and errors shared by the worker, its
//! actor, and the ABI layer.

use super::OP_TIMEOUT_SLACK;
use super::RPC_CALL_TIMEOUT;
use super::RPC_CONNECT_TIMEOUT;
use super::SHUTDOWN_WAIT_TIMEOUT;
use crate::config::GuestPowerOp;
use crate::error::ErrorChain;
use crate::trace::VmTrace;
use crate::win32;
use mesh::rpc::PendingRpc;
use openvmm_ttrpc_vmservice as vmservice;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::ready;
use std::time::Duration;
use thiserror::Error;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::ERROR_NOT_READY;
use windows_sys::Win32::Foundation::ERROR_PROCESS_ABORTED;
use windows_sys::Win32::Foundation::ERROR_TIMEOUT;
use windows_sys::core::HRESULT;

/// High-level VM lifecycle state mirrored from `vmservice::VmState`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum VmState {
    /// VM has not yet been created or has been torn down.
    Uninitialized,
    /// VM is created/paused and not executing vCPUs.
    Paused,
    /// VM vCPUs are actively executing.
    Running,
    /// VM halted (guest power-off, crash, or watchdog).
    Halted,
}

impl From<vmservice::VmState> for VmState {
    fn from(state: vmservice::VmState) -> Self {
        match state {
            vmservice::VmState::Uninitialized => Self::Uninitialized,
            vmservice::VmState::Paused => Self::Paused,
            vmservice::VmState::Running => Self::Running,
            vmservice::VmState::Halted => Self::Halted,
        }
    }
}

impl VmState {
    /// Converts the raw `state` field of a `PropertiesVM` reply.
    pub(super) fn from_rpc_value(value: i32) -> Result<Self, QueryError> {
        let proto_state =
            vmservice::VmState::from_i32(value).ok_or(QueryError::UnknownState(value))?;
        Ok(Self::from(proto_state))
    }
}

/// Adapter-assigned identifier of an accepted state operation.
pub type OpId = u64;

/// State-changing operation executed in order by the per-VM actor.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum WorkerOp {
    /// Connects to `openvmm.exe` and creates the configured VM in a paused state.
    Initialize,
    /// Starts (or resumes from the initial paused state) the VM via `ResumeVM`.
    Start,
    /// Pauses the running VM via `PauseVM`.
    Pause,
    /// Resumes the paused VM via `ResumeVM`.
    Resume,
    /// Requests cooperative ACPI shutdown, waits for the guest to halt, then
    /// tears down the VM. Tears down immediately when `force` is `true`.
    ///
    /// When `force` is `false`, rejection or timeout fails the operation
    /// without tearing down so the caller can decide whether to escalate.
    Shutdown {
        /// Skip the cooperative ACPI request and tear down immediately.
        force: bool,
    },
    /// Invokes the Hyper-V Shutdown Integration Component for a cooperative
    /// guest power-off, reboot, or hibernate without tearing down the worker.
    GuestShutdown {
        /// Guest power operation to request.
        operation: GuestPowerOp,
        /// Sets the Shutdown IC's force flag, whose meaning is up to the
        /// guest.
        force: bool,
    },
    /// Tears down the VM via `TeardownVM`; `openvmm.exe` stays alive until
    /// the worker is destroyed.
    PowerOff,
}

impl WorkerOp {
    /// Returns the operation name used in errors and traces.
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Initialize => "Initialize",
            Self::Start => "Start",
            Self::Pause => "Pause",
            Self::Resume => "Resume",
            Self::Shutdown { force: false } => "Shutdown",
            Self::Shutdown { force: true } => "Shutdown(force)",
            Self::GuestShutdown { .. } => "GuestShutdown",
            Self::PowerOff => "PowerOff",
        }
    }

    /// Upper bound for the whole operation, including every RPC it issues.
    pub(super) fn timeout(&self) -> Duration {
        match self {
            Self::Initialize => RPC_CONNECT_TIMEOUT + RPC_CALL_TIMEOUT,
            Self::Shutdown { force: false } => SHUTDOWN_WAIT_TIMEOUT + 2 * RPC_CALL_TIMEOUT,
            _ => RPC_CALL_TIMEOUT + OP_TIMEOUT_SLACK,
        }
    }

    /// Operations after which a guest halt is expected and not reported.
    pub(super) fn stops_vm(&self) -> bool {
        matches!(self, Self::Shutdown { .. } | Self::PowerOff)
    }
}

/// Unsolicited worker event kinds.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum WorkerEventKind {
    /// The guest halted on its own, or during a host-requested stop that failed.
    GuestHalted,
    /// `openvmm.exe` exited while the worker was still in use. The worker
    /// terminates it when its VM fails.
    WorkerExited {
        /// Process exit code, if it could be read.
        exit_code: Option<u32>,
    },
}

/// Unsolicited worker event, ordered with operation completions by
/// `sequence`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WorkerEvent {
    /// Actor-assigned sequence number shared with [`OpCompletion::sequence`].
    pub sequence: u64,
    /// What happened.
    pub kind: WorkerEventKind,
}

/// Successful completion of an accepted operation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct OpCompletion {
    /// Actor-assigned sequence number shared with [`WorkerEvent::sequence`].
    /// A host state cache must not let an older value overwrite a newer one.
    pub sequence: u64,
}

/// Host callback for unsolicited worker events. Invoked from a forwarding
/// task on the worker's IOCP thread, never from the actor itself.
pub type WorkerEventCallback = Arc<dyn Fn(WorkerEvent) + Send + Sync>;

/// Failure of an accepted operation. [`OpError::hr`] gives the HRESULT
/// reported to the host.
#[derive(Debug, Error)]
pub enum OpError {
    /// The operation was cancelled, or the worker stopped it.
    #[error("operation {op_id} ({op}) aborted: {reason}")]
    Aborted {
        op_id: OpId,
        op: &'static str,
        reason: AbortReason,
    },
    /// The actor ended without completing the operation.
    #[error("operation {op_id}: OpenVMM worker actor ended before completing the operation")]
    ActorEnded { op_id: OpId },
    /// The worker's state does not allow the operation.
    #[error("operation {op_id} ({op}) rejected")]
    Rejected {
        op_id: OpId,
        op: &'static str,
        #[source]
        source: OpRejected,
    },
    /// The operation ran and failed.
    #[error("operation {op_id} ({op}) failed")]
    Failed {
        op_id: OpId,
        op: &'static str,
        #[source]
        source: OpFailure,
    },
}

impl OpError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        match self {
            Self::Aborted { reason, .. } => reason.hr(),
            Self::ActorEnded { .. } => E_ABORT,
            Self::Rejected { source, .. } => source.hr(),
            Self::Failed { source, .. } => source.hr(),
        }
    }
}

/// Why the actor stopped an operation before it finished.
#[derive(Debug, Copy, Clone)]
pub enum AbortReason {
    Cancelled,
    Destroyed,
    ProcessExited(ExitCode),
}

impl AbortReason {
    fn hr(&self) -> HRESULT {
        match self {
            Self::Cancelled | Self::Destroyed => E_ABORT,
            Self::ProcessExited(_) => win32::hr_from_win32(ERROR_PROCESS_ABORTED),
        }
    }
}

impl fmt::Display for AbortReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("cancelled"),
            Self::Destroyed => f.write_str("worker is being destroyed"),
            Self::ProcessExited(code) => write!(f, "openvmm.exe exited (exit code: {code})"),
        }
    }
}

/// `openvmm.exe` exit code, if it could be read.
#[derive(Debug, Copy, Clone)]
pub struct ExitCode(pub Option<u32>);

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(code) => write!(f, "0x{code:x} ({code})"),
            None => f.write_str("unknown"),
        }
    }
}

/// Why the actor rejected an operation without running it.
#[derive(Debug, Error)]
pub enum OpRejected {
    #[error("openvmm.exe worker process has exited")]
    ProcessExited,
    #[error("VM has not been initialized")]
    NotInitialized,
    #[error("VM is already initialized")]
    AlreadyInitialized,
    #[error("VM has already been torn down")]
    TornDown,
    #[error("guest halt watcher is not running")]
    NoHaltWatcher,
    #[error("guest has halted")]
    Halted,
}

impl OpRejected {
    fn hr(&self) -> HRESULT {
        match self {
            Self::ProcessExited => win32::hr_from_win32(ERROR_PROCESS_ABORTED),
            _ => win32::hr_from_win32(ERROR_INVALID_STATE),
        }
    }
}

/// Why a running operation failed.
#[derive(Debug, Error)]
pub enum OpFailure {
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("Hyper-V IC ShutdownVM({operation:?}) failed: {status:?}")]
    GuestShutdown {
        operation: GuestPowerOp,
        status: mesh_rpc::service::Status,
    },
    #[error("guest halt watcher ended during ACPI shutdown")]
    HaltWatcherEnded,
    #[error("guest did not halt within ACPI shutdown timeout")]
    HaltTimedOut,
    #[error("timed out after {}s", .0.as_secs())]
    TimedOut(Duration),
}

impl OpFailure {
    /// Returns whether `openvmm.exe` answered the request with an error.
    /// A lost connection or an expired deadline leaves it unknown whether
    /// the server acted on the request.
    pub(super) fn is_server_rejection(&self) -> bool {
        use mesh_rpc::service::Code;
        match self {
            Self::Rpc(err) => {
                err.status.code != Code::Unavailable as i32
                    && err.status.code != Code::DeadlineExceeded as i32
            }
            _ => false,
        }
    }

    fn hr(&self) -> HRESULT {
        match self {
            Self::TimedOut(_) => win32::hr_from_win32(ERROR_TIMEOUT),
            // `openvmm.exe` returns FailedPrecondition when the guest cannot
            // take the request, for example before its Shutdown IC connects.
            // The Hyper-V worker reports this case as E_NOTREADY, so the host
            // may retry later.
            Self::GuestShutdown { status, .. }
                if status.code == mesh_rpc::service::Code::FailedPrecondition as i32 =>
            {
                win32::hr_from_win32(ERROR_NOT_READY)
            }
            _ => win32::hr_from_error(self),
        }
    }
}

/// A `vmservice` call that `openvmm.exe` failed or did not answer.
#[derive(Debug, Error)]
#[error("{rpc} failed: {status:?}")]
pub struct RpcError {
    rpc: &'static str,
    status: mesh_rpc::service::Status,
}

impl RpcError {
    /// Wraps the `status` returned by the `rpc` call.
    pub(super) fn new(rpc: &'static str, status: mesh_rpc::service::Status) -> Self {
        Self { rpc, status }
    }
}

/// Why a VM state query failed.
#[derive(Debug, Error)]
pub enum QueryError {
    #[error("openvmm.exe worker process has exited")]
    ProcessExited,
    #[error("failed to read openvmm.exe exit status")]
    ExitStatus(#[source] io::Error),
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("PropertiesVM returned unknown VM state: {0}")]
    UnknownState(i32),
}

/// Why a worker handle could not be duplicated.
#[derive(Debug, Error)]
pub enum HandleError {
    #[error("worker {0} handle is not available")]
    Unavailable(&'static str),
    #[error("DuplicateHandle failed for worker {what}")]
    Duplicate {
        what: &'static str,
        #[source]
        source: io::Error,
    },
}

impl HandleError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        win32::hr_from_error(self)
    }
}

/// Result of an accepted operation; resolves when the actor completes it.
#[must_use]
pub struct PendingOp {
    pub(super) op_id: OpId,
    pub(super) rpc: PendingRpc<Result<u64, OpError>>,
    pub(super) trace: Arc<VmTrace>,
}

impl Future for PendingOp {
    type Output = Result<OpCompletion, OpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let res = ready!(Pin::new(&mut this.rpc).poll(cx));
        Poll::Ready(match res {
            Ok(Ok(sequence)) => Ok(OpCompletion { sequence }),
            Ok(Err(err)) => Err(err),
            Err(_) => {
                // The actor did not complete this operation, so it did not
                // trace the failure.
                let err = OpError::ActorEnded { op_id: this.op_id };
                this.trace.error(ErrorChain(&err));
                Err(err)
            }
        })
    }
}
