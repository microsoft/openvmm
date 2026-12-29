// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `vmservice` calls made by the actor and by state queries, and the wait
//! for `openvmm.exe` to exit.

use super::RPC_CALL_TIMEOUT;
use super::RPC_CONNECT_TIMEOUT;
use super::SHUTDOWN_WAIT_TIMEOUT;
use super::actor::ActorInit;
use super::types::OpFailure;
use super::types::QueryError;
use super::types::RpcError;
use super::types::VmState;
use crate::config::GuestPowerOp;
use crate::error::ErrorChain;
use crate::trace::VmTrace;
use crate::win32;
use futures::future::Either;
use mesh_rpc::Client;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::Process;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Waits at most `timeout` for `call`.
///
/// `mesh_rpc` enforces a call timeout only until the connection is up. After
/// that it sends the deadline to `openvmm.exe` and waits for the reply, so a
/// hung `openvmm.exe` blocks the call forever. Calls outside an operation,
/// which `actor::with_op_timeout` does not bound, use this function.
pub(super) async fn call_with_timeout<T: 'static + Send>(
    driver: &DefaultDriver,
    call: mesh_rpc::client::Call<T>,
    timeout: Duration,
) -> Result<T, mesh_rpc::service::Status> {
    let mut timer = PolledTimer::new(driver);
    let call = std::pin::pin!(call);
    let sleep = std::pin::pin!(timer.sleep(timeout));
    match futures::future::select(call, sleep).await {
        Either::Left((res, _)) => res,
        Either::Right(_) => Err(mesh_rpc::service::Status {
            code: mesh_rpc::service::Code::DeadlineExceeded as i32,
            message: format!("no reply within {timeout:?}"),
            details: Vec::new(),
        }),
    }
}

/// Makes a `vmservice` call that takes and returns nothing.
pub(super) async fn call_empty<F>(
    client: Arc<Client>,
    rpc_fn: F,
    name: &'static str,
) -> Result<(), OpFailure>
where
    F: FnOnce((), mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) -> vmservice::Vm,
{
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(rpc_fn, ())
        .await
        .map_err(|status| RpcError::new(name, status).into())
}

/// Waits for `openvmm.exe` to serve `vmservice`, then creates the VM.
pub(super) async fn initialize_vm(
    client: Arc<Client>,
    create_req: vmservice::CreateVmRequest,
    trace: Arc<VmTrace>,
) -> Result<(), OpFailure> {
    let caps = client
        .call()
        .timeout(Some(RPC_CONNECT_TIMEOUT))
        .wait_ready(true)
        .start(vmservice::Vm::CapabilitiesVm, ())
        .await
        .map_err(|status| RpcError::new("CapabilitiesVM", status))?;
    trace.info(format_args!(
        "CapabilitiesVM succeeded, supported_guest_os={:?}",
        caps.supported_guest_os
    ));
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::CreateVm, create_req)
        .await
        .map_err(|status| RpcError::new("CreateVM", status))?;
    trace.info("CreateVM succeeded; VM is initialized and ready for Start");
    Ok(())
}

/// Asks the guest, through the shutdown integration component, to power off,
/// reboot, or hibernate.
pub(super) async fn guest_shutdown(
    client: Arc<Client>,
    operation: GuestPowerOp,
    force: bool,
) -> Result<(), OpFailure> {
    let proto_op = match operation {
        GuestPowerOp::PowerOff => vmservice::shutdown_vm_request::Operation::PowerOff,
        GuestPowerOp::Reboot => vmservice::shutdown_vm_request::Operation::Reboot,
        GuestPowerOp::Hibernate => vmservice::shutdown_vm_request::Operation::Hibernate,
    };
    let req = vmservice::ShutdownVmRequest {
        mechanism: vmservice::shutdown_vm_request::Mechanism::HypervIc as i32,
        force,
        operation: proto_op as i32,
    };
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::ShutdownVm, req)
        .await
        .map_err(|status| OpFailure::GuestShutdown { operation, status })
}

/// Requests an ACPI shutdown, waits for the guest to halt, then tears down
/// the VM. Skips the ACPI request if the guest has already halted.
pub(super) async fn graceful_shutdown(
    client: Arc<Client>,
    driver: DefaultDriver,
    halted: mesh::OneshotReceiver<()>,
    trace: Arc<VmTrace>,
    teardown_issued: Arc<AtomicBool>,
) -> Result<(), OpFailure> {
    let halted = match poll_halt(halted).await {
        HaltPoll::Halted => return teardown_vm(&client, &trace, &teardown_issued).await,
        HaltPoll::WatcherEnded => return Err(OpFailure::HaltWatcherEnded),
        HaltPoll::Pending(halted) => halted,
    };

    if let Err(status) = request_acpi_shutdown(&client).await {
        if status.code == mesh_rpc::service::Code::FailedPrecondition as i32 {
            match poll_halt(halted).await {
                HaltPoll::Halted => {
                    return teardown_vm(&client, &trace, &teardown_issued).await;
                }
                HaltPoll::WatcherEnded => return Err(OpFailure::HaltWatcherEnded),
                HaltPoll::Pending(_) => {}
            }
        }
        return Err(RpcError::new("ACPI ShutdownVM", status).into());
    }

    wait_for_guest_halt(&driver, halted).await?;
    teardown_vm(&client, &trace, &teardown_issued).await
}

enum HaltPoll {
    Halted,
    WatcherEnded,
    Pending(mesh::OneshotReceiver<()>),
}

async fn poll_halt(halted: mesh::OneshotReceiver<()>) -> HaltPoll {
    match futures::future::select(halted, std::future::ready(())).await {
        Either::Left((Ok(()), _)) => HaltPoll::Halted,
        Either::Left((Err(_), _)) => HaltPoll::WatcherEnded,
        Either::Right(((), halted)) => HaltPoll::Pending(halted),
    }
}

async fn request_acpi_shutdown(client: &Client) -> Result<(), mesh_rpc::service::Status> {
    let req = vmservice::ShutdownVmRequest {
        mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
        force: false,
        operation: vmservice::shutdown_vm_request::Operation::PowerOff as i32,
    };
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::ShutdownVm, req)
        .await
}

async fn wait_for_guest_halt(
    driver: &DefaultDriver,
    halted: mesh::OneshotReceiver<()>,
) -> Result<(), OpFailure> {
    let mut timer = PolledTimer::new(driver);
    let halted = std::pin::pin!(halted);
    let sleep = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
    match futures::future::select(halted, sleep).await {
        Either::Left((Ok(()), _)) => {}
        Either::Left((Err(_), _)) => return Err(OpFailure::HaltWatcherEnded),
        Either::Right(_) => return Err(OpFailure::HaltTimedOut),
    }
    Ok(())
}

/// Tears down the VM. A failure fails the stop operation, and the worker
/// keeps the VM and its switch ports so a later stop can retry.
///
/// `openvmm.exe` rejects `TeardownVM` when it has no VM, and it finishes a
/// teardown even when the reply is lost or the call is cancelled. So when
/// `TeardownVM` fails, the VM state decides: a VM that is already gone counts
/// as torn down, which lets a retried stop succeed.
///
/// Sets `issued` before sending `TeardownVM`, so the actor knows that a VM
/// found gone later was torn down on request. Clears it if the VM is still
/// present after `TeardownVM` failed: `openvmm.exe` handles a connection's
/// requests in order and finishes `TeardownVM` before reading the next one,
/// so that request can no longer take effect. If the state is unknown,
/// `issued` stays set.
pub(super) async fn teardown_vm(
    client: &Client,
    trace: &VmTrace,
    issued: &AtomicBool,
) -> Result<(), OpFailure> {
    trace.info("TeardownVM");
    issued.store(true, Ordering::Release);
    let status = match client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::TeardownVm, ())
        .await
    {
        Ok(()) => return Ok(()),
        Err(status) => status,
    };
    let props = client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(
            vmservice::Vm::PropertiesVm,
            vmservice::PropertiesVmRequest { types: Vec::new() },
        )
        .await;
    if let Ok(props) = props {
        if matches!(
            VmState::from_rpc_value(props.state),
            Ok(VmState::Uninitialized)
        ) {
            trace.info(format_args!(
                "TeardownVM failed but the VM is already torn down: {}",
                status.message
            ));
            return Ok(());
        }
        issued.store(false, Ordering::Release);
    }
    Err(RpcError::new("TeardownVM", status).into())
}

/// Connection used for VM state queries, so they do not queue behind state
/// operations on the worker actor.
///
/// This only partly matches vmwp, which serves queries on threads separate
/// from its ordered state dispatcher. `openvmm.exe` handles requests from all
/// connections one at a time, and finishes some, such as `CreateVM`,
/// `PauseVM`, `ResumeVM` and `TeardownVM`, before reading the next request. A
/// query sent during one of those waits for it, bounded by `RPC_CALL_TIMEOUT`.
pub(super) struct QueryClient {
    client: Client,
    driver: DefaultDriver,
    trace: Arc<VmTrace>,
}

impl QueryClient {
    /// Opens a second connection to the worker's endpoint for queries.
    pub(super) fn new(driver: &DefaultDriver, init: &ActorInit) -> Arc<Self> {
        Arc::new(Self {
            client: init.runtime.endpoint().client(driver),
            driver: driver.clone(),
            trace: init.trace.clone(),
        })
    }

    /// Traces a failed query and returns `res` unchanged.
    pub(super) fn record_error<T, E: std::error::Error + 'static>(
        &self,
        res: Result<T, E>,
    ) -> Result<T, E> {
        if let Err(err) = &res {
            self.trace.error(ErrorChain(err));
        }
        res
    }

    /// Returns the VM state, or an error if `openvmm.exe` has exited.
    pub(super) async fn query_state(
        &self,
        process: Option<&OwnedHandle>,
    ) -> Result<VmState, QueryError> {
        if let Some(process) = process {
            if win32::try_get_exit_code(process.as_handle())
                .map_err(QueryError::ExitStatus)?
                .is_some()
            {
                return Err(QueryError::ProcessExited);
            }
        }
        read_vm_state(&self.client, &self.driver).await
    }
}

/// Reads the VM state with `PropertiesVM`.
async fn read_vm_state(client: &Client, driver: &DefaultDriver) -> Result<VmState, QueryError> {
    let call = client.call().timeout(Some(RPC_CALL_TIMEOUT)).start(
        vmservice::Vm::PropertiesVm,
        vmservice::PropertiesVmRequest { types: Vec::new() },
    );
    let props = call_with_timeout(driver, call, RPC_CALL_TIMEOUT)
        .await
        .map_err(|status| RpcError::new("PropertiesVM", status))?;
    VmState::from_rpc_value(props.state)
}

/// Waits `delay`, then reads the VM state.
pub(super) async fn probe_vm_state(
    client: Arc<Client>,
    driver: DefaultDriver,
    delay: Duration,
) -> Result<VmState, QueryError> {
    PolledTimer::new(&driver).sleep(delay).await;
    read_vm_state(&client, &driver).await
}

/// Waits up to `timeout` for `openvmm.exe` to exit, then kills it and waits
/// up to `timeout` again. Returns whether the process has exited.
pub(super) async fn wait_or_kill_process_async(
    driver: &DefaultDriver,
    mut process_wait: PolledWait<Process>,
    timeout: Duration,
    trace: &VmTrace,
) -> bool {
    let mut timer = PolledTimer::new(driver);
    if wait_with_timeout(&mut timer, &mut process_wait, timeout).await {
        return true;
    }
    trace.warn("openvmm.exe did not exit within timeout; killing");
    if let Err(err) = process_wait.get().kill(1) {
        trace.warn(format_args!("failed to kill openvmm.exe: {err}"));
    }
    let exited = wait_with_timeout(&mut timer, &mut process_wait, timeout).await;
    if !exited {
        trace.warn("openvmm.exe did not exit after being killed");
    }
    exited
}

async fn wait_with_timeout(
    timer: &mut PolledTimer,
    process_wait: &mut PolledWait<Process>,
    timeout: Duration,
) -> bool {
    let wait_fut = std::pin::pin!(process_wait.wait());
    let timeout_fut = std::pin::pin!(timer.sleep(timeout));
    matches!(
        futures::future::select(wait_fut, timeout_fut).await,
        Either::Left(_)
    )
}
