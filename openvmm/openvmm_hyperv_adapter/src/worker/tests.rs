// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit and integration-style tests for the OpenVMM worker actor.

use super::endpoint::MAX_AF_UNIX_PATH_BYTES;
use super::endpoint::RpcEndpoint;
use super::launch::WorkerLogPaths;
use super::launch::generate_nonce_hex;
use super::launch::resolve_serial_pipe_role;
use super::*;
use crate::config::GuestPowerOp;
use crate::config::SerialPipeMode;
use crate::config::SerialPipeRole;
use crate::context::tests::test_trace;
use crate::win32::hr_from_win32;
use futures::Future;
use futures::StreamExt as _;
use futures::executor::block_on;
use mesh_rpc::Client;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultPool;
use pal_async::task::Spawn as _;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::Context;
use test_with_tracing::test;
use unix_socket::UnixListener;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::ERROR_NOT_READY;
use windows_sys::Win32::Foundation::ERROR_PROCESS_ABORTED;

struct TtrpcHarness {
    client: Client,
    cancel_send: mesh::OneshotSender<()>,
    server_task: Task<()>,
    handler_task: Task<()>,
    driver: DefaultDriver,
    pool_thread: std::thread::JoinHandle<()>,
    _tempdir: tempfile::TempDir,
}

impl TtrpcHarness {
    fn start() -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let socket_path = tempdir.path().join("test-vmservice.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
        let (pool_thread, driver) = DefaultPool::spawn_on_thread("ttrpc-test-pool");
        let mut server = mesh_rpc::Server::new();
        let mut service_recv = server.add_service::<vmservice::Vm>();
        let (cancel_send, cancel_recv) = mesh::oneshot();
        let run_driver = driver.clone();
        let server_task = driver.spawn("mock-vmservice-server", async move {
            let _ = server.run(&run_driver, listener, cancel_recv).await;
        });
        let handler_task = driver.spawn("mock-vmservice-handler", async move {
            let mut state = vmservice::VmState::Uninitialized;
            while let Some((_ctx, req)) = service_recv.next().await {
                if !handle_vmservice_request(req, &mut state) {
                    break;
                }
            }
        });
        let client = RpcEndpoint::from_socket_path(socket_path).client(&driver);

        Self {
            client,
            cancel_send,
            server_task,
            handler_task,
            driver,
            pool_thread,
            _tempdir: tempdir,
        }
    }

    fn shutdown(self) {
        block_on(self.client.shutdown());
        self.cancel_send.send(());
        block_on(self.server_task);
        block_on(self.handler_task);
        drop(self.driver);
        self.pool_thread.join().expect("join pool thread");
    }
}

fn handle_vmservice_request(req: vmservice::Vm, state: &mut vmservice::VmState) -> bool {
    match req {
        vmservice::Vm::CapabilitiesVm((), resp) => {
            resp.send(Ok(vmservice::CapabilitiesVmResponse {
                supported_resources: vec![],
                supported_guest_os: vec![
                    vmservice::capabilities_vm_response::SupportedGuestOs::Linux as i32,
                ],
            }));
        }
        req @ (vmservice::Vm::CreateVm(_, _)
        | vmservice::Vm::ResumeVm((), _)
        | vmservice::Vm::PauseVm((), _)
        | vmservice::Vm::PropertiesVm(_, _)
        | vmservice::Vm::TeardownVm((), _)) => handle_vmservice_state_request(req, state),
        vmservice::Vm::Quit((), resp) => {
            resp.send(Ok(()));
            return false;
        }
        _ => {}
    }
    true
}

fn handle_vmservice_state_request(req: vmservice::Vm, state: &mut vmservice::VmState) {
    match req {
        vmservice::Vm::CreateVm(_req, resp) => {
            *state = vmservice::VmState::Paused;
            resp.send(Ok(()));
        }
        vmservice::Vm::ResumeVm((), resp) => {
            *state = vmservice::VmState::Running;
            resp.send(Ok(()));
        }
        vmservice::Vm::PauseVm((), resp) => {
            *state = vmservice::VmState::Paused;
            resp.send(Ok(()));
        }
        vmservice::Vm::PropertiesVm(_req, resp) => {
            resp.send(Ok(vmservice::PropertiesVmResponse {
                state: *state as i32,
                ..Default::default()
            }));
        }
        vmservice::Vm::TeardownVm((), resp) => {
            *state = vmservice::VmState::Uninitialized;
            resp.send(Ok(()));
        }
        _ => unreachable!("only state requests are dispatched here"),
    }
}

fn query_capabilities(client: &Client) {
    let caps = block_on(
        client
            .call()
            .timeout(Some(Duration::from_secs(5)))
            .wait_ready(true)
            .start(vmservice::Vm::CapabilitiesVm, ()),
    )
    .expect("CapabilitiesVm");
    assert_eq!(caps.supported_guest_os.len(), 1);
}

fn create_test_vm(client: &Client) {
    block_on(client.call().start(
        vmservice::Vm::CreateVm,
        vmservice::CreateVmRequest::default(),
    ))
    .expect("CreateVm");
}

fn resume_and_check_state(client: &Client) {
    block_on(client.call().start(vmservice::Vm::ResumeVm, ())).expect("ResumeVm");
    let props = block_on(client.call().start(
        vmservice::Vm::PropertiesVm,
        vmservice::PropertiesVmRequest { types: Vec::new() },
    ))
    .expect("PropertiesVm");
    assert_eq!(props.state, vmservice::VmState::Running as i32);
}

fn pause_teardown_and_quit(client: &Client) {
    block_on(client.call().start(vmservice::Vm::PauseVm, ())).expect("PauseVm");
    block_on(client.call().start(vmservice::Vm::TeardownVm, ())).expect("TeardownVm");
    block_on(client.call().start(vmservice::Vm::Quit, ())).expect("Quit");
}

// Test: The TTRPC client sends and receives VM lifecycle RPCs.
// Expected: Capabilities, state changes, teardown, and Quit all complete.
#[test]
fn ttrpc_client_roundtrips_vmservice_rpcs() {
    let harness = TtrpcHarness::start();
    query_capabilities(&harness.client);
    create_test_vm(&harness.client);
    resume_and_check_state(&harness.client);
    pause_teardown_and_quit(&harness.client);
    harness.shutdown();
}

// Test: The worker receives an unknown VM state value.
// Expected: The value is reported as an error instead of being treated as
// `Uninitialized`.
#[test]
fn unknown_vm_state_value_is_rejected() {
    let err = VmState::from_rpc_value(i32::MAX).expect_err("unknown state must fail");

    assert_eq!(
        err.to_string(),
        format!("PropertiesVM returned unknown VM state: {}", i32::MAX)
    );
}

const LOG_TEST_DIRECTORY: &str = r"C:\logs";
const LOG_TEST_VM_ID: &str = "11111111-2222-3333-4444-555555555555";

// Test: Two launches of the same VM build their log paths.
// Expected: Each launch gets its own worker log in the log directory, and
// each log name contains the VM ID.
#[test]
fn each_launch_gets_its_own_worker_log() {
    let directory = Path::new(LOG_TEST_DIRECTORY);
    let [first, second] = [(); 2].map(|()| {
        let nonce = generate_nonce_hex().expect("nonce");
        WorkerLogPaths::new(directory, LOG_TEST_VM_ID, &nonce).worker_log_path
    });
    assert_ne!(first, second);
    for path in [first, second] {
        assert_eq!(path.parent(), Some(directory));
        let name = path.file_name().and_then(OsStr::to_str).expect("name");
        assert!(name.contains(LOG_TEST_VM_ID), "{name}");
    }
}

// Test: The client retries connection attempts while the server is starting.
// Expected: A capability request succeeds after the delayed server binds.
#[test]
fn ttrpc_client_retries_until_delayed_server_binds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("delayed-vmservice.sock");
    let (pool_thread, driver) = DefaultPool::spawn_on_thread("ttrpc-retry-test-pool");
    let client = RpcEndpoint::from_socket_path(sock_path.clone()).client(&driver);
    let (start_send, start_recv) = std::sync::mpsc::channel();
    let (server_cancel_send, server_cancel_recv) = mesh::oneshot();
    let server_thread =
        spawn_delayed_server(sock_path, driver.clone(), start_recv, server_cancel_recv);
    let mut request = Box::pin(
        client
            .call()
            .timeout(Some(Duration::from_secs(3)))
            .wait_ready(true)
            .start(vmservice::Vm::CapabilitiesVm, ()),
    );
    poll_once_pending(&mut request);
    start_send.send(()).expect("signal delayed server start");
    let caps = block_on(request).expect("CapabilitiesVm should succeed after retry");
    assert!(caps.supported_guest_os.is_empty());
    let (server_task, handler_task) = server_thread.join().expect("join server starter");
    block_on(client.shutdown());
    server_cancel_send.send(());
    block_on(server_task);
    block_on(handler_task);
    drop(driver);
    pool_thread.join().expect("join pool thread");
}

fn spawn_delayed_server(
    socket_path: PathBuf,
    driver: DefaultDriver,
    start_recv: std::sync::mpsc::Receiver<()>,
    cancel_recv: mesh::OneshotReceiver<()>,
) -> std::thread::JoinHandle<(Task<()>, Task<()>)> {
    std::thread::spawn(move || {
        start_recv.recv().expect("wait for first client attempt");
        let listener = UnixListener::bind(&socket_path).expect("bind delayed unix socket");
        let mut server = mesh_rpc::Server::new();
        let mut service_recv = server.add_service::<vmservice::Vm>();
        let run_driver = driver.clone();
        let server_task = driver.spawn("delayed-server", async move {
            let _ = server.run(&run_driver, listener, cancel_recv).await;
        });
        let handler_task = driver.spawn("delayed-handler", async move {
            if let Some((_ctx, vmservice::Vm::CapabilitiesVm((), resp))) = service_recv.next().await
            {
                resp.send(Ok(vmservice::CapabilitiesVmResponse::default()));
            }
        });
        (server_task, handler_task)
    })
}

fn poll_once_pending<F: Future>(future: &mut Pin<Box<F>>) {
    let mut context = Context::from_waker(std::task::Waker::noop());
    assert!(future.as_mut().poll(&mut context).is_pending());
}

// Test: Block one VM's IOCP thread while another VM runs and shuts down.
// Expected: The second VM progresses independently on a distinct thread,
// and the first can still process requests after the second is destroyed.
#[test]
fn blocked_worker_does_not_stall_another_vm() {
    let first = test_support::MockServerHarness::start(4243, true);
    let second = test_support::MockServerHarness::start(4244, true);
    let (entered, blocked) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let timeout = Duration::from_secs(10);
    let blocker = first.worker().driver().spawn("block-first", async move {
        entered.send(std::thread::current().id()).expect("entered");
        wait.recv_timeout(timeout).is_ok()
    });
    let first_thread = blocked.recv_timeout(timeout).expect("first running");
    let second_thread = block_on(
        second
            .worker()
            .driver()
            .spawn("second", async { std::thread::current().id() }),
    );
    assert_ne!(first_thread, second_thread);
    block_on(second.worker().run(WorkerOp::Start)).expect("start second");
    assert_eq!(
        block_on(second.worker().query_state()).expect("query"),
        VmState::Running
    );
    second.shutdown_server();
    release.send(()).expect("first still blocked");
    assert!(block_on(blocker));
    block_on(first.worker().run(WorkerOp::Start)).expect("start first");
    first.shutdown_server();
}

// Test: The worker serializes lifecycle operations and waits for guest halt.
// Expected: State transitions and graceful teardown complete in order.
#[test]
fn worker_lifecycle_and_acpi_shutdown_wait_vm() {
    let mut harness = test_support::MockServerHarness::start(4242, true);
    let worker = harness.worker();
    assert_eq!(worker.process_id(), 4242);

    block_on(async {
        worker.run(WorkerOp::Start).await.expect("start");
        assert_eq!(
            worker.query_state().await.expect("query_state"),
            VmState::Running
        );

        worker.run(WorkerOp::Pause).await.expect("pause");
        assert_eq!(
            worker.query_state().await.expect("query_state"),
            VmState::Paused
        );

        worker.run(WorkerOp::Resume).await.expect("resume");
        assert_eq!(
            worker.query_state().await.expect("query_state"),
            VmState::Running
        );

        worker
            .run(WorkerOp::Shutdown { force: false })
            .await
            .expect("cooperative shutdown");
    });
    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.wait_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

    harness.destroy_worker();
    assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
    harness.shutdown_server();
}

// Test: Dropping a running worker requests VM teardown and exits the process.
// Expected: TeardownVM and Quit are each sent once.
#[test]
fn worker_drop_without_power_off_tears_down_cleanly() {
    let mut harness = test_support::MockServerHarness::start(5151, false);
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    // Destroy directly without calling power_off() first.
    harness.destroy_worker();
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
    harness.shutdown_server();
}

// Test: Destroy a worker whose openvmm.exe never answers TeardownVM or Quit.
// Expected: Destroy gives up on both calls and finishes.
#[test]
fn destroy_finishes_when_teardown_and_quit_hang() {
    let mut harness = test_support::MockServerHarness::start_hung_teardown(5353, None);
    block_on(harness.worker().run(WorkerOp::Start)).expect("start");
    let worker = harness.worker.take().expect("worker");
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        block_on(worker.destroy());
        let _ = done.send(());
    });
    // TeardownVM and Quit time out after 5 s and 2 s.
    if finished.recv_timeout(Duration::from_secs(30)).is_err() {
        // The server still holds the hung requests; do not wait for it.
        std::mem::forget(harness);
        panic!("destroy did not finish");
    }
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
    harness.shutdown_server();
}

// Test: Lifecycle operations after PowerOff are rejected.
// Expected: Each rejected operation reports ERROR_INVALID_STATE.
#[test]
fn post_power_off_lifecycle_operations_are_rejected_cleanly() {
    let mut harness = test_support::MockServerHarness::start(5252, true);
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::PowerOff)).expect("first power_off");
    // Second power_off remains cleanly idempotent.
    block_on(worker.run(WorkerOp::PowerOff)).expect("idempotent power_off");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

    // Operations requiring a created VM fail cleanly with recorded diagnostics.
    let err = block_on(worker.run(WorkerOp::Start)).expect_err("start after power off");
    assert_eq!(err.hr(), hr_from_win32(ERROR_INVALID_STATE));
    assert!(
        ErrorChain(&err)
            .to_string()
            .contains("already been torn down")
    );
    assert_rejected(worker, WorkerOp::Pause);
    assert_rejected(worker, WorkerOp::Resume);
    assert_rejected(
        worker,
        WorkerOp::GuestShutdown {
            operation: GuestPowerOp::Reboot,
            force: true,
        },
    );
    // Stopping is terminal: the VM cannot be initialized again.
    let err = block_on(worker.run(WorkerOp::Initialize)).expect_err("initialize after stop");
    assert!(
        ErrorChain(&err)
            .to_string()
            .contains("already been torn down")
    );

    harness.destroy_worker();
    harness.shutdown_server();
}

fn assert_rejected(worker: &OpenVmmWorker, op: WorkerOp) {
    let err = block_on(worker.run(op)).expect_err("operation must be rejected");
    assert_eq!(err.hr(), hr_from_win32(ERROR_INVALID_STATE));
}

// Test: Graceful shutdown after the guest has already halted.
// Expected: The adapter skips ACPI shutdown and tears down the halted VM.
#[test]
fn graceful_shutdown_after_guest_halt_tears_down_without_acpi() {
    let (tx, mut rx) = mesh::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| tx.send(event));
    let harness =
        test_support::MockServerHarness::start_with_options(6261, true, true, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    harness.trigger_guest_halt();
    assert_eq!(
        block_on(rx.next()).expect("halt event").kind,
        WorkerEventKind::GuestHalted
    );
    block_on(worker.run(WorkerOp::Shutdown { force: false })).expect("shutdown");

    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 0);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    harness.shutdown_server();
}

// Test: A rejected ACPI shutdown does not force VM teardown.
// Expected: The VM remains running until an explicit forced shutdown.
#[test]
fn graceful_shutdown_rejection_does_not_force_teardown() {
    let mut harness = test_support::MockServerHarness::start(6262, false);
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    // Graceful shutdown (force=false) must fail without calling TeardownVm.
    let err = block_on(worker.run(WorkerOp::Shutdown { force: false }))
        .expect_err("unsupported graceful shutdown");
    assert!(
        ErrorChain(&err)
            .to_string()
            .contains("acpi shutdown unsupported")
    );
    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        block_on(worker.query_state()).expect("still running"),
        VmState::Running
    );

    // Forced shutdown (force=true) explicitly tears down the VM.
    block_on(worker.run(WorkerOp::Shutdown { force: true })).expect("forced shutdown");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

    harness.destroy_worker();
    harness.shutdown_server();
}

// Test: Cancellation aborts active and queued operations without teardown.
// Expected: Both operations return E_ABORT, then PowerOff succeeds.
#[test]
fn cancel_aborts_queued_and_in_flight_ops_then_power_off_succeeds() {
    // The guest accepts ACPI shutdown but never halts, so the graceful
    // shutdown stays in flight until cancelled.
    let mut harness = test_support::MockServerHarness::start_with_options(9191, true, false, None);
    let worker = harness.worker();
    block_on(async {
        worker.run(WorkerOp::Start).await.expect("start");
        let (shutdown_id, shutdown) = worker.submit(WorkerOp::Shutdown { force: false });
        let (pause_id, pause) = worker.submit(WorkerOp::Pause);
        assert!(pause_id > shutdown_id);
        // Cancel only after openvmm.exe has accepted the ACPI request.
        wait_for_shutdown_call(&harness);

        worker.cancel(pause_id);
        worker.cancel(shutdown_id);
        assert_abort(shutdown.await);
        assert_abort(pause.await);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

        let (_, power_off) = worker.submit(WorkerOp::PowerOff);
        let first = power_off.await.expect("power off after cancel");
        // A late cancel for a completed op is a no-op.
        worker.cancel(shutdown_id);
        let (_, again) = worker.submit(WorkerOp::PowerOff);
        let second = again.await.expect("idempotent power off");
        assert!(second.sequence > first.sequence);
    });
    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    harness.destroy_worker();
    harness.shutdown_server();
}

// Test: The guest halts while Start is in flight, and the `WaitVM` reply is
// sent before the `ResumeVm` reply.
// Expected: The Start completion takes a lower sequence number than the
// GuestHalted event, so a host that orders by sequence ends with the VM
// halted.
#[test]
fn guest_halt_during_start_follows_start_completion() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_halt_on_resume(6565, Some(callback));
    let start = block_on(harness.worker().run(WorkerOp::Start)).expect("start");

    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest halt event");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    assert!(
        event.sequence > start.sequence,
        "halt #{} must follow Start #{}",
        event.sequence,
        start.sequence
    );
    harness.shutdown_server();
}

// Test: Cancel the ID that the next submitted operation will receive.
// Expected: The cancel has no effect, so that operation succeeds.
#[test]
fn cancel_of_unassigned_op_id_has_no_effect() {
    let mut harness = test_support::MockServerHarness::start(9292, true);
    let worker = harness.worker();
    block_on(async {
        let (start_id, start) = worker.submit(WorkerOp::Start);
        start.await.expect("start");
        worker.cancel(start_id + 1);
        let (pause_id, pause) = worker.submit(WorkerOp::Pause);
        assert_eq!(pause_id, start_id + 1);
        pause.await.expect("pause is not cancelled");
    });
    harness.destroy_worker();
    harness.shutdown_server();
}

fn wait_for_shutdown_call(harness: &test_support::MockServerHarness) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while harness.shutdown_calls.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "worker did not send the ACPI shutdown request"
        );
        std::thread::yield_now();
    }
}

// Test: Cancel a forced stop whose TeardownVM never completes, then halt the
// guest.
// Expected: The VM is still running, so the halt is reported as GuestHalted.
#[test]
fn guest_halt_is_reported_after_cancelled_power_off() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_hung_teardown(6464, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    let (power_off_id, power_off) = worker.submit(WorkerOp::PowerOff);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while harness.teardown_calls.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "worker did not send TeardownVM"
        );
        std::thread::yield_now();
    }
    worker.cancel(power_off_id);
    assert_abort(block_on(power_off));

    harness.trigger_guest_halt();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest halt event after cancelled PowerOff");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    harness.shutdown_server();
}

// Test: TeardownVM fails during PowerOff, then PowerOff is retried.
// Expected: The first PowerOff fails and the VM stays created. The retry
// sends TeardownVM again and succeeds.
#[test]
fn failed_teardown_fails_power_off_and_retry_tears_down() {
    let harness = test_support::MockServerHarness::start_failing_teardown(6767, None);
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    block_on(worker.run(WorkerOp::PowerOff)).expect_err("power_off with failed teardown");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    block_on(worker.run(WorkerOp::Pause)).expect("VM is still created");

    block_on(worker.run(WorkerOp::PowerOff)).expect("retried power_off");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 2);
    harness.shutdown_server();
}

// Test: `openvmm.exe` tears down the VM but the TeardownVM reply is an error,
// as when the reply is lost to a timeout or cancellation. `openvmm.exe` then
// rejects any further TeardownVM because it has no VM.
// Expected: PowerOff succeeds because the VM is gone, and the halt that the
// teardown causes is not reported.
#[test]
fn power_off_succeeds_when_teardown_reply_is_lost() {
    let (tx, mut rx) = mesh::channel::<WorkerEvent>();
    let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));
    let mut harness = test_support::MockServerHarness::start_lost_teardown_reply(6868, Some(cb));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    block_on(worker.run(WorkerOp::PowerOff)).expect("power_off with lost teardown reply");
    block_on(worker.run(WorkerOp::PowerOff)).expect("idempotent power_off");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    harness.destroy_worker();
    assert_no_queued_events(&mut rx);
    harness.shutdown_server();
}

// Test: The guest halts on the ACPI request of a graceful shutdown, then
// TeardownVM fails.
// Expected: The shutdown fails and the halt is reported, because the VM is
// still created and halted.
#[test]
fn guest_halt_during_failed_shutdown_is_reported() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_failing_teardown(6969, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    block_on(worker.run(WorkerOp::Shutdown { force: false }))
        .expect_err("shutdown with failed teardown");
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest halt event after failed shutdown");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    harness.shutdown_server();
}

// Test: The guest halts while Pause is in flight, and the `WaitVM` reply is
// sent before the `PauseVm` reply.
// Expected: The halt follows the Pause completion in sequence order.
#[test]
fn guest_halt_during_pause_follows_pause_completion() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_halt_on_pause(7070, Some(callback));
    block_on(harness.worker().run(WorkerOp::Start)).expect("start");
    let pause = block_on(harness.worker().run(WorkerOp::Pause)).expect("pause");

    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest halt event");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    assert!(
        event.sequence > pause.sequence,
        "halt #{} must follow Pause #{}",
        event.sequence,
        pause.sequence
    );
    harness.shutdown_server();
}

fn assert_abort(result: Result<OpCompletion, OpError>) {
    let err = result.expect_err("operation should be aborted");
    assert_eq!(err.hr(), E_ABORT);
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// Test: A PowerOff is cancelled while openvmm.exe is tearing down the VM, and
// the teardown then finishes, failing WaitVM.
// Expected: The worker sees that the VM is gone and treats it as stopped, so
// a graceful Shutdown succeeds instead of failing for lack of a halt watcher.
#[test]
fn teardown_finished_after_cancelled_power_off_counts_as_stopped() {
    let (tx, mut rx) = mesh::channel::<WorkerEvent>();
    let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));
    let mut harness = test_support::MockServerHarness::start_held_teardown(7171, Some(cb));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    let (power_off_id, power_off) = worker.submit(WorkerOp::PowerOff);
    wait_until("TeardownVM sent", || {
        harness.teardown_calls.load(Ordering::SeqCst) == 1
    });
    worker.cancel(power_off_id);
    assert_abort(block_on(power_off));
    harness.finish_teardown();

    wait_until("VM treated as stopped", || {
        let err = block_on(worker.run(WorkerOp::Initialize)).expect_err("initialize");
        ErrorChain(&err)
            .to_string()
            .contains("already been torn down")
    });
    block_on(worker.run(WorkerOp::Shutdown { force: false })).expect("shutdown");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
    harness.destroy_worker();
    assert_no_queued_events(&mut rx);
    harness.shutdown_server();
}

// Test: The VM worker inside openvmm.exe stops without a host request.
// Expected: The worker reports WorkerExited (with no process to kill in this
// test) and fails further operations as for a crashed worker.
#[test]
fn vm_worker_stop_is_reported_as_worker_exit() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness =
        test_support::MockServerHarness::start_with_options(7272, true, true, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    harness.stop_vm_worker();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker exit event");
    assert_eq!(
        event.kind,
        WorkerEventKind::WorkerExited { exit_code: None }
    );
    let err = block_on(worker.run(WorkerOp::Pause)).expect_err("pause after exit");
    assert_eq!(err.hr(), hr_from_win32(ERROR_PROCESS_ABORTED));
    harness.shutdown_server();
}

// Test: A graceful shutdown fails before TeardownVM, then the VM worker
// inside openvmm.exe stops.
// Expected: The stop is not mistaken for the host's teardown; the worker
// reports WorkerExited.
#[test]
fn vm_worker_stop_after_rejected_shutdown_is_reported_as_worker_exit() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness =
        test_support::MockServerHarness::start_with_options(7575, false, true, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");
    block_on(worker.run(WorkerOp::Shutdown { force: false }))
        .expect_err("unsupported graceful shutdown");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

    harness.stop_vm_worker();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker exit event");
    assert_eq!(
        event.kind,
        WorkerEventKind::WorkerExited { exit_code: None }
    );
    harness.shutdown_server();
}

// Test: The VM worker stops while a graceful shutdown still waits for the
// reply to its ACPI request, before any TeardownVM.
// Expected: The in-flight stop does not make this look like the host's
// teardown; the worker reports WorkerExited and the shutdown fails.
#[test]
fn vm_worker_stop_during_pending_acpi_shutdown_is_reported_as_worker_exit() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_held_acpi_shutdown(9595, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    let (_, shutdown) = worker.submit(WorkerOp::Shutdown { force: false });
    wait_until("ACPI ShutdownVM sent", || {
        harness.shutdown_calls.load(Ordering::SeqCst) == 1
    });
    harness.stop_vm_worker();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker exit event");
    assert_eq!(
        event.kind,
        WorkerEventKind::WorkerExited { exit_code: None }
    );
    block_on(shutdown).expect_err("shutdown after worker exit");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);
    harness.shutdown_server();
}

// Test: TeardownVM fails and leaves the VM running, then the VM worker inside
// openvmm.exe stops.
// Expected: The failed teardown is not mistaken for the cause of the stop;
// the worker reports WorkerExited.
#[test]
fn vm_worker_stop_after_failed_teardown_is_reported_as_worker_exit() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness = test_support::MockServerHarness::start_failing_teardown(9696, Some(callback));
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");
    block_on(worker.run(WorkerOp::PowerOff)).expect_err("power_off with failed teardown");
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

    harness.stop_vm_worker();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker exit event");
    assert_eq!(
        event.kind,
        WorkerEventKind::WorkerExited { exit_code: None }
    );
    harness.shutdown_server();
}

// Test: WaitVM fails while the VM still exists, as on a broken connection.
// Expected: WaitVM is restarted, a later guest halt is still reported, and
// after repeated failures the worker is reported as exited.
#[test]
fn transient_wait_vm_failure_restarts_wait_vm() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness =
        test_support::MockServerHarness::start_with_options(7373, true, true, Some(callback));
    block_on(harness.worker().run(WorkerOp::Start)).expect("start");

    for calls in 1..=4 {
        wait_until("WaitVM sent", || {
            harness.wait_calls.load(Ordering::SeqCst) == calls
        });
        assert!(rx.try_recv().is_err(), "no event while WaitVM recovers");
        harness.fail_wait_vm();
    }
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker exit event");
    assert_eq!(
        event.kind,
        WorkerEventKind::WorkerExited { exit_code: None }
    );
    harness.shutdown_server();
}

// Test: WaitVM fails once while the VM still exists, then the guest halts.
// Expected: The restarted WaitVM reports the halt.
#[test]
fn guest_halt_after_restarted_wait_vm_is_reported() {
    let (tx, rx) = std::sync::mpsc::channel::<WorkerEvent>();
    let callback: WorkerEventCallback = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let harness =
        test_support::MockServerHarness::start_with_options(7474, true, true, Some(callback));
    block_on(harness.worker().run(WorkerOp::Start)).expect("start");

    wait_until("WaitVM sent", || {
        harness.wait_calls.load(Ordering::SeqCst) == 1
    });
    harness.fail_wait_vm();
    wait_until("WaitVM restarted", || {
        harness.wait_calls.load(Ordering::SeqCst) == 2
    });
    harness.trigger_guest_halt();
    let event = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest halt event");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    harness.shutdown_server();
}

// Test: Runtime nonces are random hexadecimal strings.
// Expected: Two runtime nonces differ, and the socket path fits Win32 limits.
#[test]
fn generate_nonce_hex_produces_unique_32_hex_chars() {
    let a = generate_nonce_hex().expect("nonce a");
    let b = generate_nonce_hex().expect("nonce b");
    assert_eq!(a.len(), 32);
    assert_eq!(b.len(), 32);
    assert!(a.bytes().all(|ch| ch.is_ascii_hexdigit()));
    assert_ne!(a, b);

    // Verify per-VM runtime socket path fits comfortably under Win32 AF_UNIX
    // SUN_LEN (107 bytes) even for the default ProgramData directory.
    let default_sock = PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Hyper-V\OpenVmm")
        .join("run")
        .join(&a)
        .join("rpc.sock");
    assert!(default_sock.to_str().expect("utf8").len() <= MAX_AF_UNIX_PATH_BYTES);
}

// Test: A guest halt is delivered to the registered callback.
// Expected: The callback receives a GuestHalted event.
#[test]
fn guest_initiated_halt_fires_event_callback() {
    let (tx, mut rx) = mesh::channel::<WorkerEvent>();
    let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));

    let harness = test_support::MockServerHarness::start_with_options(8888, true, true, Some(cb));
    harness.trigger_guest_halt();
    let event = block_on(rx.next()).expect("guest halt event should fire");
    assert_eq!(event.kind, WorkerEventKind::GuestHalted);
    harness.shutdown_server();
}

// Test: Guest halt and operation completions use one sequence.
// Expected: Sequence numbers increase across both event types.
#[test]
fn guest_halt_and_op_completions_share_one_sequence() {
    let (tx, mut rx) = mesh::channel::<WorkerEvent>();
    let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));
    let mut harness =
        test_support::MockServerHarness::start_with_options(8989, true, false, Some(cb));
    let worker = harness.worker();

    let start = block_on(worker.run(WorkerOp::Start)).expect("start");
    harness.trigger_guest_halt();
    let halt = block_on(rx.next()).expect("halt event");
    assert_eq!(halt.kind, WorkerEventKind::GuestHalted);
    // `openvmm.exe` would accept these and keep the VM halted, so a success
    // sequenced after the halt would tell the host the VM is running again.
    assert_rejected(worker, WorkerOp::Pause);
    assert_rejected(worker, WorkerOp::Resume);
    assert_rejected(worker, WorkerOp::Start);
    // A host stop after the guest halted completes without waiting.
    let shutdown = block_on(worker.run(WorkerOp::Shutdown { force: false })).expect("shutdown");
    assert!(start.sequence < halt.sequence, "{start:?} {halt:?}");
    assert!(halt.sequence < shutdown.sequence, "{halt:?} {shutdown:?}");

    harness.destroy_worker();
    // The halt is not re-reported, and nothing follows destroy.
    assert_no_queued_events(&mut rx);
    harness.shutdown_server();
}

fn assert_no_queued_events(rx: &mut mesh::Receiver<WorkerEvent>) {
    if let Ok(event) = rx.try_recv() {
        panic!("unexpected event after worker destruction: {event:?}");
    }
}

// Test: A COM port's role follows explicit mode and pipe availability.
// Expected: Auto detects a missing pipe; ClientOnly always connects.
#[test]
fn resolve_serial_pipe_role_respects_mode_and_auto_detection() {
    let missing = PathBuf::from(format!(
        r"\\.\pipe\ov-test-mode-{}",
        generate_nonce_hex().expect("nonce")
    ));
    let cases = [
        (SerialPipeMode::Auto, None, SerialPipeRole::Server),
        (SerialPipeMode::Auto, Some(&missing), SerialPipeRole::Server),
        (
            SerialPipeMode::ServerOnly,
            Some(&missing),
            SerialPipeRole::Server,
        ),
        (
            SerialPipeMode::ClientOnly,
            Some(&missing),
            SerialPipeRole::Client,
        ),
    ];

    for (mode, path, expected) in cases {
        let role =
            resolve_serial_pipe_role(mode, "COM1", path.map(PathBuf::as_path)).expect("resolved");
        assert_eq!(role, expected, "{mode:?}");
    }
}

// Test: Hyper-V IC requests cover power-off, reboot, and hibernate.
// Expected: All requests succeed without tearing down the VM.
#[test]
fn guest_shutdown_sends_hyperv_ic_power_operations_without_teardown() {
    let mut harness = test_support::MockServerHarness::start_with_options(7777, true, true, None);
    let worker = harness.worker();
    block_on(worker.run(WorkerOp::Start)).expect("start");

    block_on(worker.run(WorkerOp::GuestShutdown {
        operation: GuestPowerOp::PowerOff,
        force: true,
    }))
    .expect("Hyper-V IC power-off");
    block_on(worker.run(WorkerOp::GuestShutdown {
        operation: GuestPowerOp::Reboot,
        force: true,
    }))
    .expect("Hyper-V IC reboot");
    block_on(worker.run(WorkerOp::GuestShutdown {
        operation: GuestPowerOp::Hibernate,
        force: false,
    }))
    .expect("Hyper-V IC hibernate");

    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 3);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

    harness.destroy_worker();
    harness.shutdown_server();
}

// Test: A Hyper-V IC power-off that the guest cannot accept yet.
// Expected: The request fails with ERROR_NOT_READY without teardown.
#[test]
fn guest_shutdown_rejected_by_unready_guest_reports_not_ready() {
    let mut harness = test_support::MockServerHarness::start(7778, true);
    let worker = harness.worker();

    // The mock rejects the IC request with FailedPrecondition until Start.
    let err = block_on(worker.run(WorkerOp::GuestShutdown {
        operation: GuestPowerOp::PowerOff,
        force: false,
    }))
    .expect_err("Hyper-V IC power-off before the guest is ready");

    assert_eq!(err.hr(), hr_from_win32(ERROR_NOT_READY));
    assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

    harness.destroy_worker();
    harness.shutdown_server();
}

/// Spawns a long-running `ping.exe` in a kill-on-close job, as the worker
/// launch does for `openvmm.exe`.
fn spawn_child_in_job(dir: &Path) -> win32::SpawnedProcess {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    let ping = PathBuf::from(system_root).join("System32").join("ping.exe");
    let args = ["-n", "120", "127.0.0.1"].map(OsStr::new);
    let log =
        win32::create_worker_stderr_log(&dir.join("child-stderr.log")).expect("create stderr log");
    win32::spawn_worker_process(&ping, &args, dir, None, log.as_handle()).expect("spawn child")
}

// Test: The actor's child kill guard is dropped while still armed, as when a
// contained panic drops the actor before `cleanup`. Another handle to the job
// is still open, as `OpenVmmWorker` and the host keep duplicates.
// Expected: The child is terminated anyway. Closing the guard's job handle
// alone would not fire kill-on-close.
#[test]
fn armed_child_kill_guard_kills_child_despite_duplicate_job_handle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let child = spawn_child_in_job(dir.path());
    let _duplicate =
        win32::duplicate_handle_owned(child.job_handle.as_handle()).expect("duplicate job handle");

    drop(launch::ChildKillGuard::new(
        Some(child.job_handle),
        test_trace("kill-guard-armed"),
    ));

    assert!(
        win32::wait_signaled(child.process_handle.as_handle(), Duration::from_secs(10))
            .expect("wait for child")
    );
}

// Test: The child kill guard is disarmed, as `cleanup` does after stopping the
// child, and then dropped while another job handle is open.
// Expected: The child keeps running.
#[test]
fn disarmed_child_kill_guard_leaves_child_running() {
    let dir = tempfile::tempdir().expect("tempdir");
    let child = spawn_child_in_job(dir.path());
    let duplicate =
        win32::duplicate_handle_owned(child.job_handle.as_handle()).expect("duplicate job handle");

    let mut guard =
        launch::ChildKillGuard::new(Some(child.job_handle), test_trace("kill-guard-disarmed"));
    let job = guard.disarm().expect("armed guard has a job");
    drop(guard);
    drop(job);

    assert!(
        !win32::wait_signaled(child.process_handle.as_handle(), Duration::from_millis(500))
            .expect("wait for child")
    );

    // Closing the last job handle kills the child.
    drop(duplicate);
    assert!(
        win32::wait_signaled(child.process_handle.as_handle(), Duration::from_secs(10))
            .expect("wait for child")
    );
}
