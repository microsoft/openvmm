// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test support for OpenVMM worker RPC integration tests.

use super::endpoint::RpcEndpoint;
use super::*;
use crate::context::tests::test_trace;
use crate::runtime::start_vm_driver;
use futures::Stream;
use futures::StreamExt as _;
use futures::executor::block_on;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultPool;
use pal_async::task::Spawn as _;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use unix_socket::UnixListener;

#[derive(Clone, Copy, Default)]
struct MockServerOptions {
    accept_acpi_shutdown: bool,
    halt_on_shutdown: bool,
    /// Never answer `TeardownVm` or `Quit`, like a hung `openvmm.exe`.
    hang_teardown: bool,
    /// Halt the guest while handling `ResumeVm`, before replying to it.
    halt_on_resume: bool,
    /// Halt the guest while handling `PauseVm`, before replying to it.
    halt_on_pause: bool,
    /// Fail the first `TeardownVm` and leave the VM running.
    fail_first_teardown: bool,
    /// Tear down the VM on the first `TeardownVm` but reply with an error,
    /// like a reply lost to a timeout or cancellation.
    lose_first_teardown_reply: bool,
    /// Hold `TeardownVm` without acting on it until
    /// [`MockSignal::FinishTeardown`].
    hold_teardown: bool,
    /// Never answer an ACPI `ShutdownVm`, like a guest that has not acted on
    /// it yet.
    hold_acpi_shutdown: bool,
}

impl MockServerOptions {
    /// A guest that accepts ACPI shutdown and halts on it.
    fn cooperative() -> Self {
        Self {
            accept_acpi_shutdown: true,
            halt_on_shutdown: true,
            ..Default::default()
        }
    }
}

/// An error like the ones `openvmm.exe` returns for a failed request.
fn mock_error(message: &str) -> mesh_rpc::service::Status {
    mesh_rpc::service::Status {
        code: mesh_rpc::service::Code::Unknown as i32,
        message: message.to_owned(),
        details: Vec::new(),
    }
}

#[derive(Clone)]
struct MockCounters {
    shutdown_calls: Arc<AtomicUsize>,
    wait_calls: Arc<AtomicUsize>,
    teardown_calls: Arc<AtomicUsize>,
    quit_calls: Arc<AtomicUsize>,
}

impl MockCounters {
    fn new() -> Self {
        Self {
            shutdown_calls: Arc::new(AtomicUsize::new(0)),
            wait_calls: Arc::new(AtomicUsize::new(0)),
            teardown_calls: Arc::new(AtomicUsize::new(0)),
            quit_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

enum MockEvent {
    Request(Box<vmservice::Vm>),
    Signal(MockSignal),
}

/// Server-side events that tests trigger directly.
enum MockSignal {
    /// The guest halts.
    Halt,
    /// The pending `WaitVm` fails but the VM is unaffected, like a broken
    /// connection.
    FailWait,
    /// The VM worker stops and the VM is gone, as when it crashes.
    StopVmWorker,
    /// Finish the held `TeardownVm`.
    FinishTeardown,
}

struct MockHandlerState {
    options: MockServerOptions,
    counters: MockCounters,
    state: vmservice::VmState,
    halted: bool,
    pending_wait: Option<mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>>,
    held_teardown: Option<mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>>,
    hung: Vec<mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>>,
}

impl MockHandlerState {
    fn new(options: MockServerOptions, counters: MockCounters) -> Self {
        Self {
            options,
            counters,
            state: vmservice::VmState::Paused,
            halted: false,
            pending_wait: None,
            held_teardown: None,
            hung: Vec::new(),
        }
    }

    fn handle_event(&mut self, event: MockEvent) -> bool {
        match event {
            MockEvent::Request(req) => self.handle_request(*req),
            MockEvent::Signal(signal) => {
                self.handle_signal(signal);
                true
            }
        }
    }

    fn handle_signal(&mut self, signal: MockSignal) {
        match signal {
            MockSignal::Halt => {
                self.state = vmservice::VmState::Halted;
                self.complete_halt();
            }
            MockSignal::FailWait => self.fail_wait("mock WaitVM failure"),
            MockSignal::StopVmWorker => {
                self.state = vmservice::VmState::Uninitialized;
                self.fail_wait("VM worker stopped");
            }
            MockSignal::FinishTeardown => {
                if let Some(resp) = self.held_teardown.take() {
                    self.tear_down();
                    resp.send(Ok(()));
                }
            }
        }
    }

    fn handle_request(&mut self, req: vmservice::Vm) -> bool {
        match req {
            req @ (vmservice::Vm::ResumeVm((), _)
            | vmservice::Vm::PauseVm((), _)
            | vmservice::Vm::PropertiesVm(_, _)) => self.handle_state_request(req),
            vmservice::Vm::ShutdownVm(req, resp) => self.handle_shutdown(req, resp),
            vmservice::Vm::WaitVm((), resp) => self.handle_wait(resp),
            vmservice::Vm::TeardownVm((), resp) if self.options.hang_teardown => {
                self.counters.teardown_calls.fetch_add(1, Ordering::SeqCst);
                self.hung.push(resp);
            }
            vmservice::Vm::Quit((), resp) if self.options.hang_teardown => {
                self.counters.quit_calls.fetch_add(1, Ordering::SeqCst);
                self.hung.push(resp);
            }
            vmservice::Vm::TeardownVm((), resp) => {
                let calls = self.counters.teardown_calls.fetch_add(1, Ordering::SeqCst);
                if self.state == vmservice::VmState::Uninitialized {
                    // Like `openvmm.exe`, which rejects teardown without a VM.
                    resp.send(Err(mock_error("vm not created")));
                    return true;
                }
                if self.options.fail_first_teardown && calls == 0 {
                    resp.send(Err(mock_error("mock teardown failure")));
                    return true;
                }
                if self.options.hold_teardown {
                    self.held_teardown = Some(resp);
                    return true;
                }
                self.tear_down();
                if self.options.lose_first_teardown_reply && calls == 0 {
                    resp.send(Err(mock_error("mock lost teardown reply")));
                } else {
                    resp.send(Ok(()));
                }
            }
            vmservice::Vm::Quit((), resp) => {
                self.counters.quit_calls.fetch_add(1, Ordering::SeqCst);
                resp.send(Ok(()));
                return false;
            }
            _ => {}
        }
        true
    }

    fn handle_state_request(&mut self, req: vmservice::Vm) {
        match req {
            vmservice::Vm::ResumeVm((), resp) => {
                self.state = vmservice::VmState::Running;
                if self.options.halt_on_resume {
                    self.state = vmservice::VmState::Halted;
                    self.complete_halt();
                }
                resp.send(Ok(()));
            }
            vmservice::Vm::PauseVm((), resp) => {
                // Like `openvmm.exe`, pausing does not leave the halted state.
                if self.options.halt_on_pause {
                    self.state = vmservice::VmState::Halted;
                    self.complete_halt();
                } else if self.state != vmservice::VmState::Halted {
                    self.state = vmservice::VmState::Paused;
                }
                resp.send(Ok(()));
            }
            vmservice::Vm::PropertiesVm(_req, resp) => {
                resp.send(Ok(vmservice::PropertiesVmResponse {
                    state: self.state as i32,
                    ..Default::default()
                }));
            }
            _ => unreachable!("only state requests are dispatched here"),
        }
    }

    fn handle_shutdown(
        &mut self,
        req: vmservice::ShutdownVmRequest,
        resp: mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>,
    ) {
        self.counters.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        if self.state != vmservice::VmState::Running {
            self.reject_shutdown(resp, "shutdown requires a running VM");
        } else if self.is_unsupported_acpi(req.mechanism) {
            self.reject_shutdown(resp, "acpi shutdown unsupported");
        } else if self.is_acpi(req.mechanism) && self.options.hold_acpi_shutdown {
            self.hung.push(resp);
        } else {
            resp.send(Ok(()));
            if self.is_acpi(req.mechanism) {
                self.state = vmservice::VmState::Halted;
                if self.options.halt_on_shutdown {
                    self.complete_halt();
                }
            }
        }
    }

    fn is_acpi(&self, mechanism: i32) -> bool {
        mechanism == vmservice::shutdown_vm_request::Mechanism::Acpi as i32
    }

    fn is_unsupported_acpi(&self, mechanism: i32) -> bool {
        self.is_acpi(mechanism) && !self.options.accept_acpi_shutdown
    }

    fn reject_shutdown(
        &self,
        resp: mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>,
        message: &str,
    ) {
        resp.send(Err(mesh_rpc::service::Status {
            code: mesh_rpc::service::Code::FailedPrecondition as i32,
            message: message.to_owned(),
            details: Vec::new(),
        }));
    }

    fn handle_wait(&mut self, resp: mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) {
        self.counters.wait_calls.fetch_add(1, Ordering::SeqCst);
        if self.halted {
            resp.send(Ok(()));
        } else {
            self.pending_wait = Some(resp);
        }
    }

    fn complete_halt(&mut self) {
        self.halted = true;
        if let Some(resp) = self.pending_wait.take() {
            resp.send(Ok(()));
        }
    }

    /// Like `openvmm.exe`, a teardown fails the pending `WaitVm`.
    fn tear_down(&mut self) {
        self.state = vmservice::VmState::Uninitialized;
        self.fail_wait("VM torn down");
    }

    fn fail_wait(&mut self, message: &str) {
        if let Some(resp) = self.pending_wait.take() {
            resp.send(Err(mock_error(message)));
        }
    }
}

struct MockServerTasks {
    cancel_send: Option<mesh::OneshotSender<()>>,
    signal_send: Option<mesh::Sender<MockSignal>>,
    server_task: Option<Task<()>>,
    handler_task: Option<Task<()>>,
    server_driver: Option<DefaultDriver>,
    server_pool: Option<JoinHandle<()>>,
}

impl MockServerTasks {
    fn shutdown(&mut self) {
        self.signal_send.take();
        if let Some(send) = self.cancel_send.take() {
            send.send(());
        }
        if let Some(task) = self.server_task.take() {
            block_on(task);
        }
        if let Some(task) = self.handler_task.take() {
            block_on(task);
        }
        self.server_driver.take();
        if let Some(pool) = self.server_pool.take() {
            pool.join().expect("join mock server pool");
        }
    }
}

struct MockServerBundle {
    counters: MockCounters,
    tasks: MockServerTasks,
}

fn start_mock_server(listener: UnixListener, options: MockServerOptions) -> MockServerBundle {
    let (server_pool, server_driver) = DefaultPool::spawn_on_thread("mock-server-pool");
    let mut server = mesh_rpc::Server::new();
    let service_recv = server.add_service::<vmservice::Vm>();
    let (server_task, cancel_send) = spawn_rpc_server(server, &server_driver, listener);
    let counters = MockCounters::new();
    let (signal_send, signal_recv) = mesh::channel::<MockSignal>();
    let handler_task = spawn_mock_handler(
        &server_driver,
        service_recv,
        signal_recv,
        options,
        counters.clone(),
    );
    MockServerBundle {
        counters,
        tasks: MockServerTasks {
            cancel_send: Some(cancel_send),
            signal_send: Some(signal_send),
            server_task: Some(server_task),
            handler_task: Some(handler_task),
            server_driver: Some(server_driver),
            server_pool: Some(server_pool),
        },
    }
}

fn spawn_rpc_server(
    mut server: mesh_rpc::Server,
    driver: &DefaultDriver,
    listener: UnixListener,
) -> (Task<()>, mesh::OneshotSender<()>) {
    let run_driver = driver.clone();
    let (cancel_send, cancel_recv) = mesh::oneshot();
    let task = driver.spawn("mock-server", async move {
        let _ = server.run(&run_driver, listener, cancel_recv).await;
    });
    (task, cancel_send)
}

fn spawn_mock_handler<S, C>(
    driver: &DefaultDriver,
    service_recv: S,
    signal_recv: mesh::Receiver<MockSignal>,
    options: MockServerOptions,
    counters: MockCounters,
) -> Task<()>
where
    S: Stream<Item = (C, vmservice::Vm)> + Unpin + Send + 'static,
    C: Send + 'static,
{
    let events = futures::stream::select(
        service_recv.map(|(_ctx, req)| MockEvent::Request(Box::new(req))),
        signal_recv.map(MockEvent::Signal),
    );
    driver.spawn("mock-handler", async move {
        let mut state = MockHandlerState::new(options, counters);
        let mut events = std::pin::pin!(events);
        while let Some(event) = events.next().await {
            if !state.handle_event(event) {
                break;
            }
        }
    })
}

pub struct MockServerHarness {
    pub worker: Option<OpenVmmWorker>,
    pub shutdown_calls: Arc<AtomicUsize>,
    pub wait_calls: Arc<AtomicUsize>,
    pub teardown_calls: Arc<AtomicUsize>,
    pub quit_calls: Arc<AtomicUsize>,
    server: MockServerTasks,
    _tempdir: tempfile::TempDir,
}

impl MockServerHarness {
    pub fn start(process_id: u32, accept_acpi_shutdown: bool) -> Self {
        Self::start_with_options(process_id, accept_acpi_shutdown, true, None)
    }

    pub fn start_with_options(
        process_id: u32,
        accept_acpi_shutdown: bool,
        halt_on_shutdown: bool,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                accept_acpi_shutdown,
                halt_on_shutdown,
                ..Default::default()
            },
            on_event,
        )
    }

    /// Starts a server that never answers `TeardownVm` or `Quit`.
    pub fn start_hung_teardown(process_id: u32, on_event: Option<WorkerEventCallback>) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                hang_teardown: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server whose guest halts as it resumes, so the `WaitVM` reply
    /// is sent before the `ResumeVm` reply.
    pub fn start_halt_on_resume(process_id: u32, on_event: Option<WorkerEventCallback>) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                halt_on_resume: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server whose guest halts as it pauses, so the `WaitVM` reply
    /// is sent before the `PauseVm` reply.
    pub fn start_halt_on_pause(process_id: u32, on_event: Option<WorkerEventCallback>) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                halt_on_pause: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server whose first `TeardownVm` fails.
    pub fn start_failing_teardown(process_id: u32, on_event: Option<WorkerEventCallback>) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                fail_first_teardown: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server whose first `TeardownVm` tears down the VM but replies
    /// with an error.
    pub fn start_lost_teardown_reply(
        process_id: u32,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                lose_first_teardown_reply: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server that holds `TeardownVm` until
    /// [`Self::finish_teardown`].
    pub fn start_held_teardown(process_id: u32, on_event: Option<WorkerEventCallback>) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                hold_teardown: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    /// Starts a server that never answers an ACPI `ShutdownVm`.
    pub fn start_held_acpi_shutdown(
        process_id: u32,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        Self::start_inner(
            process_id,
            MockServerOptions {
                hold_acpi_shutdown: true,
                ..MockServerOptions::cooperative()
            },
            on_event,
        )
    }

    fn start_inner(
        process_id: u32,
        options: MockServerOptions,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let socket_path = tempdir.path().join("mock-worker.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind mock unix socket");
        let server = start_mock_server(listener, options);
        let worker = start_mock_worker(process_id, socket_path, on_event);

        Self {
            worker: Some(worker),
            shutdown_calls: server.counters.shutdown_calls,
            wait_calls: server.counters.wait_calls,
            teardown_calls: server.counters.teardown_calls,
            quit_calls: server.counters.quit_calls,
            server: server.tasks,
            _tempdir: tempdir,
        }
    }

    pub fn worker(&self) -> &OpenVmmWorker {
        self.worker.as_ref().expect("worker")
    }

    /// Simulates a guest-initiated halt: completes any pending `WaitVM`.
    pub fn trigger_guest_halt(&self) {
        self.signal(MockSignal::Halt);
    }

    /// Fails the pending `WaitVM` without changing the VM, like a broken
    /// connection.
    pub fn fail_wait_vm(&self) {
        self.signal(MockSignal::FailWait);
    }

    /// Simulates the VM worker inside `openvmm.exe` stopping: the VM is gone
    /// and the pending `WaitVM` fails.
    pub fn stop_vm_worker(&self) {
        self.signal(MockSignal::StopVmWorker);
    }

    /// Completes a `TeardownVM` held by [`Self::start_held_teardown`].
    pub fn finish_teardown(&self) {
        self.signal(MockSignal::FinishTeardown);
    }

    fn signal(&self, signal: MockSignal) {
        self.server
            .signal_send
            .as_ref()
            .expect("signal sender")
            .send(signal);
    }

    /// Destroys the worker and waits for all of its tasks.
    pub fn destroy_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            block_on(worker.destroy());
        }
    }

    pub fn shutdown_server(mut self) {
        self.destroy_worker();
        self.server.shutdown();
    }
}

fn start_mock_worker(
    process_id: u32,
    socket_path: PathBuf,
    on_event: Option<WorkerEventCallback>,
) -> OpenVmmWorker {
    let trace = test_trace("test");
    let driver = start_vm_driver(trace.clone()).expect("start mock VM driver");
    let endpoint = RpcEndpoint::from_socket_path(socket_path);
    OpenVmmWorker::from_test_connection(process_id, endpoint, driver, on_event, trace)
}

impl Drop for MockServerHarness {
    fn drop(&mut self) {
        self.destroy_worker();
        self.server.shutdown();
    }
}
