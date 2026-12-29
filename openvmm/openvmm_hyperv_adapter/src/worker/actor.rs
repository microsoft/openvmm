// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The per-VM actor that runs state operations in order on the VM's IOCP
//! thread, and the tasks started with it.

use super::QUIT_TIMEOUT;
use super::WORKER_EXIT_WAIT;
use super::WorkerControl;
use super::WorkerRpc;
use super::launch::RuntimeDirGuard;
use super::rpc::QueryClient;
use super::rpc::call_empty;
use super::rpc::call_with_timeout;
use super::rpc::graceful_shutdown;
use super::rpc::guest_shutdown;
use super::rpc::initialize_vm;
use super::rpc::probe_vm_state;
use super::rpc::teardown_vm;
use super::rpc::wait_or_kill_process_async;
use super::types::AbortReason;
use super::types::ExitCode;
use super::types::OpError;
use super::types::OpFailure;
use super::types::OpId;
use super::types::OpRejected;
use super::types::QueryError;
use super::types::VmState;
use super::types::WorkerEvent;
use super::types::WorkerEventCallback;
use super::types::WorkerEventKind;
use super::types::WorkerOp;
use crate::config::GuestPowerOp;
use crate::error::ErrorChain;
use crate::runtime::spawn_contained;
use crate::trace::VmTrace;
use crate::win32;
use futures::StreamExt as _;
use futures::future::Either;
use mesh::rpc::Rpc;
use mesh_rpc::Client;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::Process;
use pal::windows::job::Job;
use pal_async::DefaultDriver;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use std::collections::BTreeSet;
use std::os::windows::io::AsHandle as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

#[derive(Default)]
struct WorkerActorStatus {
    process_exited: bool,
    vm_created: bool,
    /// Set once VM creation is attempted because an aborted RPC may succeed remotely.
    needs_teardown: bool,
    halted: bool,
    /// Marks a guest halt during a host-requested stop as expected. The halt is
    /// reported only if the stop fails.
    expected_stop: bool,
    /// A guest halt arrived while an operation was in flight. Its event is
    /// emitted once that operation finishes, so the halt follows the
    /// operation's completion in sequence order. A successful stop drops it.
    halt_deferred: bool,
    /// A stop tore down the VM. Stopping is terminal: the VM cannot be
    /// initialized again.
    torn_down: bool,
    /// Set by `teardown_vm` once it sends `TeardownVM`. `openvmm.exe`
    /// finishes a teardown even when the operation fails or is cancelled, so
    /// a VM that later turns out to be gone counts as stopped. A stop that
    /// fails or is cancelled before sending it, such as a graceful shutdown
    /// the guest refused, leaves this clear. `teardown_vm` clears it again
    /// when the VM is found still present after `TeardownVM` failed.
    teardown_issued: Arc<AtomicBool>,
    /// How many times `WaitVM` was restarted after a transient failure.
    wait_vm_rearms: u32,
    last_dequeued: OpId,
    next_sequence: u64,
    control_open: bool,
}

impl WorkerActorStatus {
    fn new(vm_created: bool) -> Self {
        Self {
            vm_created,
            needs_teardown: vm_created,
            next_sequence: 1,
            control_open: true,
            ..Self::default()
        }
    }
}

struct ActorBuildResources {
    driver: DefaultDriver,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
}

/// The started actor and the handles the worker keeps to talk to it.
pub(super) struct ActorComponents {
    pub(super) trace: Arc<VmTrace>,
    pub(super) req_tx: mesh::Sender<WorkerRpc>,
    pub(super) control_tx: mesh::Sender<WorkerControl>,
    pub(super) query: Arc<QueryClient>,
    pub(super) actor_task: Task<()>,
    pub(super) event_task: Option<Task<()>>,
}

impl ActorComponents {
    /// Starts the actor and, if there is a callback, the event forwarder on
    /// `driver`.
    pub(super) fn new(
        driver: &DefaultDriver,
        init: ActorInit,
        on_event: Option<WorkerEventCallback>,
        name_suffix: &str,
    ) -> Self {
        let trace = init.trace.clone();
        let query = QueryClient::new(driver, &init);
        let (req_tx, req_rx) = mesh::channel();
        let (control_tx, control_rx) = mesh::channel();
        let (event_tx, event_task) = create_event_forwarder(driver, &trace, on_event, name_suffix);
        let actor = WorkerActor::new(
            init,
            ActorBuildResources {
                driver: driver.clone(),
                event_tx,
                req_rx,
                control_rx,
            },
        );
        let actor_task = spawn_contained(
            driver,
            trace.clone(),
            format!("openvmm-worker-{name_suffix}"),
            actor.run(),
        );

        Self {
            trace,
            req_tx,
            control_tx,
            query,
            actor_task,
            event_task,
        }
    }
}

fn create_event_forwarder(
    driver: &DefaultDriver,
    trace: &Arc<VmTrace>,
    callback: Option<WorkerEventCallback>,
    name_suffix: &str,
) -> (Option<mesh::Sender<WorkerEvent>>, Option<Task<()>>) {
    match callback {
        Some(callback) => {
            let (tx, mut rx) = mesh::channel::<WorkerEvent>();
            let task = spawn_contained(
                driver,
                trace.clone(),
                format!("openvmm-events-{name_suffix}"),
                async move {
                    while let Some(event) = rx.next().await {
                        callback(event);
                    }
                },
            );
            (Some(tx), Some(task))
        }
        None => (None, None),
    }
}

/// Everything the actor takes ownership of when it starts.
pub(super) struct ActorInit {
    pub(super) process_wait: Option<PolledWait<Process>>,
    pub(super) job: Option<Job>,
    pub(super) switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    /// `None` when the VM already exists (test connections).
    pub(super) create_req: Option<vmservice::CreateVmRequest>,
    pub(super) trace: Arc<VmTrace>,
    pub(super) runtime: RuntimeDirGuard,
}

type OpFuture = Pin<Box<dyn Future<Output = Result<(), OpFailure>> + Send>>;
type ProbeFuture = Pin<Box<dyn Future<Output = Result<VmState, QueryError>> + Send>>;

/// How many times `WaitVM` is restarted after it fails while the VM still
/// exists, before the worker is treated as failed.
const MAX_WAIT_VM_REARMS: u32 = 3;
/// Delay before the first VM state check after `WaitVM` fails. It doubles
/// with each restart.
const WAIT_VM_PROBE_DELAY: Duration = Duration::from_millis(100);
/// Exit code used to kill `openvmm.exe` when its VM fails, so the host sees
/// `WorkerExited` as for a crash. Matches `ERROR_PROCESS_ABORTED`.
const VM_FAILED_EXIT_CODE: u32 = 1067;

struct InFlight {
    op_id: OpId,
    op: WorkerOp,
    rpc: Rpc<(), Result<u64, OpError>>,
    fut: OpFuture,
}

/// Kills `openvmm.exe` if the actor is dropped without running `cleanup`, as
/// after a panic that `spawn_contained` caught. Closing the actor's job handle
/// is not enough: `OpenVmmWorker` and the host can hold duplicates of it, so
/// `KILL_ON_JOB_CLOSE` would not fire and the guest would keep running.
pub(super) struct ChildKillGuard {
    job: Option<Job>,
    trace: Arc<VmTrace>,
}

impl ChildKillGuard {
    pub(super) fn new(job: Option<Job>, trace: Arc<VmTrace>) -> Self {
        Self { job, trace }
    }

    /// Returns the job without terminating it, once `cleanup` has stopped the
    /// child.
    pub(super) fn disarm(&mut self) -> Option<Job> {
        self.job.take()
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let Some(job) = self.job.take() else {
            return;
        };
        self.trace
            .error("worker actor ended without cleanup; terminating openvmm.exe");
        match job.terminate(VM_FAILED_EXIT_CODE) {
            // Wait, bounded, so the switch ports dropped after this guard are
            // released only once `openvmm.exe` has exited.
            Ok(termination) => {
                match win32::wait_signaled(termination.as_handle(), WORKER_EXIT_WAIT) {
                    Ok(true) => {}
                    Ok(false) => self
                        .trace
                        .error("openvmm.exe did not exit after its job was terminated"),
                    Err(err) => self.trace.error(format_args!(
                        "waiting for the worker job to terminate failed: {err}"
                    )),
                }
            }
            Err(err) => self
                .trace
                .error(format_args!("failed to terminate the worker job: {err}")),
        }
    }
}

/// The event returned by [`WorkerActor::poll_wake`] for [`WorkerActor::run`]
/// to handle.
enum Wake {
    /// A cancel or destroy request, or `None` once the control channel closed.
    Control(Option<WorkerControl>),
    /// `openvmm.exe` exited.
    ProcessExited,
    /// The outstanding `WaitVM` call finished: `Ok` when the guest halted, an
    /// error otherwise.
    WaitVm(Result<(), mesh_rpc::service::Status>),
    /// The VM state read after `WaitVM` failed.
    VmProbe(Result<VmState, QueryError>),
    /// The in-flight operation finished.
    OpDone(Result<(), OpFailure>),
    /// The next queued operation, or `None` once the worker handle is gone.
    Request(Option<WorkerRpc>),
}

/// Per-VM actor. Runs at most one state operation at a time, in submission
/// order, while it keeps handling cancellation, guest halt, and process exit.
struct WorkerActor {
    driver: DefaultDriver,
    client: Arc<Client>,
    process_wait: Option<PolledWait<Process>>,
    /// Declared before `switch_ports` so that, when the actor is dropped
    /// without `cleanup`, the child is killed before the ports are released.
    job: ChildKillGuard,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    create_req: Option<vmservice::CreateVmRequest>,
    status: WorkerActorStatus,
    /// Outstanding `WaitVM` call, the only way the actor learns of a guest
    /// halt. Started by `on_vm_created` and restarted by `on_vm_probe`;
    /// `poll_wake` clears it when the call finishes. It succeeds when the
    /// guest halts. It fails when the VM is torn down, when the VM worker
    /// inside `openvmm.exe` stops, or when the connection breaks;
    /// `on_vm_probe` tells these apart. Graceful shutdown needs it to see the
    /// halt (see `register_halt_waiter`).
    wait_vm: Option<mesh_rpc::client::Call<()>>,
    /// VM state check started after `WaitVM` failed.
    vm_probe: Option<ProbeFuture>,
    /// Graceful shutdowns waiting for the guest to halt. Signalled when
    /// `WaitVM` succeeds and dropped, failing the waits, when it fails.
    halt_waiters: Vec<mesh::OneshotSender<()>>,
    /// The one operation being run. `poll_wake` reads no further requests
    /// while it is set; it is cleared only by `finish_op` and
    /// `abort_in_flight`, which both answer its caller.
    in_flight: Option<InFlight>,
    /// Cancel requests for operations that are still queued.
    cancelled: BTreeSet<OpId>,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    trace: Arc<VmTrace>,
    /// Removes the RPC endpoint and runtime directory when dropped.
    runtime: RuntimeDirGuard,
    /// Operations in submission order. Read only while no operation is in
    /// flight.
    req_rx: mesh::Receiver<WorkerRpc>,
    /// Cancel and destroy requests. Read at any time, ahead of everything
    /// else.
    control_rx: mesh::Receiver<WorkerControl>,
}

impl WorkerActor {
    fn new(init: ActorInit, resources: ActorBuildResources) -> Self {
        let status = WorkerActorStatus::new(init.create_req.is_none());
        Self {
            client: Arc::new(init.runtime.endpoint().client(&resources.driver)),
            driver: resources.driver,
            process_wait: init.process_wait,
            job: ChildKillGuard::new(init.job, init.trace.clone()),
            switch_ports: init.switch_ports,
            create_req: init.create_req,
            status,
            wait_vm: None,
            vm_probe: None,
            halt_waiters: Vec::new(),
            in_flight: None,
            cancelled: BTreeSet::new(),
            event_tx: resources.event_tx,
            trace: init.trace,
            runtime: init.runtime,
            req_rx: resources.req_rx,
            control_rx: resources.control_rx,
        }
    }

    async fn run(mut self) {
        if self.status.vm_created {
            self.on_vm_created();
        }
        let destroy = loop {
            match std::future::poll_fn(|cx| self.poll_wake(cx)).await {
                Wake::Control(Some(WorkerControl::Cancel(op_id))) => self.cancel(op_id),
                Wake::Control(Some(WorkerControl::Destroy(rpc))) => break Some(rpc),
                Wake::Control(None) => self.status.control_open = false,
                Wake::ProcessExited => self.on_process_exited(),
                Wake::WaitVm(res) => self.on_wait_vm(res),
                Wake::VmProbe(res) => self.on_vm_probe(res),
                Wake::OpDone(res) => self.finish_op(res),
                Wake::Request(Some(WorkerRpc::Op(rpc))) => self.begin_op(rpc),
                // The handle was dropped without `destroy`.
                Wake::Request(None) => break None,
            }
        };

        self.trace.info("Destroy: tearing down worker");
        self.abort_in_flight(AbortReason::Destroyed);
        while let Ok(WorkerRpc::Op(rpc)) = self.req_rx.try_recv() {
            let ((op_id, op), rpc) = rpc.split();
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason: AbortReason::Destroyed,
                },
            );
        }
        self.event_tx = None;
        self.cleanup().await;
        if let Some(rpc) = destroy {
            rpc.complete(());
        }
    }

    /// Returns the next event for `run` to handle.
    ///
    /// Each call polls every pending source, so each one that is not ready
    /// registers `cx`'s waker and any of them can wake the actor. The first
    /// ready source wins and later ones are left for the next call, which
    /// `run` makes right after handling the event. The order matters:
    ///
    /// 1. Control requests come first, so a cancel or destroy wins over an
    ///    operation that completes at the same time.
    /// 2. Process exit comes before `WaitVM`. A dead `openvmm.exe` also fails
    ///    `WaitVM`; handling the exit first clears `wait_vm`, so that failure
    ///    is not taken for a VM failure.
    /// 3. `WaitVM` comes before the in-flight operation. When a guest halt
    ///    and a completion are ready together, `on_wait_vm` still sees the
    ///    operation in flight and defers the halt, so the halt event follows
    ///    the completion in sequence order. It also releases the halt
    ///    waiters a graceful shutdown is blocked on.
    /// 4. The VM state probe, which exists only after `WaitVM` failed.
    /// 5. The in-flight operation, or else the next request. Requests are
    ///    read only while no operation is in flight, so operations run one at
    ///    a time in submission order and `begin_op` never replaces one.
    fn poll_wake(&mut self, cx: &mut Context<'_>) -> Poll<Wake> {
        if self.status.control_open {
            if let Poll::Ready(msg) = self.control_rx.poll_next_unpin(cx) {
                return Poll::Ready(Wake::Control(msg));
            }
        }
        if !self.status.process_exited {
            if let Some(wait) = &mut self.process_wait {
                if wait.poll_wait(cx).is_ready() {
                    return Poll::Ready(Wake::ProcessExited);
                }
            }
        }
        if let Some(call) = &mut self.wait_vm {
            if let Poll::Ready(res) = Pin::new(call).poll(cx) {
                self.wait_vm = None;
                return Poll::Ready(Wake::WaitVm(res));
            }
        }
        if let Some(probe) = &mut self.vm_probe {
            if let Poll::Ready(res) = probe.as_mut().poll(cx) {
                self.vm_probe = None;
                return Poll::Ready(Wake::VmProbe(res));
            }
        }
        if let Some(in_flight) = &mut self.in_flight {
            if let Poll::Ready(res) = in_flight.fut.as_mut().poll(cx) {
                return Poll::Ready(Wake::OpDone(res));
            }
        } else if let Poll::Ready(req) = self.req_rx.poll_next_unpin(cx) {
            return Poll::Ready(Wake::Request(req));
        }
        Poll::Pending
    }

    fn next_sequence(&mut self) -> u64 {
        let sequence = self.status.next_sequence;
        self.status.next_sequence += 1;
        sequence
    }

    fn emit(&mut self, kind: WorkerEventKind) {
        let sequence = self.next_sequence();
        self.trace.info(format_args!("Event #{sequence}: {kind:?}"));
        if let Some(tx) = &self.event_tx {
            tx.send(WorkerEvent { sequence, kind });
        }
    }

    /// Traces `err` and completes the operation with it.
    fn fail_op(&self, rpc: Rpc<(), Result<u64, OpError>>, err: OpError) {
        self.trace.error(ErrorChain(&err));
        rpc.complete(Err(err));
    }

    fn take_cancelled(&mut self, op_id: OpId) -> bool {
        let was_cancelled = self.cancelled.remove(&op_id);
        // IDs arrive in increasing order, so older entries can never match.
        self.cancelled = self.cancelled.split_off(&op_id);
        was_cancelled
    }

    fn begin_op(&mut self, rpc: Rpc<(OpId, WorkerOp), Result<u64, OpError>>) {
        // `poll_wake` reads requests only while no operation is in flight.
        assert!(self.in_flight.is_none(), "operation already in flight");
        let ((op_id, op), rpc) = rpc.split();
        self.status.last_dequeued = op_id;
        if self.take_cancelled(op_id) {
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason: AbortReason::Cancelled,
                },
            );
            return;
        }
        self.trace
            .info(format_args!("Op {op_id}: {} begin", op.name()));
        match self.build_op(op) {
            Ok(fut) => {
                let fut = with_op_timeout(&self.driver, op, fut);
                self.in_flight = Some(InFlight {
                    op_id,
                    op,
                    rpc,
                    fut,
                });
            }
            Err(source) => self.fail_op(
                rpc,
                OpError::Rejected {
                    op_id,
                    op: op.name(),
                    source,
                },
            ),
        }
    }

    fn reject_unless_created(&self) -> Result<(), OpRejected> {
        if self.status.process_exited {
            return Err(OpRejected::ProcessExited);
        }
        if !self.status.vm_created {
            if self.create_req.is_some() {
                return Err(OpRejected::NotInitialized);
            }
            return Err(OpRejected::TornDown);
        }
        Ok(())
    }

    /// Like `reject_unless_created`, but also rejects a halted VM.
    /// `openvmm.exe` accepts pause and resume after a halt and leaves the VM
    /// halted, so their completion, sequenced after the halt event, would
    /// tell the host the VM is running or paused.
    fn reject_unless_running(&self) -> Result<(), OpRejected> {
        self.reject_unless_created()?;
        if self.status.halted {
            return Err(OpRejected::Halted);
        }
        Ok(())
    }

    fn build_op(&mut self, op: WorkerOp) -> Result<OpFuture, OpRejected> {
        let client = self.client.clone();
        Ok(match op {
            WorkerOp::Initialize => self.build_initialize_op(client)?,
            WorkerOp::Start | WorkerOp::Resume => self.build_resume_op(client)?,
            WorkerOp::Pause => self.build_pause_op(client)?,
            WorkerOp::GuestShutdown { operation, force } => {
                self.build_guest_shutdown_op(client, operation, force)?
            }
            WorkerOp::Shutdown { force: false } => self.build_graceful_shutdown_op(client)?,
            WorkerOp::Shutdown { force: true } | WorkerOp::PowerOff => {
                self.build_forced_shutdown_op(client)
            }
        })
    }

    fn build_initialize_op(&mut self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        if self.status.process_exited {
            return Err(OpRejected::ProcessExited);
        }
        if self.status.torn_down {
            return Err(OpRejected::TornDown);
        }
        let req = self
            .create_req
            .take()
            .ok_or(OpRejected::AlreadyInitialized)?;
        self.status.needs_teardown = true;
        Ok(Box::pin(initialize_vm(client, req, self.trace.clone())))
    }

    fn build_resume_op(&self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        self.reject_unless_running()?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::ResumeVm,
            "ResumeVM",
        )))
    }

    fn build_pause_op(&self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        self.reject_unless_running()?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::PauseVm,
            "PauseVM",
        )))
    }

    fn build_guest_shutdown_op(
        &self,
        client: Arc<Client>,
        operation: GuestPowerOp,
        force: bool,
    ) -> Result<OpFuture, OpRejected> {
        self.reject_unless_created()?;
        Ok(Box::pin(guest_shutdown(client, operation, force)))
    }

    fn build_graceful_shutdown_op(&mut self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        if self.status.torn_down && !self.status.process_exited {
            // Stopping is idempotent, as for a forced stop.
            return Ok(Box::pin(async { Ok(()) }));
        }
        self.reject_unless_created()?;
        let halted = self.register_halt_waiter()?;
        self.status.expected_stop = true;
        Ok(Box::pin(graceful_shutdown(
            client,
            self.driver.clone(),
            halted,
            self.trace.clone(),
            self.status.teardown_issued.clone(),
        )))
    }

    fn build_forced_shutdown_op(&mut self, client: Arc<Client>) -> OpFuture {
        self.status.expected_stop = true;
        if !self.status.needs_teardown || self.status.process_exited {
            // Already torn down (or nothing left to tear down): stopping is idempotent.
            Box::pin(async { Ok(()) })
        } else {
            let trace = self.trace.clone();
            let issued = self.status.teardown_issued.clone();
            Box::pin(async move { teardown_vm(&client, &trace, &issued).await })
        }
    }

    fn register_halt_waiter(&mut self) -> Result<mesh::OneshotReceiver<()>, OpRejected> {
        let (tx, rx) = mesh::oneshot();
        if self.status.halted {
            tx.send(());
        } else if self.wait_vm.is_some() {
            self.halt_waiters.push(tx);
        } else {
            return Err(OpRejected::NoHaltWatcher);
        }
        Ok(rx)
    }

    fn finish_op(&mut self, res: Result<(), OpFailure>) {
        let InFlight { op_id, op, rpc, .. } = self.in_flight.take().expect("op in flight");
        match res {
            Ok(()) => self.complete_op_success(op_id, op, rpc),
            Err(err) => self.complete_op_failure(op_id, op, rpc, err),
        }
        self.emit_deferred_halt();
    }

    fn complete_op_success(
        &mut self,
        op_id: OpId,
        op: WorkerOp,
        rpc: Rpc<(), Result<u64, OpError>>,
    ) {
        match op {
            WorkerOp::Initialize => {
                self.status.vm_created = true;
                self.on_vm_created();
            }
            WorkerOp::Shutdown { .. } | WorkerOp::PowerOff => self.on_vm_stopped(),
            _ => {}
        }
        let sequence = self.next_sequence();
        self.trace.info(format_args!(
            "Op {op_id}: {} completed (#{sequence})",
            op.name()
        ));
        rpc.complete(Ok(sequence));
    }

    fn on_vm_stopped(&mut self) {
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        self.status.halt_deferred = false;
        self.status.torn_down = true;
        // Stopping is terminal, so a later Initialize is rejected.
        self.create_req = None;
        self.wait_vm = None;
        self.vm_probe = None;
        self.halt_waiters.clear();
        // Release ports after the VM has torn down and disconnected its NIC endpoints.
        self.switch_ports.clear();
    }

    fn complete_op_failure(
        &mut self,
        op_id: OpId,
        op: WorkerOp,
        rpc: Rpc<(), Result<u64, OpError>>,
        source: OpFailure,
    ) {
        if matches!(op, WorkerOp::Initialize) && source.is_server_rejection() {
            // `openvmm.exe` commits a VM only when `CreateVM` succeeds, so
            // there is nothing to tear down.
            self.status.needs_teardown = false;
        }
        self.on_op_failed(op);
        self.fail_op(
            rpc,
            OpError::Failed {
                op_id,
                op: op.name(),
                source,
            },
        );
    }

    fn on_op_failed(&mut self, op: WorkerOp) {
        if matches!(op, WorkerOp::Shutdown { .. } | WorkerOp::PowerOff) {
            // The VM may still be running; a later halt is guest-initiated
            // again.
            self.status.expected_stop = false;
        }
    }

    fn cancel(&mut self, op_id: OpId) {
        if self.in_flight.as_ref().is_some_and(|f| f.op_id == op_id) {
            self.abort_in_flight(AbortReason::Cancelled);
        } else if op_id > self.status.last_dequeued {
            self.cancelled.insert(op_id);
        }
    }

    fn abort_in_flight(&mut self, reason: AbortReason) {
        if let Some(InFlight {
            op_id,
            op,
            rpc,
            fut,
        }) = self.in_flight.take()
        {
            drop(fut);
            self.on_op_failed(op);
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason,
                },
            );
            self.emit_deferred_halt();
        }
    }

    fn emit_deferred_halt(&mut self) {
        if std::mem::take(&mut self.status.halt_deferred) {
            self.emit(WorkerEventKind::GuestHalted);
        }
    }

    fn on_vm_created(&mut self) {
        self.arm_wait_vm();
    }

    fn arm_wait_vm(&mut self) {
        self.wait_vm = Some(self.client.call().start(vmservice::Vm::WaitVm, ()));
    }

    fn on_wait_vm(&mut self, res: Result<(), mesh_rpc::service::Status>) {
        match res {
            Ok(()) => {
                self.status.halted = true;
                for waiter in self.halt_waiters.drain(..) {
                    waiter.send(());
                }
                let stopping = self.status.expected_stop
                    || self.in_flight.as_ref().is_some_and(|f| f.op.stops_vm());
                if stopping {
                    // A successful stop drops this halt in `on_vm_stopped`.
                    // If the stop fails, the VM is still created and halted,
                    // so the halt is reported after the failure.
                    self.trace.info("Guest halted during host-requested stop");
                    self.status.halt_deferred = true;
                } else if let Some(in_flight) = &self.in_flight {
                    // Report the halt after the operation, or a host that
                    // orders by sequence would end up treating the VM as
                    // running or paused.
                    self.trace.info(format_args!(
                        "Guest halted (WaitVM completed) during {}",
                        in_flight.op.name()
                    ));
                    self.status.halt_deferred = true;
                } else {
                    self.trace.info("Guest halted (WaitVM completed)");
                    self.emit(WorkerEventKind::GuestHalted);
                }
            }
            Err(status) => {
                // Dropping the waiters fails any graceful shutdown waiting on
                // the halt.
                self.halt_waiters.clear();
                if self.status.vm_created && !self.status.process_exited {
                    // `openvmm.exe` fails `WaitVM` when the VM is torn down
                    // and when its VM worker stops; a broken connection fails
                    // it too. The VM state tells these apart.
                    self.trace
                        .warn(format_args!("WaitVM failed: {status:?}; checking VM state"));
                    let delay = WAIT_VM_PROBE_DELAY * 2u32.pow(self.status.wait_vm_rearms);
                    self.vm_probe = Some(Box::pin(probe_vm_state(
                        self.client.clone(),
                        self.driver.clone(),
                        delay,
                    )));
                }
            }
        }
    }

    /// Acts on the VM state read after `WaitVM` failed.
    fn on_vm_probe(&mut self, res: Result<VmState, QueryError>) {
        if !self.status.vm_created || self.status.process_exited {
            return;
        }
        // A stop that has not sent `TeardownVM` yet, such as a graceful
        // shutdown still waiting on the guest, cannot have removed the VM.
        let teardown_issued = self.status.teardown_issued.load(Ordering::Acquire);
        match res {
            Ok(VmState::Uninitialized) if teardown_issued => {
                // A stop that failed or was cancelled still tore down the VM.
                // If a stop is in flight, it completes as usual.
                self.trace.info("VM was torn down by a host-requested stop");
                self.on_vm_stopped();
            }
            Ok(VmState::Uninitialized) => {
                self.fail_worker("the VM stopped without a host request");
            }
            Ok(state) if self.status.wait_vm_rearms < MAX_WAIT_VM_REARMS => {
                self.status.wait_vm_rearms += 1;
                self.trace.info(format_args!(
                    "VM is {state:?}; restarting WaitVM (attempt {})",
                    self.status.wait_vm_rearms
                ));
                self.arm_wait_vm();
            }
            Ok(state) => {
                self.fail_worker(format_args!(
                    "WaitVM keeps failing while the VM is {state:?}"
                ));
            }
            Err(err) => {
                self.fail_worker(format_args!(
                    "VM state unavailable after WaitVM failed: {}",
                    ErrorChain(&err)
                ));
            }
        }
    }

    /// Kills `openvmm.exe` so the host sees `WorkerExited`, as it would for a
    /// crash, after the VM failed in a way the worker cannot recover from.
    fn fail_worker(&mut self, reason: impl std::fmt::Display) {
        self.trace
            .error(format_args!("{reason}; terminating openvmm.exe"));
        if let Some(wait) = &self.process_wait {
            match wait.get().kill(VM_FAILED_EXIT_CODE) {
                // The process-exit wake reports `WorkerExited`.
                Ok(()) => return,
                Err(err) => self
                    .trace
                    .error(format_args!("failed to terminate openvmm.exe: {err}")),
            }
        }
        // There is no process to wait on (test connections), or it could not
        // be killed: report the worker as gone now.
        self.on_process_exited();
    }

    fn on_process_exited(&mut self) {
        self.status.process_exited = true;
        let exit_code = ExitCode(
            self.process_wait
                .as_ref()
                .and_then(|w| win32::try_get_exit_code(w.get().as_handle()).ok().flatten()),
        );
        self.trace
            .info(format_args!("openvmm.exe exited (exit code: {exit_code})"));
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        // `WorkerExited` supersedes a halt held back for the in-flight op.
        self.status.halt_deferred = false;
        self.wait_vm = None;
        self.vm_probe = None;
        self.halt_waiters.clear();
        self.abort_in_flight(AbortReason::ProcessExited(exit_code));
        self.emit(WorkerEventKind::WorkerExited {
            exit_code: exit_code.0,
        });
    }

    fn child_is_alive(&self) -> bool {
        !self.status.process_exited
            && self
                .process_wait
                .as_ref()
                .is_none_or(|w| matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None)))
    }

    async fn request_child_shutdown(&mut self) {
        if self.status.needs_teardown {
            let call = self
                .client
                .call()
                .timeout(Some(WORKER_EXIT_WAIT))
                .start(vmservice::Vm::TeardownVm, ());
            let _ = call_with_timeout(&self.driver, call, WORKER_EXIT_WAIT).await;
            self.status.needs_teardown = false;
            self.status.vm_created = false;
        }
        let call = self
            .client
            .call()
            .timeout(Some(QUIT_TIMEOUT))
            .start(vmservice::Vm::Quit, ());
        let _ = call_with_timeout(&self.driver, call, QUIT_TIMEOUT).await;
    }

    async fn cleanup(mut self) {
        self.wait_vm = None;
        // The probe holds a client reference that must be gone before the
        // client is unwrapped below.
        self.vm_probe = None;
        let child_alive = self.child_is_alive();
        if child_alive {
            self.request_child_shutdown().await;
        }
        // Stop `openvmm.exe` before shutting down the client. If it stopped
        // reading, a request write can still be pending, and the client's
        // connection task then ends only when the socket closes.
        let mut child_gone = true;
        if let Some(wait) = self.process_wait.take() {
            if child_alive {
                child_gone =
                    wait_or_kill_process_async(&self.driver, wait, WORKER_EXIT_WAIT, &self.trace)
                        .await;
            }
        }
        // Every operation future (the only other owner) has been dropped.
        if let Ok(client) = Arc::try_unwrap(self.client) {
            if child_gone {
                client.shutdown().await;
            }
            // Otherwise dropping the client cancels its connection task.
        }
        drop(self.job.disarm());
        // Release kernel switch ports only after `openvmm.exe` has exited.
        self.switch_ports.clear();
        drop(self.runtime);
        self.trace.info("Destroy: worker torn down");
    }
}

fn with_op_timeout(driver: &DefaultDriver, op: WorkerOp, fut: OpFuture) -> OpFuture {
    let mut timer = PolledTimer::new(driver);
    let timeout = op.timeout();
    Box::pin(async move {
        let fut = std::pin::pin!(fut);
        let sleep = std::pin::pin!(timer.sleep(timeout));
        match futures::future::select(fut, sleep).await {
            Either::Left((res, _)) => res,
            Either::Right(_) => Err(OpFailure::TimedOut(timeout)),
        }
    })
}
