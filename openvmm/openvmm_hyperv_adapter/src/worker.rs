// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe, async Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM and
//! drives its lifecycle operations on that VM's `pal_async::DefaultPool`:
//!
//! - Per-VM async actor task (`WorkerActor`) owns all VM state and runs
//!   TTRPC state operations (`openvmm_ttrpc_vmservice`) strictly in submission
//!   order, one at a time. Each operation has an ID, a timeout, and can be
//!   cancelled; completions and unsolicited events share one sequence counter.
//!   State queries use a separate connection so they never queue behind a
//!   long-running state operation.
//! - `openvmm.exe` stderr goes straight to an inherited log file handle.
//! - Async child exit waiting uses `pal_async::wait::PolledWait<Process>`
//!   and `PolledTimer` with zero sleep-polling loops.
//! - Teardown is explicit: [`OpenVmmWorker::destroy`] stops the actor, tears
//!   down the VM, and waits for every per-VM task, after which no callback
//!   can fire. The pool exits when its last driver and task are dropped.
//!
//! The implementation is split into:
//!
//! - `types`: operations, VM states, events, and errors.
//! - `endpoint`: the transport `openvmm.exe` serves `vmservice` on.
//! - `launch`: starting `openvmm.exe` and building the actor's inputs.
//! - `actor`: the per-VM actor that runs operations in order.
//! - `rpc`: `vmservice` calls, state queries, and waiting for the worker to
//!   exit.

mod actor;
mod endpoint;
mod launch;
mod rpc;
mod types;

pub use types::*;

use crate::config::WorkerConfig;
use crate::error::ErrorChain;
use crate::trace::VmTrace;
use crate::win32;
use actor::ActorComponents;
use actor::ActorInit;
use launch::ActorStart;
pub use launch::LaunchError;
use launch::SpawnedWorker;
use launch::WorkerLaunchPaths;
use launch::build_vm_create_request;
use launch::prepare_log_directory;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend as _;
use pal_async::DefaultDriver;
use pal_async::task::Task;
use parking_lot::Mutex;
use rpc::QueryClient;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Foundation::HANDLE;

/// How long the first call waits for `openvmm.exe` to start serving.
const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Delay between attempts to connect to `openvmm.exe`.
const RPC_RETRY_INTERVAL: Duration = Duration::from_millis(50);
/// Budget for a single `vmservice` call.
const RPC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a graceful shutdown waits for the guest to halt.
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long destroy waits for `TeardownVM` and for `openvmm.exe` to exit.
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(5);
/// How long destroy waits for `openvmm.exe` to answer `Quit`.
const QUIT_TIMEOUT: Duration = Duration::from_secs(2);
/// Extra time added to each operation's RPC budget before the actor gives up.
const OP_TIMEOUT_SLACK: Duration = Duration::from_secs(5);

/// Ordered state-operation requests to the per-VM actor.
enum WorkerRpc {
    Op(Rpc<(OpId, WorkerOp), Result<u64, OpError>>),
}

/// Requests that bypass the operation queue.
enum WorkerControl {
    /// Aborts the matching operation if it is in flight or still queued.
    Cancel(OpId),
    /// Aborts outstanding operations and tears down the worker. Completes
    /// after teardown; no events are produced afterwards.
    Destroy(Rpc<(), ()>),
}

/// Manages a single out-of-process `openvmm.exe` worker via an async actor task
/// on its own `pal_async::DefaultPool`.
pub struct OpenVmmWorker {
    process_id: u32,
    process_handle: Option<Arc<OwnedHandle>>,
    job_handle: Option<OwnedHandle>,
    trace: Arc<VmTrace>,
    // Assigning the operation ID and sending under one lock keeps IDs
    // monotonic in queue order, which lets the actor discard late cancels.
    submit: Mutex<OpSubmitter>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    actor_task: Option<Task<()>>,
    event_task: Option<Task<()>>,
    driver: DefaultDriver,
}

struct OpSubmitter {
    last_op_id: OpId,
    tx: mesh::Sender<WorkerRpc>,
}

impl OpenVmmWorker {
    /// Launches `openvmm.exe --rpc` and starts the per-VM actor without
    /// waiting for the worker to come up.
    ///
    /// Process launch, Job Object setup, and VMSwitch port creation are
    /// synchronous kernel calls, so the host gets the process handle
    /// immediately. Submit [`WorkerOp::Initialize`] to connect to `openvmm.exe`
    /// and create the VM.
    pub fn spawn(config: WorkerConfig) -> Result<Self, LaunchError> {
        config.validate()?;
        let vm_sid = prepare_log_directory(&config)?;
        let paths = WorkerLaunchPaths::new(&config, vm_sid)?;
        paths.log_summary(&config);
        let create_req = build_vm_create_request(&config)?;
        let spawned = SpawnedWorker::launch(&config, &paths)?;
        let start = ActorStart::new(&config, paths, spawned, create_req)?;
        Ok(Self::start_actor(
            start.process_id,
            Some(start.process_handle),
            start.job_handle,
            start.driver,
            start.init,
            config.on_event,
            &start.log_suffix,
        ))
    }

    fn start_actor(
        process_id: u32,
        process_handle: Option<OwnedHandle>,
        job_handle: Option<OwnedHandle>,
        driver: DefaultDriver,
        init: ActorInit,
        on_event: Option<WorkerEventCallback>,
        name_suffix: &str,
    ) -> Self {
        let components = ActorComponents::new(&driver, init, on_event, name_suffix);
        Self {
            process_id,
            process_handle: process_handle.map(Arc::new),
            job_handle,
            trace: components.trace,
            submit: Mutex::new(OpSubmitter {
                last_op_id: 0,
                tx: components.req_tx,
            }),
            control_tx: components.control_tx,
            query: components.query,
            actor_task: Some(components.actor_task),
            event_task: components.event_task,
            driver,
        }
    }

    /// Returns the driver for the VM's IOCP thread, which runs the actor.
    pub fn driver(&self) -> &DefaultDriver {
        &self.driver
    }

    /// Returns the VM's trace, for failures that the adapter detects outside
    /// the worker.
    pub fn trace(&self) -> &Arc<VmTrace> {
        &self.trace
    }

    #[cfg(test)]
    fn from_test_connection(
        process_id: u32,
        endpoint: endpoint::RpcEndpoint,
        driver: DefaultDriver,
        on_event: Option<WorkerEventCallback>,
        trace: Arc<VmTrace>,
    ) -> Self {
        Self::start_actor(
            process_id,
            None,
            None,
            driver,
            ActorInit {
                process_wait: None,
                job: launch::ChildKillGuard::new(None, trace.clone()),
                switch_ports: Vec::new(),
                create_req: None,
                runtime: launch::RuntimeDirGuard::endpoint_only(endpoint, trace.clone()),
                trace,
            },
            on_event,
            "test",
        )
    }

    /// Returns the OS process identifier of the child `openvmm.exe` worker.
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Duplicates the child `openvmm.exe` process handle into the current
    /// process without involving the actor. The caller owns the returned
    /// handle and must close it.
    pub fn duplicate_process_handle(&self) -> Result<HANDLE, HandleError> {
        self.duplicate_handle(self.process_handle.as_deref(), "process")
    }

    /// Duplicates the worker's job object handle into the current process.
    /// The caller owns the returned handle and must close it.
    pub fn duplicate_job_handle(&self) -> Result<HANDLE, HandleError> {
        self.duplicate_handle(self.job_handle.as_ref(), "job")
    }

    fn duplicate_handle(
        &self,
        handle: Option<&OwnedHandle>,
        what: &'static str,
    ) -> Result<HANDLE, HandleError> {
        let res = handle
            .ok_or(HandleError::Unavailable(what))
            .and_then(|handle| {
                win32::duplicate_handle_raw(handle.as_handle())
                    .map_err(|source| HandleError::Duplicate { what, source })
            });
        if let Err(err) = &res {
            self.trace.error(ErrorChain(err));
        }
        res
    }

    /// Queues `op` behind any earlier operations and returns its ID and a
    /// future for its result. The operation runs whether or not the future
    /// is polled.
    pub fn submit(&self, op: WorkerOp) -> (OpId, PendingOp) {
        let mut submit = self.submit.lock();
        submit.last_op_id += 1;
        let op_id = submit.last_op_id;
        let rpc = submit.tx.call(WorkerRpc::Op, (op_id, op));
        let pending = PendingOp {
            op_id,
            rpc,
            trace: self.trace.clone(),
        };
        (op_id, pending)
    }

    /// Submits `op` and waits for it to complete.
    #[cfg(test)]
    pub async fn run(&self, op: WorkerOp) -> Result<OpCompletion, OpError> {
        self.submit(op).1.await
    }

    /// Aborts operation `op_id` if it is still queued or in flight. A cancel
    /// for an operation that already completed, or for an ID not yet
    /// assigned, has no effect.
    ///
    /// An aborted operation fails with a cancellation error. Abort only means
    /// the adapter stopped waiting; a command already sent to `openvmm.exe`
    /// may still take effect.
    pub fn cancel(&self, op_id: OpId) {
        // The actor remembers cancels for operations it has not dequeued, so
        // an unassigned ID would otherwise abort the operation that later
        // receives it.
        let submit = self.submit.lock();
        if op_id > submit.last_op_id {
            return;
        }
        self.control_tx.send(WorkerControl::Cancel(op_id));
    }

    /// Aborts outstanding operations, tears down the VM, and stops
    /// `openvmm.exe`. When the returned future completes, the worker has
    /// released every resource and will invoke no further event callbacks.
    pub fn destroy(mut self) -> impl Future<Output = ()> + Send + 'static {
        let destroyed = self.control_tx.call(WorkerControl::Destroy, ());
        let actor_task = self.actor_task.take();
        let event_task = self.event_task.take();
        async move {
            let _ = destroyed.await;
            if let Some(task) = actor_task {
                task.await;
            }
            // The actor dropped the event sender on exit, so the forwarding
            // task finishes after delivering any events already queued.
            if let Some(task) = event_task {
                task.await;
            }
        }
    }

    /// Queries the current VM state via `PropertiesVM` on a connection that
    /// never queues behind state operations.
    pub fn query_state(
        &self,
    ) -> impl Future<Output = Result<VmState, QueryError>> + Send + 'static {
        let process = self.process_handle.clone();
        self.run_query(move |query| async move { query.query_state(process.as_deref()).await })
    }

    /// Runs `f` on the query connection and traces a failure.
    fn run_query<T, E, F, Fut>(&self, f: F) -> impl Future<Output = Result<T, E>> + Send + 'static
    where
        F: FnOnce(Arc<QueryClient>) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        E: std::error::Error + 'static,
    {
        let query = self.query.clone();
        let fut = f(query.clone());
        async move {
            let res = fut.await;
            query.record_error(res)
        }
    }
}

impl Drop for OpenVmmWorker {
    fn drop(&mut self) {
        // Fallback when `destroy` was not used: closing the request and
        // control channels makes the actor tear down on its own.
        if let Some(task) = self.actor_task.take() {
            task.detach();
        }
        if let Some(task) = self.event_task.take() {
            task.detach();
        }
    }
}

#[cfg(test)]
pub mod test_support;

#[cfg(test)]
mod tests;
