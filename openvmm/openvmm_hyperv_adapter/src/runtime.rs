// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-VM IOCP threads, panic containment and context close.

use crate::context::AdapterContext;
use crate::error::ErrorChain;
use crate::trace::HostEtw;
use crate::trace::VmTrace;
use crate::win32;
use futures::FutureExt as _;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use parking_lot::Mutex;
use std::any::Any;
use std::future::Future;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::thread::JoinHandle;
use thiserror::Error;

/// Tracks a context's IOCP threads and live workers, so that `closeContext`
/// can tell when the context is no longer in use.
#[derive(Default)]
pub struct RuntimeTracker {
    state: Mutex<TrackerState>,
}

#[derive(Default)]
struct TrackerState {
    /// Threads that have not been joined. A thread is joined only once its
    /// handle is signaled, which happens after its thread-local destructors
    /// have run, so the DLL can be unloaded once this list is empty.
    threads: Vec<JoinHandle<()>>,
    /// Workers that the host has not finished destroying. Their threads are
    /// not about to exit, so `closeContext` does not offer them to wait on.
    live_workers: usize,
}

impl TrackerState {
    /// Joins every thread that has terminated. Never blocks. Errors are
    /// written with no VM ID, because the threads may belong to any VM of the
    /// context.
    fn reap(&mut self, etw: &HostEtw) {
        let mut i = 0;
        while i < self.threads.len() {
            match win32::is_signaled(self.threads[i].as_handle()) {
                Ok(true) => {
                    // The thread has terminated, so this returns at once.
                    if self.threads.swap_remove(i).join().is_err() {
                        etw.error("IOCP thread exited with a panic");
                    }
                }
                Ok(false) => i += 1,
                Err(err) => {
                    etw.error(format_args!(
                        "failed to poll an IOCP thread: {}",
                        ErrorChain(&err)
                    ));
                    i += 1;
                }
            }
        }
    }
}

/// Starts a VM's IOCP thread, tracks it in the VM's context, and returns its
/// driver. Each VM has its own pool. The driver and its outstanding tasks
/// keep the scheduler alive until the last callback returns.
pub fn start_vm_driver(trace: Arc<VmTrace>) -> io::Result<DefaultDriver> {
    let pool = DefaultPool::new();
    let driver = pool.driver();
    let context = trace.context().clone();
    let thread = std::thread::Builder::new()
        .name(format!("openvmm-hyperv-{}", trace.vm_id))
        .spawn(move || {
            // A task started without `spawn_contained` can still panic, which
            // ends the pool. Report it while this VM's trace is at hand.
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| pool.run())) {
                trace.error(format_args!(
                    "IOCP thread panicked: {}",
                    panic_payload_to_string(&*payload)
                ));
            }
        })?;
    // The thread cannot exit before `driver` is dropped, so it is tracked
    // before it can run any callback.
    context.runtime.track(thread, &context.etw);
    Ok(driver)
}

/// Counts a worker as live from creation until it is dropped. While any
/// worker of a context is live, `closeContext` reports the context busy.
pub struct LiveWorker(Arc<AdapterContext>);

impl LiveWorker {
    pub fn new(context: &Arc<AdapterContext>) -> Self {
        context.runtime.state.lock().live_workers += 1;
        Self(context.clone())
    }
}

impl Drop for LiveWorker {
    fn drop(&mut self) {
        self.0.runtime.state.lock().live_workers -= 1;
    }
}

/// Why [`RuntimeTracker::join_stopped`] could not finish.
#[derive(Debug, Error)]
pub enum CloseError {
    /// Called on one of the context's runtime threads.
    #[error("closeContext was called on one of the context's runtime threads")]
    OnRuntimeThread,
    /// A worker of the context has not been destroyed.
    #[error("a worker of the context is still alive")]
    WorkersAlive,
    /// A runtime thread is still exiting. The handle has only `SYNCHRONIZE`
    /// access and is signaled once that thread has terminated.
    #[error("a runtime thread of the context is still exiting")]
    Pending(OwnedHandle),
    /// Duplicating the handle of an exiting thread failed.
    #[error("failed to duplicate the handle of an exiting runtime thread")]
    Duplicate(#[source] io::Error),
}

impl RuntimeTracker {
    /// Tracks a new runtime thread, first joining any that have terminated.
    /// Logs failures to `etw`.
    fn track(&self, thread: JoinHandle<()>, etw: &HostEtw) {
        let mut state = self.state.lock();
        state.reap(etw);
        state.threads.push(thread);
    }

    /// Joins every runtime thread that has terminated, logging failures to
    /// `etw`. Succeeds only when no workers and no threads are left.
    pub fn join_stopped(&self, etw: &HostEtw) -> Result<(), CloseError> {
        let mut state = self.state.lock();
        let current = std::thread::current().id();
        if state.threads.iter().any(|t| t.thread().id() == current) {
            return Err(CloseError::OnRuntimeThread);
        }
        if state.live_workers != 0 {
            return Err(CloseError::WorkersAlive);
        }
        state.reap(etw);
        // Duplicate the handle of the first thread still running, to return
        // to the caller. Do this under the lock: once it is released, the
        // next `closeContext` or `createWorker` call can join that thread and
        // close its handle.
        match state.threads.first() {
            Some(thread) => Err(win32::duplicate_handle_synchronize(thread.as_handle())
                .map_or_else(CloseError::Duplicate, CloseError::Pending)),
            None => Ok(()),
        }
    }
}

/// Returns the message of a panic payload, or a placeholder if the payload
/// is not a string.
pub fn panic_payload_to_string(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Runs `fut` and returns `None` if it panics, so that the panic cannot
/// unwind out of the pool and stop the VM's IOCP thread.
pub async fn contain_panic<F: Future>(trace: &VmTrace, name: &str, fut: F) -> Option<F::Output> {
    let mut fut = Box::pin(AssertUnwindSafe(fut).catch_unwind());
    match (&mut fut).await {
        Ok(output) => Some(output),
        Err(payload) => {
            trace.error(format_args!(
                "task {name} panicked: {}",
                panic_payload_to_string(&*payload)
            ));
            // The panicked future is dropped here, and its drop can panic too.
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| drop(fut))) {
                trace.error(format_args!(
                    "task {name} panicked on drop: {}",
                    panic_payload_to_string(&*payload)
                ));
            }
            None
        }
    }
}

/// Spawns `fut` on `driver` under [`contain_panic`]. A panic ends only this
/// task; the VM's other tasks keep running.
pub fn spawn_contained(
    driver: &DefaultDriver,
    trace: Arc<VmTrace>,
    name: impl Into<Arc<str>>,
    fut: impl Future<Output = ()> + Send + 'static,
) -> Task<()> {
    let name: Arc<str> = name.into();
    driver.spawn(name.clone(), async move {
        contain_panic(&trace, &name, fut).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::tests::test_context;
    use crate::context::tests::test_trace;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;
    use test_with_tracing::test;

    const CLOSE_TEST_TIMEOUT: Duration = Duration::from_secs(60);
    const CONTAINED_PANIC_TIMEOUT: Duration = Duration::from_secs(10);

    // Test: A task spawned with `spawn_contained` panics.
    // Expected: The VM's IOCP thread survives and runs the next task.
    #[test]
    fn contained_panic_leaves_pool_running() {
        let trace = test_trace("contain");
        let driver = start_vm_driver(trace.clone()).expect("start driver");
        let (tx, rx) = mpsc::channel();
        spawn_contained(&driver, trace.clone(), "panics", async {
            panic!("contained test panic");
        })
        .detach();
        spawn_contained(&driver, trace, "runs-after", async move {
            tx.send(()).expect("receiver is alive");
        })
        .detach();
        rx.recv_timeout(CONTAINED_PANIC_TIMEOUT)
            .expect("pool runs a task after a panic");
    }

    // Test: Drop the driver while its last callback is still running.
    // Expected: The callback cannot close its own context. An external close
    // returns a wait handle that stays unsignaled until the callback returns,
    // and then succeeds once that handle is signaled.
    #[test]
    fn close_refuses_runtime_thread_then_hands_out_wait_handle() {
        let trace = test_trace("close");
        let context = trace.context().clone();
        let driver = start_vm_driver(trace).expect("start driver");
        let (tx, rx) = mpsc::channel();
        let (resume, wait) = mesh::oneshot::<()>();
        let task_context = context.clone();
        driver
            .spawn("close-on-runtime", async move {
                let _ = tx.send(task_context.join_stopped());
                let _ = wait.await;
            })
            .detach();
        drop(driver);
        let result = rx.recv_timeout(CLOSE_TEST_TIMEOUT).expect("result");
        assert!(
            matches!(result, Err(CloseError::OnRuntimeThread)),
            "{result:?}"
        );
        let Err(CloseError::Pending(thread)) = context.join_stopped() else {
            panic!("expected a wait handle");
        };
        assert!(!win32::is_signaled(thread.as_handle()).expect("poll"));
        resume.send(());
        wait_signaled(&thread);
        context
            .join_stopped()
            .expect("close after the thread exited");
    }

    // Test: Close a context with a live worker and no thread, then again
    // after the worker is gone.
    // Expected: The first close reports `WorkersAlive`; the second succeeds.
    #[test]
    fn close_reports_live_workers() {
        let context = test_context();
        let live = LiveWorker::new(&context);
        let result = context.join_stopped();
        assert!(
            matches!(result, Err(CloseError::WorkersAlive)),
            "{result:?}"
        );
        drop(live);
        context.join_stopped().expect("close without workers");
    }

    // Test: A task spawned without `spawn_contained` panics.
    // Expected: The pool's thread exits, so a task spawned afterwards is
    // dropped without running, and the context then closes.
    #[test]
    fn uncontained_panic_stops_pool_and_close_succeeds() {
        let trace = test_trace("dead-pool");
        let context = trace.context().clone();
        let driver = start_vm_driver(trace).expect("start driver");
        driver
            .spawn("panics", async { panic!("uncontained test panic") })
            .detach();
        wait_for_close(&context);
        let (tx, rx) = mpsc::channel::<()>();
        driver
            .spawn("after-death", async move {
                let _ = tx.send(());
            })
            .detach();
        assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    // Test: Stop eight VM pools while two threads call `join_stopped` at
    // once.
    // Expected: Neither close succeeds until every thread's thread-local
    // destructors have run, since the pool stops before they run.
    #[test]
    fn close_waits_for_concurrent_thread_exits() {
        thread_local! {
            static UNTIL_EXIT: std::cell::OnceCell<Arc<()>> = const { std::cell::OnceCell::new() };
        }

        let context = test_context();
        let alive = Arc::new(());
        let mut drivers = Vec::new();
        for _ in 0..8 {
            let trace = Arc::new(VmTrace::new(context.clone(), "retire".into()));
            let driver = start_vm_driver(trace).expect("start driver");
            let token = alive.clone();
            futures::executor::block_on(driver.spawn("track-exit", async move {
                UNTIL_EXIT.with(|cell| cell.set(token).expect("new VM thread"));
            }));
            drivers.push(driver);
        }
        std::thread::scope(|scope| {
            let check = || {
                wait_for_close(&context);
                assert_eq!(Arc::strong_count(&alive), 1);
            };
            scope.spawn(check);
            drop(drivers);
            check();
        });
    }

    fn wait_signaled(handle: &OwnedHandle) {
        let deadline = Instant::now() + CLOSE_TEST_TIMEOUT;
        while !win32::is_signaled(handle.as_handle()).expect("poll") {
            assert!(Instant::now() < deadline, "thread never exited");
            std::thread::yield_now();
        }
    }

    fn wait_for_close(context: &AdapterContext) {
        loop {
            match context.join_stopped() {
                Ok(()) => break,
                Err(CloseError::Pending(thread)) => wait_signaled(&thread),
                Err(err) => panic!("join_stopped: {err:?}"),
            }
        }
    }
}
