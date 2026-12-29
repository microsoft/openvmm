// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Rust wrappers that invoke host callbacks. [`HostCallback`] makes each
//! result callback ([`OpenVmmHyperVOnCompleteFn`],
//! [`OpenVmmHyperVOnStateFn`](super::OpenVmmHyperVOnStateFn)) run exactly
//! once, and [`c_event_forwarder`] adapts [`OpenVmmHyperVOnEventFn`] for
//! worker events.

use super::OpenVmmHyperVEvent;
use super::OpenVmmHyperVEventKind;
use super::OpenVmmHyperVOnCompleteFn;
use super::OpenVmmHyperVOnEventFn;
use super::ffi;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::WorkerEvent;
use crate::worker::WorkerEventCallback;
use crate::worker::WorkerEventKind;
use std::borrow::Cow;
use std::ffi::c_void;
use std::marker::PhantomData;
use std::sync::Arc;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::core::HRESULT;

/// A context pointer that the host passes with a callback and receives back
/// unchanged when the callback runs.
#[derive(Copy, Clone)]
pub(super) struct HostContext(*mut c_void);

// SAFETY: The ABI requires each callback to be thread-safe and its context to
// stay valid until the callback's last call, so the pointer may move to, and
// be used from, the worker's IOCP thread.
unsafe impl Send for HostContext {}
// SAFETY: As above.
unsafe impl Sync for HostContext {}

impl HostContext {
    /// Wraps the context pointer that the host passed with a callback.
    pub(super) fn new(context: *mut c_void) -> Self {
        Self(context)
    }

    /// Returns the pointer. Closures call this rather than reading the field,
    /// so they capture the `Send` wrapper rather than the raw pointer.
    pub(super) fn get(self) -> *mut c_void {
        self.0
    }
}

/// Owns a host callback that receives a result. The callback runs exactly
/// once: with the result, with `E_UNEXPECTED` if `deliver` panics, or with
/// `E_ABORT` if this is dropped first.
///
/// `deliver` must invoke the C callback as its last step and must not panic
/// for an `Err` input. A panic in `deliver` then means that the callback did
/// not run.
pub(super) struct HostCallback<T, D: Fn(Result<T, HRESULT>)> {
    trace: Arc<VmTrace>,
    /// Names the callback in the trace if it is abandoned.
    name: Cow<'static, str>,
    deliver: D,
    pending: bool,
    /// Marks `T` as used; otherwise it appears only in `D`'s bound.
    _result: PhantomData<fn(T)>,
}

impl<T, D: Fn(Result<T, HRESULT>)> HostCallback<T, D> {
    /// Creates a pending callback. `name` identifies it in the trace if it is
    /// abandoned, and `deliver` passes a result to the C callback.
    pub(super) fn new(trace: Arc<VmTrace>, name: impl Into<Cow<'static, str>>, deliver: D) -> Self {
        Self {
            trace,
            name: name.into(),
            deliver,
            pending: true,
            _result: PhantomData,
        }
    }

    /// Returns the name given to [`Self::new`].
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Delivers `result`, or `E_UNEXPECTED` if `deliver` panics. Consumes the
    /// callback so that dropping it cannot report `E_ABORT` as well.
    pub(super) fn complete(mut self, result: Result<T, HRESULT>) {
        self.pending = false;
        if ffi::catch_panic(Some(&self.trace), || (self.deliver)(result)).is_none() {
            self.fail(win32::HR_UNEXPECTED);
        }
    }

    fn fail(&self, hr: HRESULT) {
        ffi::try_void(&self.trace, || (self.deliver)(Err(hr)));
    }
}

impl<T, D: Fn(Result<T, HRESULT>)> Drop for HostCallback<T, D> {
    fn drop(&mut self) {
        if self.pending {
            self.pending = false;
            self.trace
                .error(format_args!("{} abandoned before completion", self.name));
            self.fail(E_ABORT);
        }
    }
}

/// Returns the callback for accepted operation `operation_id`. It passes the
/// operation's sequence number, or its failure `HRESULT` with sequence 0, to
/// `on_complete`.
pub(super) fn op_completion(
    trace: Arc<VmTrace>,
    on_complete: OpenVmmHyperVOnCompleteFn,
    context: HostContext,
    operation_id: u64,
) -> HostCallback<u64, impl Fn(Result<u64, HRESULT>) + Send + 'static> {
    HostCallback::new(trace, format!("operation {operation_id}"), move |result| {
        let (hr, sequence) = match result {
            Ok(sequence) => (win32::HR_OK, sequence),
            Err(hr) => (hr, 0),
        };
        // SAFETY: The caller of the `worker.*` function that accepted the
        // operation guarantees that `on_complete` is thread-safe and that
        // `context` stays valid until it runs.
        unsafe { on_complete(context.get(), operation_id, hr, sequence) }
    })
}

/// Adapts a C event callback to a [`WorkerEventCallback`]. Converts each
/// [`WorkerEvent`] to an [`OpenVmmHyperVEvent`] and passes it to `on_event`.
pub(super) fn c_event_forwarder(
    trace: Arc<VmTrace>,
    on_event: OpenVmmHyperVOnEventFn,
    context: HostContext,
) -> WorkerEventCallback {
    Arc::new(move |event: WorkerEvent| {
        let (kind, exit_code) = match event.kind {
            WorkerEventKind::GuestHalted => (OpenVmmHyperVEventKind::GuestHalted, None),
            WorkerEventKind::WorkerExited { exit_code } => {
                (OpenVmmHyperVEventKind::WorkerExited, exit_code)
            }
        };
        let c_event = OpenVmmHyperVEvent {
            struct_size: size_of::<OpenVmmHyperVEvent>() as u32,
            kind: kind as u32,
            sequence: event.sequence,
            exit_code: exit_code.unwrap_or(0),
            has_exit_code: exit_code.is_some().into(),
            reserved: [0; 3],
        };
        ffi::try_void(&trace, || {
            // SAFETY: The caller of `create_worker` guarantees that `on_event`
            // is thread-safe and that `context` remains valid until the
            // `worker.destroy` completion, which runs after the event task
            // finishes.
            unsafe { on_event(context.get(), &c_event) }
        });
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::tests::test_trace;
    use std::ptr;
    use std::sync::mpsc;
    use test_with_tracing::test;

    const DROPPED_OPERATION_ID: u64 = 42;
    const COMPLETED_OPERATION_ID: u64 = 43;
    const SEQUENCE: u64 = 7;
    const PANIC_SEQUENCE: u64 = 99;
    const EXITED_SEQUENCE: u64 = 11;
    const NO_CODE_SEQUENCE: u64 = 12;
    const EXIT_CODE: u32 = 0xC000_0005;

    type Completions = mpsc::Sender<(u64, HRESULT, u64)>;
    type Events = mpsc::Sender<OpenVmmHyperVEvent>;

    /// # Safety
    ///
    /// `ctx` must point to a live [`Completions`].
    unsafe extern "system" fn record(ctx: *mut c_void, id: u64, hr: HRESULT, sequence: u64) {
        // SAFETY: Tests pass a live `Completions` as the context.
        let tx = unsafe { &*ctx.cast::<Completions>() };
        tx.send((id, hr, sequence)).unwrap();
    }

    /// # Safety
    ///
    /// `ctx` must point to a live [`Events`], and `event` must be valid.
    unsafe extern "system" fn record_event(ctx: *mut c_void, event: *const OpenVmmHyperVEvent) {
        // SAFETY: Tests pass a live `Events` as the context, and `event` is
        // valid for the duration of the call.
        let (tx, event) = unsafe { (&*ctx.cast::<Events>(), *event) };
        tx.send(event).unwrap();
    }

    // Test: Forward `WorkerExited` events with and without an exit code.
    // Expected: Each C event has the `WorkerExited` kind, its own sequence,
    // and `has_exit_code` set only when the exit code is known.
    #[test]
    fn event_forwarder_reports_worker_exit_code() {
        let (tx, rx): (Events, _) = mpsc::channel();
        let context = HostContext::new(ptr::from_ref(&tx).cast_mut().cast());
        let forward = c_event_forwarder(test_trace(""), record_event, context);
        let exited = |sequence, exit_code| WorkerEvent {
            sequence,
            kind: WorkerEventKind::WorkerExited { exit_code },
        };
        forward(exited(EXITED_SEQUENCE, Some(EXIT_CODE)));
        forward(exited(NO_CODE_SEQUENCE, None));

        let events = rx.try_iter().collect::<Vec<_>>();
        let fields = events
            .iter()
            .map(|e| {
                assert_eq!(e.struct_size as usize, size_of::<OpenVmmHyperVEvent>());
                assert_eq!(e.kind, OpenVmmHyperVEventKind::WorkerExited as u32);
                assert_eq!(e.reserved, [0; 3]);
                (e.sequence, e.exit_code, e.has_exit_code)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            fields,
            [(EXITED_SEQUENCE, EXIT_CODE, 1), (NO_CODE_SEQUENCE, 0, 0)]
        );
    }

    // Test: Dropping an accepted operation's completion, and completing
    // another.
    // Expected: Each invokes the C callback exactly once with its own
    // operation ID: `E_ABORT` for the dropped one, the sequence for the other.
    #[test]
    fn op_completion_reports_each_operation_once() {
        let (tx, rx): (Completions, _) = mpsc::channel();
        let context = HostContext::new(ptr::from_ref(&tx).cast_mut().cast());
        drop(op_completion(
            test_trace(""),
            record,
            context,
            DROPPED_OPERATION_ID,
        ));
        op_completion(test_trace(""), record, context, COMPLETED_OPERATION_ID)
            .complete(Ok(SEQUENCE));
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [
                (DROPPED_OPERATION_ID, E_ABORT, 0),
                (COMPLETED_OPERATION_ID, win32::HR_OK, SEQUENCE)
            ]
        );
    }

    // Test: A host callback whose delivery panics, one that is dropped, and
    // one that completes.
    // Expected: Each delivers exactly once, with `E_UNEXPECTED`, `E_ABORT`,
    // and its result.
    #[test]
    fn host_callback_reports_each_outcome_once() {
        let (tx, rx) = mpsc::channel::<Result<u64, HRESULT>>();
        let callback = || {
            let tx = tx.clone();
            HostCallback::new(test_trace(""), "test callback", move |res| {
                assert_ne!(res, Ok(PANIC_SEQUENCE), "delivery panicked");
                tx.send(res).unwrap();
            })
        };
        callback().complete(Ok(PANIC_SEQUENCE));
        drop(callback());
        callback().complete(Ok(SEQUENCE));
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [Err(win32::HR_UNEXPECTED), Err(E_ABORT), Ok(SEQUENCE)]
        );
    }
}
