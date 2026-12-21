// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lower-level async io-uring support, not tied to an executor model.

use ::smallbox::SmallBox;
use ::smallbox::space::S4;
use io_uring::IoUring;
use io_uring::squeue;
use pal::unix::SyscallResult;
use pal::unix::affinity::CpuSet;
use pal::unix::while_eintr;
use parking_lot::Mutex;
use slab::Slab;
use smallbox::smallbox;
use std::any::Any;
use std::collections::VecDeque;
use std::fmt::Debug;
use std::io;
use std::os::unix::prelude::*;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

/// An object that owns memory needed for an asynchronous IO.
///
/// This object is passed to the ring to ensure that any pointers referenced by
/// the IO are kept alive for the duration of the IO, even if the issuing task
/// is dropped or forgotten.
///
/// The internals use a SmallBox<_, S4> to avoid allocations for common sizes.
pub struct IoMemory(SmallBox<dyn Any + Sync + Send + Unpin, S4>);

impl IoMemory {
    /// Creates a new memory, erasing the type.
    pub fn new(v: impl 'static + Sync + Send + Unpin) -> Self {
        Self(smallbox!(v))
    }

    /// Converts the memory back to an unerased type.
    ///
    /// Panics if the type is not the same as that of the object passed to
    /// `new`.
    pub fn downcast<T: Any>(self) -> T {
        // Remove the Unpin bound so that `downcast` is available.
        //
        // SAFETY: The vtable for Any is the same as Any + Sync + Send + Unpin.
        let inner: SmallBox<dyn Any, S4> = unsafe { std::mem::transmute(self.0) };
        let inner: SmallBox<T, _> = inner.downcast().unwrap();
        inner.into_inner()
    }
}

impl Debug for IoMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("IoMemory").finish_non_exhaustive()
    }
}

/// An IO submission ring.
pub struct IoRing {
    inner: Arc<RingInner>,
}

struct RingInner {
    ring: IoUring,
    state: Mutex<RingState>,
    pending_io_count: AtomicUsize,
}

struct RingState {
    // The list of outstanding IOs. This is locked with a single Mutex because
    // IOs are generally expected to be issued and completed on a single thread,
    // so contention should be rare.
    iocbs: Slab<Iocb>,
    // Entries not yet pushed into the submission ring, including deferred
    // submissions and entries that did not fit in the ring.
    //
    // FUTURE: instead of maintaining a queue, consider providing backpressure
    // to initiators.
    queue: VecDeque<QueueEntry>,
    // The number of entries ever pushed to the submission queue. Only this
    // process pushes entries, always with this lock held, so the low 32 bits
    // track the kernel's tail. A 64-bit count prevents a long-lived IO's
    // position from aliasing a newer entry's.
    sq_tail: u64,
}

impl RingState {
    /// Records that `entry` was pushed to the submission queue.
    fn pushed(&mut self, entry: &QueueEntry) {
        if let Some(idx) = entry.iocb_idx {
            self.iocbs[idx].submission = Submission::Pushed(self.sq_tail);
        }
        self.sq_tail += 1;
    }
}

impl Debug for IoRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoRing").finish_non_exhaustive()
    }
}

impl AsFd for IoRing {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: fd is valid as long as `ring`
        unsafe { BorrowedFd::borrow_raw(self.inner.ring.as_raw_fd()) }
    }
}

struct QueueEntry {
    sqe: squeue::Entry,
    iocb_idx: Option<usize>,
}

struct FlushResult {
    sq_len: usize,
    has_more: bool,
}

/// An IO completion ring.
pub struct IoCompletionRing {
    inner: Arc<RingInner>,
    // Keep this Vec around to avoid repeated allocations.
    results: Vec<Result<Waker, Iocb>>,
}

impl IoCompletionRing {
    /// Processes the completion ring, waking any tasks waiting on IO.
    pub fn process(&mut self) {
        // Collect the wakers and dropped IO with the IOCB lock held.
        {
            let mut state = self.inner.state.lock();
            // SAFETY: Callers of `completion_shared` must ensure that no other
            // `CompletionQueue` may exist at the time of the call. This is
            // guaranteed because there is only once instance of
            // IoCompletionRing per io-uring.
            while let Some(cqe) = unsafe { self.inner.ring.completion_shared().next() } {
                let result = cqe.result();

                if cqe.user_data() != !0 {
                    let idx = cqe.user_data() as usize;
                    let iocb = &mut state.iocbs[idx];
                    match std::mem::replace(&mut iocb.state, IoState::Completed(result)) {
                        IoState::Waiting(waker) => {
                            self.results.push(Ok(waker));
                        }
                        IoState::Completed(_) => panic!("io double completed"),
                        IoState::Dropped => {
                            self.results.push(Err(state.iocbs.remove(idx)));
                            self.inner.pending_io_count.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        // Wake the tasks and drop IOCBs outside the lock.
        for result in self.results.drain(..) {
            if let Ok(waker) = result {
                waker.wake();
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        // SAFETY: there is only one instance of this type per io-uring, so
        // there cannot be other concurrent users of the completion ring.
        unsafe { self.inner.ring.completion_shared().is_empty() }
    }
}

impl IoRing {
    /// Creates a new `IoRing` wrapper and the underlying kernel io-uring.
    ///
    /// # Arguments
    ///
    /// * `size` - The maximum number of entries in the submission queue. The completion queue is
    ///   twice the size of the submission queue. Note that this is not strictly a limit on the maximum
    ///   number of outstanding I/Os, rather it's the maximum number of I/Os that the IoRing client
    ///   can allow to batch (either in the submission or completion paths).
    ///
    /// Returns `ErrorKind::Unsupported` if the kernel does not advertise the
    /// required resource-tagging capability.
    pub fn new(size: u32) -> Result<(IoRing, IoCompletionRing), io::Error> {
        // `cancel_io` relies on the kernel consuming submission queue entries
        // only within `io_uring_enter`, with the lock that the syscall takes to
        // submit held. SQPOLL is disabled, and callers must not use SQE flags
        // that defer file lookup past submission.
        let ring = IoUring::builder().build(size)?;
        // Use resource tagging as a cheap proxy for the 5.13-era submission
        // behavior. The EBUSY guard below remains necessary for backports or
        // kernels where submit still returns EBUSY on CQ overflow.
        if !ring.params().is_feature_resource_tagging() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "io_uring resource-tagging capability is required",
            ));
        }
        let inner = Arc::new(RingInner {
            ring,
            state: Mutex::new(RingState {
                iocbs: Slab::new(),
                queue: VecDeque::with_capacity(size as usize),
                sq_tail: 0,
            }),
            pending_io_count: AtomicUsize::new(0),
        });

        let this = IoRing {
            inner: inner.clone(),
        };
        let cring = IoCompletionRing {
            inner,
            results: Vec::new(),
        };
        Ok((this, cring))
    }

    /// Sets the maximum bounded and unbounded workers (per NUMA node) for the
    /// ring.
    pub fn set_iowq_max_workers(
        &self,
        bounded: Option<u32>,
        unbounded: Option<u32>,
    ) -> io::Result<()> {
        self.inner
            .ring
            .submitter()
            .register_iowq_max_workers(&mut [bounded.unwrap_or(0), unbounded.unwrap_or(0)])
    }

    /// io_uring doesn't support IORING_REGISTER_IOWQ_AFF yet, so create an unsafe version.
    /// We should use the io_uring API in the future.
    pub fn set_iowq_affinity(&self, cpu_set: &CpuSet) -> io::Result<()> {
        // SAFETY: calling as documented, with appropriately-sized buffer.
        // According to the doc, IORING_REGISTER_IOWQ_AFF expects nr_args as the
        // byte size of cpu mask.
        unsafe {
            let ret = libc::syscall(
                libc::SYS_io_uring_register,
                self.inner.ring.as_raw_fd(),
                17, // IORING_REGISTER_IOWQ_AFF
                cpu_set.as_ptr(),
                cpu_set.buffer_len(),
            );

            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Submits queued SQEs to the kernel. Returns `None` if the completion
    /// queue is full (`EBUSY`) and no further submissions can make progress
    /// until completions are drained.
    fn try_submit(&self) -> Option<usize> {
        match self.submit_sqes() {
            Ok(n) => Some(n),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                tracing::trace!("completion queue is full");
                None
            }
            Err(e) => panic!("iouring submit failed: {}", e),
        }
    }

    fn submit_sqes(&self) -> io::Result<usize> {
        while_eintr(|| self.inner.ring.submit())
    }

    fn sqe(entry: &QueueEntry) -> squeue::Entry {
        let user_data = entry.iocb_idx.map_or(!0, |idx| idx as u64);
        entry.sqe.clone().user_data(user_data)
    }

    // Flushes as many entries as possible from the userspace queue to the
    // submission queue and optionally queues a new entry, preserving FIFO
    // order.
    fn flush_queue(&self, state: &mut RingState, new_entry: Option<QueueEntry>) -> FlushResult {
        assert_eq!(std::ptr::from_mut(state), self.inner.state.data_ptr());
        // SAFETY: Callers of submission_shared must ensure that no other
        // SubmissionQueue may exist at the time of the call. This is guaranteed
        // by holding the lock associated with `state`.
        let mut ring = unsafe { self.inner.ring.submission_shared() };

        while let Some(entry) = state.queue.front() {
            // SAFETY: callers of `new_io`, `push`, and `cancel_io` guarantee
            // that the SQE is valid.
            if unsafe { ring.push(&Self::sqe(entry)) }.is_err() {
                break;
            }
            let entry = state.queue.pop_front().unwrap();
            state.pushed(&entry);
        }

        if let Some(entry) = new_entry {
            // Preserve FIFO ordering: only push directly to the ring if all
            // earlier queued entries have been flushed.
            // SAFETY: callers of `new_io`, `push`, and `cancel_io` guarantee
            // that the SQE is valid.
            if !state.queue.is_empty() || unsafe { ring.push(&Self::sqe(&entry)) }.is_err() {
                state.queue.push_back(entry);
            } else {
                state.pushed(&entry);
            }
        }

        FlushResult {
            sq_len: ring.len(),
            has_more: !state.queue.is_empty(),
        }
    }

    fn finish_submit(&self, mut res: FlushResult) {
        while res.sq_len > 0 {
            let Some(submitted) = self.try_submit() else {
                break;
            };
            if !res.has_more && submitted >= res.sq_len {
                break;
            }
            res = self.flush_queue(&mut self.inner.state.lock(), None);
        }
    }

    /// Submits as many entries as possible.
    pub fn submit(&self) {
        let res = self.flush_queue(&mut self.inner.state.lock(), None);
        self.finish_submit(res);
    }

    /// Submits at most one batch when the deferred queue reaches SQ capacity.
    pub(crate) fn submit_full_batch(&self) {
        let mut state = self.inner.state.lock();
        if state.queue.len() >= self.inner.ring.params().sq_entries() as usize {
            let res = self.flush_queue(&mut state, None);
            drop(state);
            if res.sq_len > 0 {
                self.try_submit();
            }
        }
    }

    /// Submits as many entries as possible and waits for the next completion.
    pub fn submit_and_wait(&self) {
        // Push entries from the userspace queue, submitting intermediate
        // batches if the queue exceeds SQ capacity so no entries are left
        // stranded while waiting for a completion.
        loop {
            let res = self.flush_queue(&mut self.inner.state.lock(), None);
            if !res.has_more || res.sq_len == 0 || self.try_submit().is_none() {
                break;
            }
        }

        // Attempt to submit remaining entries and wait for a completion.
        while_eintr(|| self.inner.ring.submit_and_wait(1)).unwrap_or_else(|e| {
            assert_eq!(e.raw_os_error(), Some(libc::EBUSY));
            tracing::trace!("completion queue is full");
            // Completion queue is full. Wait on the ring fd without submitting any entries,
            // the caller will consume some completion entries and try to submit again.
            let mut pollfd = libc::pollfd {
                fd: self.inner.ring.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: calling poll with a valid pollfd.
            unsafe {
                while_eintr(|| libc::poll(&mut pollfd, 1, -1).syscall_result()).unwrap();
            };
            0
        });
    }

    /// Pushes a new IO in the ring and optionally submits it. Returns an index
    /// to be used for tracking.
    ///
    /// The IO can be polled for completion with [`Self::poll_io`], or the
    /// result discarded with [`Self::drop_io`].
    ///
    /// # Safety
    ///
    /// The caller must ensure that `sqe` is valid and that `io_mem` will ensure
    /// the lifetime of any required buffers. The SQE must not use
    /// `IOSQE_ASYNC`, `IOSQE_IO_DRAIN`, `IOSQE_IO_LINK`, or
    /// `IOSQE_IO_HARDLINK`, since these can defer file lookup beyond
    /// `io_uring_enter`.
    ///
    /// If this IO may be cancelled before completion and its file descriptors
    /// closed or reused, the caller must ensure the opcode captures those
    /// descriptors during submission. Some opcodes can defer or retry file
    /// lookup without the flags above, such as `OPENAT`/`OPENAT2` with
    /// `O_CREAT`, `O_TRUNC`, or `O_TMPFILE`, and `CLOSE` on a file with a flush
    /// method. Keep descriptors used by such operations open and unchanged
    /// until completion.
    pub unsafe fn new_io(
        &self,
        sqe: squeue::Entry,
        io_mem: IoMemory,
        waker: Waker,
        submit: bool,
    ) -> usize {
        let iocb_idx;
        let res = {
            let mut state = self.inner.state.lock();
            iocb_idx = state.iocbs.insert(Iocb {
                state: IoState::Waiting(waker),
                submission: Submission::Queued,
                io_mem,
            });
            self.inner.pending_io_count.fetch_add(1, Ordering::Relaxed);
            let entry = QueueEntry {
                sqe,
                iocb_idx: Some(iocb_idx),
            };
            if submit {
                Some(self.flush_queue(&mut state, Some(entry)))
            } else {
                state.queue.push_back(entry);
                None
            }
        };

        if let Some(res) = res {
            self.finish_submit(res);
        }

        iocb_idx
    }

    /// Pushes an IO to the ring and optionally submits it.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `sqe` is valid and does not reference any
    /// external buffers. The SQE must not use `IOSQE_ASYNC`, `IOSQE_IO_DRAIN`,
    /// `IOSQE_IO_LINK`, or `IOSQE_IO_HARDLINK`, since these can defer file
    /// lookup beyond `io_uring_enter`.
    pub unsafe fn push(&self, sqe: squeue::Entry, submit: bool) {
        let entry = QueueEntry {
            sqe,
            iocb_idx: None,
        };
        let res = {
            let mut state = self.inner.state.lock();
            if submit {
                Some(self.flush_queue(&mut state, Some(entry)))
            } else {
                state.queue.push_back(entry);
                None
            }
        };
        if let Some(res) = res {
            self.finish_submit(res);
        }
    }

    /// Checks whether the specified opcode is supported by this `IoRing`.
    pub fn probe(&self, opcode: u8) -> bool {
        let mut probe = io_uring::Probe::new();
        self.inner
            .ring
            .submitter()
            .register_probe(&mut probe)
            .unwrap();
        probe.is_supported(opcode)
    }

    /// Polls an IO for completion.
    ///
    /// If the IO is completed, returns the status and associated memory object.
    /// The IO is no longer tracked after this, so do not call `drop_io`.
    pub fn poll_io(&self, cx: &mut Context<'_>, idx: usize) -> Poll<(i32, IoMemory)> {
        let mut state = self.inner.state.lock();
        let iocb = &mut state.iocbs[idx];
        let _old_waker = match &mut iocb.state {
            IoState::Waiting(old_waker) => {
                if old_waker.will_wake(cx.waker()) {
                    None
                } else {
                    Some(std::mem::replace(old_waker, cx.waker().clone()))
                }
            }
            IoState::Completed(status) => {
                let status = *status;
                let iocb = state.iocbs.remove(idx);
                self.inner.pending_io_count.fetch_sub(1, Ordering::Relaxed);
                return Poll::Ready((status, iocb.io_mem));
            }
            IoState::Dropped => {
                panic!("polling dropped io");
            }
        };
        // Waker destruction may re-enter the ring.
        drop(state);
        Poll::Pending
    }

    /// Releases an IO without consuming its result.
    ///
    /// This does not cancel the IO. It just directs the completion ring to
    /// release the associated resources after the IO completes, since no task
    /// plans to poll it.
    pub fn drop_io(&self, idx: usize) {
        let mut state = self.inner.state.lock();
        let iocb = &mut state.iocbs[idx];
        match std::mem::replace(&mut iocb.state, IoState::Dropped) {
            IoState::Waiting(waker) => {
                drop(state);
                drop(waker);
            }
            IoState::Completed(_) => {
                let iocb = state.iocbs.remove(idx);
                self.inner.pending_io_count.fetch_sub(1, Ordering::Relaxed);
                drop(state);
                drop(iocb);
            }
            IoState::Dropped => {
                panic!("double dropped an io");
            }
        }
    }

    /// Cancels an IO by submitting `cancel`, an entry such as `AsyncCancel`
    /// that targets the IO's user data.
    ///
    /// When this returns, the kernel has consumed the IO's submission entry or
    /// the IO was removed before submission. For operations that capture their
    /// file descriptors during submission, the caller may then close or reuse
    /// those descriptors even if the IO has not completed. This does not wait
    /// for cancellation to complete or protect operations that defer or retry
    /// file lookup; their descriptors must remain open and unchanged until the
    /// IO completes.
    ///
    /// A request not yet pushed to the submission ring is removed from the
    /// userspace queue and completed as cancelled. For a request already in
    /// the ring, the cancel SQE is queued after it. If `submit` is true, this
    /// method submits until the kernel has consumed `cancel` (and therefore
    /// also passed the target). If `submit` is false and the target has not
    /// been consumed yet, this method submits until the kernel has passed the
    /// target; this makes any later fd-number reuse safe. The request itself
    /// may run before the cancel takes effect.
    ///
    /// If `submit` is false and the target has already been consumed, `cancel`
    /// may remain queued until the next call to [`Self::submit`] or
    /// [`Self::submit_and_wait`].
    ///
    /// # Safety
    ///
    /// The caller must ensure that `cancel` is valid and does not reference any
    /// external buffers. The SQE must not use `IOSQE_ASYNC`, `IOSQE_IO_DRAIN`,
    /// `IOSQE_IO_LINK`, or `IOSQE_IO_HARDLINK`, since these can defer file
    /// lookup beyond `io_uring_enter`.
    /// If the caller will close or reuse a descriptor after this returns, the
    /// target IO must capture that descriptor during submission; otherwise,
    /// keep it open and unchanged until the target completes.
    pub unsafe fn cancel_io(&self, idx: usize, cancel: squeue::Entry, submit: bool) {
        let mut target_pos = None;
        let mut guard = self.inner.state.lock();
        let state = &mut *guard;
        let iocb = &mut state.iocbs[idx];
        if matches!(iocb.state, IoState::Completed(_)) {
            return;
        }
        match iocb.submission {
            Submission::Queued => {
                // The kernel has not seen the IO, so complete it now instead.
                let pos = state
                    .queue
                    .iter()
                    .position(|entry| entry.iocb_idx == Some(idx))
                    .expect("queued io not in queue");
                state.queue.remove(pos);
                match std::mem::replace(&mut iocb.state, IoState::Completed(-libc::ECANCELED)) {
                    IoState::Waiting(waker) => {
                        drop(guard);
                        waker.wake();
                    }
                    IoState::Dropped => {
                        let iocb = state.iocbs.remove(idx);
                        self.inner.pending_io_count.fetch_sub(1, Ordering::Relaxed);
                        drop(guard);
                        drop(iocb);
                    }
                    IoState::Completed(_) => unreachable!(),
                }
                return;
            }
            Submission::Pushed(pos) => {
                // SAFETY: holding the state lock guarantees that no other
                // `SubmissionQueue` exists.
                let unconsumed = unsafe { self.inner.ring.submission_shared() }.len() as u64;
                if state.sq_tail - pos <= unconsumed {
                    // Entering with a nonzero submission count takes the
                    // kernel's submission lock. Wait until the published head
                    // passes this entry before allowing its fd to be closed.
                    target_pos = Some(pos);
                }
            }
        }

        let entry = QueueEntry {
            sqe: cancel,
            iocb_idx: None,
        };
        let res = if submit || target_pos.is_some() {
            self.flush_queue(state, Some(entry))
        } else {
            state.queue.push_back(entry);
            return;
        };
        drop(guard);

        if let Some(pos) = target_pos {
            // Unwinding before the barrier could close the fd before kernel lookup.
            struct AbortOnUnwind;
            impl Drop for AbortOnUnwind {
                fn drop(&mut self) {
                    std::process::abort();
                }
            }
            let abort_on_unwind = AbortOnUnwind;

            loop {
                let submitted = self.submit_sqes();
                let state = self.inner.state.lock();
                // SAFETY: holding `state` excludes all other submission queue
                // handles.
                let unconsumed = unsafe { self.inner.ring.submission_shared() }.len() as u64;
                if state.sq_tail - pos > unconsumed {
                    break;
                }
                if let Err(error) = submitted {
                    drop(state);
                    tracing::error!(
                        %error,
                        "io_uring submission failed while cancellation was waiting for SQ consumption"
                    );
                    std::process::abort();
                }
            }
            std::mem::forget(abort_on_unwind);

            if submit {
                self.submit();
            }
        } else if submit {
            self.finish_submit(res);
        }
    }
}

impl inspect::Inspect for IoRing {
    fn inspect(&self, req: inspect::Request<'_>) {
        let state = self.inner.state.lock();
        let mut completed = 0;
        let mut waiting = 0;
        let mut dropped = 0;
        state.iocbs.iter().for_each(|i| match i.1.state {
            IoState::Waiting(_) => waiting += 1,
            IoState::Completed(_) => completed += 1,
            IoState::Dropped => dropped += 1,
        });
        req.respond()
            .field("iocbs_allocated", state.iocbs.len())
            .field("iocbs_queued", state.queue.len())
            .field("iocbs_waiting", waiting)
            .field("iocbs_completed", completed)
            .field("iocbs_dropped", dropped);
    }
}

#[derive(Debug)]
struct Iocb {
    state: IoState,
    submission: Submission,
    io_mem: IoMemory,
}

/// The state of an IO's submission queue entry.
#[derive(Debug, Copy, Clone)]
enum Submission {
    /// In the overflow queue.
    Queued,
    /// Pushed to this submission queue position.
    Pushed(u64),
}

/// The completion state of an asynchronous IO.
#[derive(Debug)]
enum IoState {
    Waiting(Waker),
    Completed(i32),
    Dropped,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threadpool::IoInitiator;
    use crate::threadpool::Worker;
    use crate::uring::FdWait;
    use io_uring::opcode;
    use pal_async::fd::PollFdReady;
    use pal_async::interest::InterestSlot;
    use pal_async::interest::PollEvents;
    use pal_async::task::Spawn;
    use pal_async::task::TaskQueue;
    use pal_async::task::task_queue;
    use pal_async::wait::PollWait;
    use pal_event::Event;
    use std::future::poll_fn;
    use std::sync::Barrier;
    use std::sync::Weak;
    use std::task::Wake;
    use test_with_tracing::test;

    struct WaitRing {
        ring: IoRing,
        completions: IoCompletionRing,
        worker: Arc<Worker>,
        queue: TaskQueue,
        initiator: IoInitiator,
    }

    struct WaitWaker {
        _wait: Option<FdWait<IoInitiator>>,
    }

    #[expect(clippy::manual_noop_waker)]
    impl Wake for WaitWaker {
        fn wake(self: Arc<Self>) {}
    }

    impl WaitRing {
        fn new() -> Option<Self> {
            let (ring, completions) = match IoRing::new(8) {
                Ok(ring) => ring,
                Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {
                    println!("Test case skipped (no IO-Uring support)");
                    return None;
                }
                Err(error) => panic!("failed to create test ring: {error}"),
            };
            if !ring.probe(opcode::LinkAt::CODE) {
                println!("Test case skipped (no nonblocking io_uring read support)");
                return None;
            }
            let (queue, scheduler) = task_queue("wait-drop");
            let worker = Arc::new(Worker::new(
                8,
                IoRing {
                    inner: ring.inner.clone(),
                },
            ));
            let initiator = worker.clone().initiator(scheduler);
            Some(Self {
                ring,
                completions,
                worker,
                queue,
                initiator,
            })
        }

        fn arm(&self, event: &Event) -> (FdWait<IoInitiator>, Weak<WaitWaker>, usize) {
            let mut wait = FdWait::new(self.initiator.clone(), event.as_fd().as_raw_fd(), 8);
            let waker = Arc::new(WaitWaker { _wait: None });
            let weak = Arc::downgrade(&waker);
            let waker = Waker::from(waker);
            assert!(
                wait.poll_wait(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let state = self.ring.inner.state.lock();
            assert_eq!(state.iocbs.len(), 1);
            let (index, _) = state.iocbs.iter().next().unwrap();
            (wait, weak, index)
        }

        fn assert_read_retained(&self, index: usize) {
            let state = self.ring.inner.state.lock();
            let read = state
                .iocbs
                .get(index)
                .expect("read buffer released before completion");
            assert!(matches!(read.state, IoState::Dropped));
        }

        fn drain(&mut self) {
            while self.ring.inner.pending_io_count.load(Ordering::Relaxed) != 0 {
                self.ring.submit_and_wait();
                self.completions.process();
            }
            let state = self.ring.inner.state.lock();
            assert!(state.iocbs.is_empty());
            assert!(state.queue.is_empty());
            assert!(self.completions.is_empty());
            assert!(self.completions.results.is_empty());
        }
    }

    #[test]
    fn dropped_wait_cancels_armed_read() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let (wait, waker, index) = ring.arm(&event);
        drop(wait);
        ring.assert_read_retained(index);
        ring.drain();
        assert!(waker.upgrade().is_none());
        event.signal();
        assert!(event.try_wait());
    }

    #[test]
    fn dropped_wait_finishes_pending_cancellation() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let (mut wait, waker, index) = ring.arm(&event);
        // Completions are not processed until drain(), so cancellation must pend.
        assert!(
            wait.poll_cancel_wait(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(wait);
        ring.assert_read_retained(index);
        ring.drain();
        assert!(waker.upgrade().is_none());
        event.signal();
        assert!(event.try_wait());
    }

    #[test]
    fn dropped_wait_handles_signal_race() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        for _ in 0..32 {
            let event = Event::new();
            let (wait, waker, index) = ring.arm(&event);
            let barrier = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    event.signal();
                });
                barrier.wait();
                drop(wait);
            });
            ring.assert_read_retained(index);
            ring.drain();
            assert!(waker.upgrade().is_none());
            event.try_wait();
            event.signal();
            assert!(event.try_wait());
        }
    }

    #[test]
    fn dropped_wait_releases_unconsumed_completion() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let (wait, waker, index) = ring.arm(&event);
        event.signal();
        ring.ring.submit_and_wait();
        ring.completions.process();
        {
            let state = ring.ring.inner.state.lock();
            assert!(matches!(state.iocbs[index].state, IoState::Completed(8)));
        }
        assert!(!event.try_wait());
        drop(wait);
        ring.drain();
        assert!(waker.upgrade().is_none());
    }

    #[test]
    fn dropped_io_releases_reentrant_waker() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let (wait, nested_waker, _) = ring.arm(&event);
        let waker = Arc::new(WaitWaker { _wait: Some(wait) });
        let weak = Arc::downgrade(&waker);
        // SAFETY: NOP references no external memory.
        let index = unsafe {
            ring.ring.new_io(
                opcode::Nop::new().build(),
                IoMemory::new(()),
                Waker::from(waker),
                false,
            )
        };
        ring.ring.drop_io(index);
        ring.drain();
        assert!(weak.upgrade().is_none());
        assert!(nested_waker.upgrade().is_none());
    }

    fn new_read(ring: &IoRing, event: &Event, submit: bool) -> usize {
        let mut buf = Box::new(0u64);
        let sqe = opcode::Read::new(
            io_uring::types::Fd(event.as_fd().as_raw_fd()),
            std::ptr::from_mut(&mut *buf).cast(),
            8,
        )
        .build();
        // SAFETY: the read targets `buf`, which `IoMemory` keeps alive.
        unsafe { ring.new_io(sqe, IoMemory::new(buf), Waker::noop().clone(), submit) }
    }

    fn cancel_async(ring: &IoRing, index: usize, submit: bool) {
        // SAFETY: AsyncCancel references no external memory and uses no
        // forbidden SQE flags.
        unsafe {
            ring.cancel_io(
                index,
                opcode::AsyncCancel::new(index as u64).build(),
                submit,
            );
        }
    }

    fn cancel(ring: &mut WaitRing, index: usize) -> i32 {
        cancel_async(&ring.ring, index, false);
        loop {
            if let Poll::Ready((result, _)) = ring
                .ring
                .poll_io(&mut Context::from_waker(Waker::noop()), index)
            {
                break result;
            }
            ring.ring.submit_and_wait();
            ring.completions.process();
        }
    }

    /// Atomically replaces `target`'s open file descriptor with a duplicate of
    /// `replacement` while keeping the descriptor number allocated, avoiding
    /// process-wide fd-table races with concurrent tests.
    fn replace_fd(target: &Event, replacement: &Event) {
        let target_fd = target.as_fd().as_raw_fd();
        let replacement_fd = replacement.as_fd().as_raw_fd();
        assert_ne!(target_fd, replacement_fd);
        // SAFETY: both `target_fd` and `replacement_fd` are live descriptors
        // owned by this test. `dup3` atomically replaces `target_fd`'s open
        // file description without releasing the descriptor number, so `target`
        // continues to own and close `target_fd`.
        let result = unsafe { libc::dup3(replacement_fd, target_fd, libc::O_CLOEXEC) };
        assert_eq!(result, target_fd);
    }

    #[test]
    fn cancel_queued_io() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        event.signal();
        let index = new_read(&ring.ring, &event, false);
        assert_eq!(cancel(&mut ring, index), -libc::ECANCELED);
        assert!(ring.ring.inner.state.lock().queue.is_empty());
        assert!(event.try_wait());
        ring.drain();
    }

    #[test]
    fn busy_worker_submits_a_full_deferred_batch() {
        let Some(ring) = WaitRing::new() else {
            return;
        };
        let mut batch = None;
        ring.worker.run(
            ring.completions,
            poll_fn(|cx| {
                if let Some(batch) = batch.take() {
                    for index in batch {
                        assert!(matches!(ring.ring.poll_io(cx, index), Poll::Ready((0, _))));
                    }
                    return Poll::Ready(());
                }

                batch = Some(
                    (0..ring.ring.inner.ring.params().sq_entries())
                        .map(|_| {
                            // SAFETY: NOP references no external memory.
                            unsafe {
                                ring.ring.new_io(
                                    opcode::Nop::new().build(),
                                    IoMemory::new(()),
                                    cx.waker().clone(),
                                    false,
                                )
                            }
                        })
                        .collect::<Vec<_>>(),
                );
                // Force the busy path instead of letting the worker submit
                // when it is about to sleep.
                cx.waker().wake_by_ref();
                Poll::Pending
            }),
        );
    }

    #[test]
    fn submit_and_wait_drains_deferred_queue_beyond_sq_capacity() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        // Queue more deferred blocking reads than the SQ capacity (8), followed
        // by a NOP. If `submit_and_wait` left the NOP stranded in the userspace
        // queue, it would block forever waiting for the reads to complete.
        let reads: Vec<_> = (0..10)
            .map(|_| new_read(&ring.ring, &event, false))
            .collect();
        // SAFETY: NOP references no external memory.
        let nop = unsafe {
            ring.ring.new_io(
                opcode::Nop::new().build(),
                IoMemory::new(()),
                Waker::noop().clone(),
                false,
            )
        };

        ring.ring.submit_and_wait();
        ring.completions.process();
        assert!(ring.ring.inner.state.lock().queue.is_empty());
        let Poll::Ready((result, _)) = ring
            .ring
            .poll_io(&mut Context::from_waker(Waker::noop()), nop)
        else {
            panic!("trailing NOP did not complete");
        };
        assert_eq!(result, 0);

        for index in reads {
            cancel_async(&ring.ring, index, false);
            ring.ring.drop_io(index);
        }
        ring.drain();
    }

    #[test]
    fn cancel_submit_retries_after_short_submit() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let index = new_read(&ring.ring, &event, true);

        // First verify that an SQE with an invalid flag bit actually causes a
        // short submit (1 of 2 SQEs consumed) on this kernel without
        // `IORING_SETUP_SUBMIT_ALL`.
        let failing_sqe = || {
            opcode::Nop::new()
                .build()
                .flags(squeue::Flags::from_bits_retain(1 << 7))
        };
        // SAFETY: NOP references no external memory and uses no forbidden
        // ordering/deferral flags; the undefined flag bit triggers EINVAL in
        // `io_init_req` so `io_submit_sqes` stops after consuming it.
        unsafe {
            ring.ring.push(failing_sqe(), false);
            ring.ring.push(opcode::Nop::new().build(), false);
        }
        {
            let mut state = ring.ring.inner.state.lock();
            ring.ring.flush_queue(&mut state, None);
            // SAFETY: holding `state` excludes all other submission queue
            // handles.
            assert_eq!(unsafe { ring.ring.inner.ring.submission_shared() }.len(), 2);
        }
        assert_eq!(ring.ring.inner.ring.submit().unwrap(), 1);
        ring.ring.submit();

        // Now stage the same failing SQE ahead of `cancel_io(..., true)`. The
        // first `io_uring_enter` stops after the failing SQE, leaving
        // `AsyncCancel` in the SQ; `cancel_io` must retry until `AsyncCancel`
        // is consumed.
        // SAFETY: same as above.
        unsafe {
            ring.ring.push(failing_sqe(), false);
        }
        {
            let mut state = ring.ring.inner.state.lock();
            ring.ring.flush_queue(&mut state, None);
        }

        cancel_async(&ring.ring, index, true);
        {
            let state = ring.ring.inner.state.lock();
            assert!(state.queue.is_empty());
            // SAFETY: holding `state` excludes all other submission queue
            // handles.
            assert_eq!(unsafe { ring.ring.inner.ring.submission_shared() }.len(), 0);
        }

        ring.ring.drop_io(index);
        ring.drain();
    }

    #[test]
    fn cancel_submit_drains_queued_entries_and_consumes_cancel() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let index = new_read(&ring.ring, &event, true);

        // Queue more deferred entries than SQ capacity (8) so the cancel SQE
        // overflows into `state.queue` and must be flushed and submitted.
        for _ in 0..10 {
            // SAFETY: NOP references no external memory.
            unsafe {
                ring.ring.push(opcode::Nop::new().build(), false);
            }
        }

        cancel_async(&ring.ring, index, true);
        {
            let state = ring.ring.inner.state.lock();
            assert!(state.queue.is_empty());
            // SAFETY: holding `state` excludes all other submission queue
            // handles.
            assert_eq!(unsafe { ring.ring.inner.ring.submission_shared() }.len(), 0);
        }

        ring.ring.drop_io(index);
        ring.drain();
    }

    #[test]
    fn cancel_pushed_io_waits_until_its_fd_is_looked_up() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let index = new_read(&ring.ring, &event, false);

        let target_pos = {
            let mut state = ring.ring.inner.state.lock();
            ring.ring.flush_queue(&mut state, None);
            match state.iocbs[index].submission {
                Submission::Pushed(pos) => pos,
                Submission::Queued => panic!("read was not pushed"),
            }
        };
        cancel_async(&ring.ring, index, false);
        {
            let state = ring.ring.inner.state.lock();
            // SAFETY: holding `state` excludes all other submission queue handles.
            let unconsumed = unsafe { ring.ring.inner.ring.submission_shared() }.len() as u64;
            assert!(state.sq_tail - target_pos > unconsumed);
        }

        // Reuse the descriptor for a new eventfd. If the read had not looked up
        // its fd by now, it could consume this event's signal.
        let replacement = Event::new();
        replace_fd(&event, &replacement);
        replacement.signal();

        ring.ring.drop_io(index);
        ring.drain();
        assert!(replacement.try_wait());
    }

    #[test]
    fn cancel_races_submit_and_wait_before_fd_reuse() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };

        // Exercise both deterministic orderings (cancel before submit_and_wait
        // and cancel after submit_and_wait has consumed the SQE) plus
        // concurrent races.
        for case in 0..18 {
            let event = Event::new();
            let index = new_read(&ring.ring, &event, false);
            {
                let mut state = ring.ring.inner.state.lock();
                ring.ring.flush_queue(&mut state, None);
            }

            let submitter = IoRing {
                inner: ring.ring.inner.clone(),
            };
            match case {
                0 => {
                    // Cancel first, then submit_and_wait sees the completion.
                    cancel_async(&ring.ring, index, true);
                    submitter.submit_and_wait();
                }
                1 => {
                    // submit_and_wait consumes the read and blocks first, then
                    // remote cancellation submits and wakes it.
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            submitter.submit_and_wait();
                        });
                        loop {
                            let state = ring.ring.inner.state.lock();
                            // SAFETY: holding `state` excludes all other
                            // submission queue handles.
                            let unconsumed =
                                unsafe { ring.ring.inner.ring.submission_shared() }.len();
                            drop(state);
                            if unconsumed == 0 {
                                break;
                            }
                            std::thread::yield_now();
                        }
                        cancel_async(&ring.ring, index, true);
                    });
                }
                _ => {
                    let barrier = Barrier::new(2);
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            barrier.wait();
                            submitter.submit_and_wait();
                        });
                        barrier.wait();
                        cancel_async(&ring.ring, index, true);
                    });
                }
            }

            let replacement = Event::new();
            replace_fd(&event, &replacement);
            replacement.signal();
            ring.ring.drop_io(index);
            ring.drain();
            assert!(replacement.try_wait());
        }
    }

    #[test]
    fn dropped_fd_ready_cancels_poll() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let mut ready =
            crate::uring::FdReady::new(ring.initiator.clone(), event.as_fd().as_raw_fd());
        assert!(
            ready
                .poll_fd_ready(
                    &mut Context::from_waker(Waker::noop()),
                    InterestSlot::Read,
                    PollEvents::IN,
                )
                .is_pending()
        );
        drop(ready);
        // Without cancellation, the poll would never complete.
        ring.drain();
    }

    #[test]
    fn dropped_wait_allows_executor_shutdown() {
        let Some(ring) = WaitRing::new() else {
            return;
        };
        let WaitRing {
            ring,
            completions,
            worker,
            mut queue,
            initiator,
        } = ring;
        let weak_ring = Arc::downgrade(&ring.inner);
        let weak_worker = Arc::downgrade(&worker);
        let event = Event::new();
        let task_event = event.clone();
        let task_initiator = initiator.clone();
        let task_ring = IoRing {
            inner: ring.inner.clone(),
        };
        initiator
            .spawn("drop-wait", async move {
                let mut wait = FdWait::new(task_initiator, task_event.as_fd().as_raw_fd(), 8);
                poll_fn(|cx| {
                    assert!(wait.poll_wait(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                task_ring.submit();
                drop(wait);
            })
            .detach();
        drop(initiator);
        drop(ring);
        worker.run(completions, queue.run());
        assert!(weak_worker.upgrade().is_none());
        assert!(weak_ring.upgrade().is_none());
    }
}
