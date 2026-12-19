// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lower-level async io-uring support, not tied to an executor model.

use ::smallbox::SmallBox;
use ::smallbox::space::S4;
use io_uring::IoUring;
use io_uring::opcode;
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
use std::sync::atomic::AtomicU8;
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
    sqes: SqeMapping,
    state: Mutex<RingState>,
    pending_io_count: AtomicUsize,
}

struct RingState {
    // The list of outstanding IOs. This is locked with a single Mutex because
    // IOs are generally expected to be issued and completed on a single thread,
    // so contention should be rare.
    iocbs: Slab<Iocb>,
    // The submission IO overflow queue.
    //
    // FUTURE: instead of maintaining a queue, consider providing backpressure
    // to initiators.
    queue: VecDeque<QueueEntry>,
    // The submission queue tail, mirroring the kernel's. All pushes happen
    // with this lock held, and the ring starts with a zero tail.
    sq_tail: u32,
}

impl RingState {
    fn note_pushed(&mut self, iocb_idx: Option<usize>) {
        if let Some(idx) = iocb_idx {
            let iocb = &mut self.iocbs[idx];
            if matches!(iocb.submission, Submission::Queued) {
                iocb.submission = Submission::Ring(self.sq_tail);
            }
        }
        self.sq_tail = self.sq_tail.wrapping_add(1);
    }
}

/// An opcode the kernel rejects with `EINVAL` before reading any other field
/// of the entry.
const REVOKED_OPCODE: u8 = u8::MAX;

/// `IORING_OFF_SQES` from the io_uring UAPI.
const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

/// A second mapping of the ring's submission queue entry array, used to revoke
/// entries the kernel has not consumed yet. The `io-uring` crate does not
/// expose its own mapping.
struct SqeMapping {
    ptr: std::ptr::NonNull<squeue::Entry>,
    entries: u32,
}

// SAFETY: the mapping is plain shared memory, and only opcode bytes are
// accessed through it, atomically.
unsafe impl Send for SqeMapping {}
// SAFETY: see above.
unsafe impl Sync for SqeMapping {}

impl SqeMapping {
    fn new(ring: &IoUring) -> io::Result<Self> {
        let entries = ring.params().sq_entries();
        assert!(entries.is_power_of_two());
        // SAFETY: mapping the ring's SQE array as documented by io_uring(7).
        // The kernel keeps the pages alive for the lifetime of the mapping.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                Self::len(entries),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring.as_raw_fd(),
                IORING_OFF_SQES,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: std::ptr::NonNull::new(ptr.cast()).unwrap(),
            entries,
        })
    }

    fn len(entries: u32) -> usize {
        entries as usize * size_of::<squeue::Entry>()
    }

    /// Returns the opcode of the entry at submission queue position `pos`.
    ///
    /// The `io-uring` crate initializes the submission queue's index array as
    /// the identity map, so position `pos` uses entry `pos & (entries - 1)`.
    fn opcode(&self, pos: u32) -> &AtomicU8 {
        // SAFETY: the index is in bounds, `opcode` is the first byte of
        // `io_uring_sqe`, and the kernel only reads the entries.
        unsafe {
            AtomicU8::from_ptr(
                self.ptr
                    .as_ptr()
                    .add((pos & (self.entries - 1)) as usize)
                    .cast(),
            )
        }
    }
}

impl Drop for SqeMapping {
    fn drop(&mut self) {
        // SAFETY: unmapping the mapping created in `new`.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), Self::len(self.entries));
        }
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
                    let result = if matches!(iocb.submission, Submission::Revoked) {
                        -libc::ECANCELED
                    } else {
                        result
                    };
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
    pub fn new(size: u32) -> Result<(IoRing, IoCompletionRing), io::Error> {
        // `revoke_io` relies on the kernel consuming submission queue entries
        // only within `io_uring_enter`, under the lock that the syscall takes
        // to submit. Do not enable SQPOLL, or use SQE flags (drain, link,
        // async) that defer file lookup past submission.
        let ring = IoUring::builder().build(size)?;
        let inner = Arc::new(RingInner {
            sqes: SqeMapping::new(&ring)?,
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

    fn try_submit(&self) {
        if let Err(e) = self.inner.ring.submit() {
            if e.raw_os_error() == Some(libc::EBUSY) {
                tracing::trace!("completion queue is full");
            } else {
                panic!("iouring submit failed: {}", e);
            }
        }
    }

    fn sqe(entry: &QueueEntry) -> squeue::Entry {
        entry
            .sqe
            .clone()
            .user_data(entry.iocb_idx.unwrap_or(!0) as u64)
    }

    // Flushes as many entries as possible from the overflow queue to the submission queue and
    // optionally queues a new entry.
    fn flush_queue(&self, state: &mut RingState, new_entry: Option<QueueEntry>) -> bool {
        assert_eq!(std::ptr::from_mut(state), self.inner.state.data_ptr());
        // SAFETY: Callers of submission_shared must ensure that no other
        // SubmissionQueue may exist at the time of the call. This is guaranteed
        // by holding the lock associated with `state`.
        unsafe {
            let mut ring = self.inner.ring.submission_shared();
            if ring.is_full() {
                tracing::trace!("submission queue is full");
                drop(ring);
                self.try_submit();
                ring = self.inner.ring.submission_shared();
            }

            while let Some(entry) = state.queue.front() {
                if ring.push(&Self::sqe(entry)).is_err() {
                    break;
                }
                let iocb_idx = entry.iocb_idx;
                state.queue.pop_front();
                state.note_pushed(iocb_idx);
            }

            if let Some(entry) = new_entry {
                if ring.push(&Self::sqe(&entry)).is_err() {
                    state.queue.push_back(entry);
                } else {
                    state.note_pushed(entry.iocb_idx);
                }
            }

            !ring.is_empty()
        }
    }

    /// Submits as many entries as possible.
    pub fn submit(&self) {
        // Push entries from the overflow queue.
        if self.flush_queue(&mut self.inner.state.lock(), None) {
            self.try_submit();
        }
    }

    /// Submits as many entries as possible and waits for the next completion.
    pub fn submit_and_wait(&self) {
        // Push entries from the overflow queue.
        self.flush_queue(&mut self.inner.state.lock(), None);

        // Attempt to submit all entries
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
    /// the lifetime of any required buffers.
    pub unsafe fn new_io(
        &self,
        sqe: squeue::Entry,
        io_mem: IoMemory,
        waker: Waker,
        submit: bool,
    ) -> usize {
        let iocb_idx;
        {
            let mut state = self.inner.state.lock();
            iocb_idx = state.iocbs.insert(Iocb {
                state: IoState::Waiting(waker),
                submission: Submission::Queued,
                io_mem,
            });
            self.inner.pending_io_count.fetch_add(1, Ordering::Relaxed);
            self.flush_queue(
                &mut state,
                Some(QueueEntry {
                    sqe,
                    iocb_idx: Some(iocb_idx),
                }),
            );
        }

        if submit {
            self.try_submit();
        }

        iocb_idx
    }

    /// Pushes an IO to the ring and optionally submits it.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `sqe` is valid and does not reference any
    /// external buffers.
    pub unsafe fn push(&self, sqe: squeue::Entry, submit: bool) {
        let entry = QueueEntry {
            sqe,
            iocb_idx: None,
        };
        self.flush_queue(&mut self.inner.state.lock(), Some(entry));
        if submit {
            self.try_submit();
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

    /// Prevents an IO from being issued if the kernel has not consumed its
    /// submission queue entry yet.
    ///
    /// Returns `true` if the IO was revoked. A revoked IO still completes, with
    /// `ECANCELED`, but the kernel never examines its parameters, so the IO
    /// does not reference its file descriptor even if that descriptor is
    /// closed and reused immediately after this returns.
    ///
    /// Returns `false` if the kernel has already consumed the entry (and so
    /// holds a reference to the file), or the IO has completed. The caller
    /// must cancel the IO some other way if needed.
    pub fn revoke_io(&self, idx: usize) -> bool {
        {
            let mut state = self.inner.state.lock();
            let state = &mut *state;
            let iocb = &mut state.iocbs[idx];
            if matches!(iocb.state, IoState::Completed(_)) {
                return false;
            }
            match iocb.submission {
                Submission::Queued => {
                    // The kernel has not seen the entry yet.
                    let entry = state
                        .queue
                        .iter_mut()
                        .find(|entry| entry.iocb_idx == Some(idx))
                        .expect("queued io not in queue");
                    entry.sqe = opcode::Nop::new().build();
                    iocb.submission = Submission::Revoked;
                    return true;
                }
                Submission::Ring(pos) => {
                    // SAFETY: holding the state lock guarantees that no other
                    // `SubmissionQueue` exists.
                    let len = unsafe { self.inner.ring.submission_shared() }.len() as u32;
                    // The kernel advances its head (which `len` is computed
                    // from) only after it has issued, and so looked up the file
                    // for, every entry in a batch.
                    if state.sq_tail.wrapping_sub(pos) > len {
                        return false;
                    }
                    // The kernel reads the opcode once and rejects an invalid
                    // one before reading the file descriptor, so it sees either
                    // the original entry or one that cannot touch the file.
                    self.inner
                        .sqes
                        .opcode(pos)
                        .store(REVOKED_OPCODE, Ordering::Release);
                    iocb.submission = Submission::Revoked;
                }
                Submission::Revoked => return true,
            }
        }

        // A concurrent `io_uring_enter` may have read the original opcode
        // without having advanced the head yet. Entering with a nonzero
        // submission count takes the same kernel lock, so once this returns,
        // that batch has finished looking up its files. If the batch instead
        // finished first, the head has moved and the submission count is zero,
        // which is also fine.
        self.try_submit();
        true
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

/// Where an IO's submission queue entry is.
#[derive(Debug)]
enum Submission {
    /// In the overflow queue.
    Queued,
    /// At this position in the submission queue. The kernel may have consumed
    /// it.
    Ring(u32),
    /// Revoked before the kernel consumed it.
    Revoked,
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

    #[test]
    fn revoked_io_is_never_issued() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        event.signal();
        let index = new_read(&ring.ring, &event, false);
        assert!(ring.ring.revoke_io(index));
        ring.ring.submit_and_wait();
        ring.completions.process();
        let Poll::Ready((result, _)) = ring
            .ring
            .poll_io(&mut Context::from_waker(Waker::noop()), index)
        else {
            panic!("revoked io did not complete");
        };
        assert_eq!(result, -libc::ECANCELED);
        // The read never ran, so the signal is still there.
        assert!(event.try_wait());
        ring.drain();
    }

    #[test]
    fn consumed_io_is_not_revoked() {
        let Some(mut ring) = WaitRing::new() else {
            return;
        };
        let event = Event::new();
        let index = new_read(&ring.ring, &event, true);
        assert!(!ring.ring.revoke_io(index));
        ring.ring.drop_io(index);
        event.signal();
        ring.drain();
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
