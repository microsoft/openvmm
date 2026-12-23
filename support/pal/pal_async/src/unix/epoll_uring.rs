// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Standalone io-uring integration for the epoll executor.
//!
//! This provides an [`IoUringSubmit`] implementation backed by a lazily
//! created io-uring, with completions driven by the epoll event loop.
//!
//! SQEs are never submitted immediately. Instead, they are queued and
//! flushed in a single `io_uring_enter()` right before `epoll_wait`,
//! giving natural batching of IOs issued in the same poll cycle.
//!
//! Two-tier submit path:
//! 1. On-thread: push directly into the SQ (no lock). If the SQ is
//!    full, flush it with `io_uring_enter()` first.
//! 2. Off-thread: push into a Mutex-protected remote queue, then signal
//!    the wake event to break the epoll thread out of epoll_wait.
//!
//! Completion state is embedded in each [`IoFuture`] (intrusive). The
//! io-uring `user_data` is a pointer to the pinned future's completion
//! state, so no slab or index tracking is needed.

use super::epoll::EpollFd;
use crate::io_uring::IoUringSubmit;
use crate::waker::WakerList;
use io_uring::IoUring;
use io_uring::squeue;
use loan_cell::LoanCell;
use pal_event::Event;
use parking_lot::Mutex;
use std::cell::RefCell;
use std::cell::RefMut;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomPinned;
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::process::abort;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

/// Sentinel epoll user data value for the io-uring completion fd.
pub(crate) const EPOLL_URING_TOKEN: u64 = 1;

/// Thread-local state for on-thread io-uring access.
///
/// Lent by the epoll event loop, borrowed by `queue_sqe` to determine
/// whether we are on the epoll thread.
pub(crate) struct EpollUringThreadState {
    /// Pointer to the `EpollIoUring`. Valid for the duration of the loan.
    /// Starts null and is set once the ring is lazily initialized.
    ring: RefCell<*const EpollIoUring>,
}

impl EpollUringThreadState {
    pub(crate) fn new(ring: *const EpollIoUring) -> Self {
        Self {
            ring: RefCell::new(ring),
        }
    }

    /// Sets the ring, returning an accessor that allows exclusive access to the
    /// submission and completion queues.
    ///
    /// # Safety
    /// The caller must be the sole thread accessing the ring's submission and
    /// completion queues for as long as `self` records `ring` (that is, until
    /// `set_ring` is called with a different ring or `self` is dropped). In
    /// practice this means it must only be called from the epoll event loop
    /// that owns `ring`, with `self` lent to that thread's
    /// [`EPOLL_URING_STATE`] only while the loop is running.
    pub(crate) unsafe fn set_ring<'a>(&'a self, ring: &'a EpollIoUring) -> LocalUring<'a> {
        let mut r = self.ring.borrow_mut();
        *r = ring;
        LocalUring { ring, _token: r }
    }

    /// Returns ring set with `set_ring`, returning an accessor that allows
    /// exclusive access to the submission and completion queues.
    pub(crate) fn matching_ring<'a>(&'a self, ring: &'a EpollIoUring) -> Option<LocalUring<'a>> {
        let r = self.ring.borrow_mut();
        if !std::ptr::eq(*r, ring) {
            return None;
        }
        Some(LocalUring { ring, _token: r })
    }
}

thread_local! {
    pub(crate) static EPOLL_URING_STATE: LoanCell<EpollUringThreadState> =
        const { LoanCell::new() };
}

/// A standalone io-uring that integrates with an epoll event loop.
pub struct EpollIoUring {
    /// Remote submission queue for off-thread callers. Entries already have
    /// `user_data` set to point at the pinned `IoFuture`'s completion state.
    remote_queue: Mutex<VecDeque<squeue::Entry>>,
    /// Set by off-thread callers when they push to `remote_queue`. Checked
    /// (and cleared) by `flush` to avoid locking the remote queue when
    /// it is empty.
    has_remote: AtomicBool,
    /// The io-uring. The SQ and CQ are only accessed on the epoll thread
    /// via `submission_shared`/`completion_shared` (which use interior
    /// mutability). `probe()` and `submit()` use the submitter, which is
    /// a thread-safe syscall wrapper.
    ring: IoUring,
    /// Wake event used to signal the epoll thread.
    wake_event: Event,
    probe_cache: OnceLock<[bool; 256]>,
}

impl std::fmt::Debug for EpollIoUring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpollIoUring").finish_non_exhaustive()
    }
}

impl EpollIoUring {
    /// Creates a new standalone ring and registers its fd with `epfd`.
    /// `wake_event` is signaled to wake the epoll thread when off-thread
    /// callers queue SQEs.
    pub(super) fn new(epfd: &EpollFd, wake_event: Event, entries: u32) -> io::Result<Self> {
        let ring = IoUring::builder().build(entries)?;

        // Register the ring fd with epoll for edge-triggered readable events.
        epfd.add(
            ring.as_raw_fd(),
            libc::EPOLLIN | libc::EPOLLET,
            EPOLL_URING_TOKEN,
        )?;

        Ok(Self {
            remote_queue: Mutex::new(VecDeque::new()),
            has_remote: AtomicBool::new(false),
            ring,
            wake_event,
            probe_cache: OnceLock::new(),
        })
    }

    pub(crate) fn entries(&self) -> u32 {
        self.ring.params().sq_entries()
    }

    /// Queue an SQE for deferred submission. The SQE's `user_data` must already
    /// be set to a valid `*const Mutex<CompletionState>`.
    ///
    /// On-thread: tries to push directly into the SQ (fast path), falling back
    /// to the thread-local overflow queue. No syscall.
    ///
    /// Off-thread: pushes into the remote queue and signals the wake event to
    /// break the epoll thread out of `epoll_wait`.
    ///
    /// # Safety
    /// The caller must ensure that `sqe` is valid and produces exactly one
    /// completion, that any buffers it references outlive the request, and
    /// that `user_data` is the address of a `Mutex<CompletionState>` that
    /// stays valid (and is not moved) until the completion is processed.
    unsafe fn queue_sqe(&self, sqe: &squeue::Entry) {
        let queued = EPOLL_URING_STATE.with(|cell| {
            cell.borrow(|state| {
                if let Some(state) = state {
                    if let Some(mut ring) = state.matching_ring(self) {
                        // SAFETY: caller guarantees that `sqe` is valid.
                        unsafe { ring.queue_sqe(sqe) };
                        return true;
                    }
                }
                false
            })
        });
        if queued {
            return;
        }
        // Off-thread (or different ring): use remote queue + wake.
        // The Mutex provides ordering for the queue data; the
        // atomic is just a hint to avoid locking on the consumer
        // side when the queue is empty.
        let needs_wake = {
            let mut remote = self.remote_queue.lock();
            remote.push_back(sqe.clone());
            self.has_remote.store(true, Ordering::Relaxed);
            // Only signal on transition from empty. The eventfd stays
            // readable until the epoll thread drains it, so subsequent
            // pushes don't need additional wakes.
            remote.len() == 1
        };
        if needs_wake {
            // Signal the epoll thread to flush.
            self.wake_event.signal();
        }
    }

    fn probe(&self, opcode: u8) -> bool {
        self.probe_cache.get_or_init(|| {
            let mut probe = io_uring::Probe::new();
            self.ring.submitter().register_probe(&mut probe).unwrap();
            std::array::from_fn(|opcode| probe.is_supported(opcode as u8))
        })[opcode as usize]
    }
}

/// Proof-of-ownership token for the io-uring's submission and completion queues.
///
/// `IoUring`'s SQ and CQ are not thread-safe, so access requires proof that
/// we are on the epoll thread. `LocalUring` provides that proof: it can only
/// be obtained via `EpollUringThreadState::set_ring` (called from the epoll
/// loop) or `matching_ring` (which checks that the thread-local points to
/// the same ring). Holding a `LocalUring` grants exclusive access to
/// `submission_shared()` and `completion_shared()`.
///
/// Internally it holds a `RefMut` of the thread-local ring pointer. Since
/// `RefMut` is `!Send` and `!Sync`, the token cannot escape the epoll thread.
/// The mutable borrow also prevents a second `LocalUring` from being created
/// concurrently (the `RefCell` would panic).
pub(crate) struct LocalUring<'a> {
    ring: &'a EpollIoUring,
    _token: RefMut<'a, *const EpollIoUring>,
}

impl<'a> LocalUring<'a> {
    fn ring(&self) -> &'a EpollIoUring {
        self.ring
    }

    fn submission(&mut self) -> squeue::SubmissionQueue<'_> {
        // SAFETY: LocalUring is proof of exclusive SQ/CQ access on the
        // epoll thread. See the type-level doc comment.
        unsafe { self.ring().ring.submission_shared() }
    }

    fn completion(&mut self) -> io_uring::cqueue::CompletionQueue<'_> {
        // SAFETY: LocalUring is proof of exclusive SQ/CQ access on the
        // epoll thread. See the type-level doc comment.
        unsafe { self.ring().ring.completion_shared() }
    }

    /// Processes all available completions, waking the associated futures.
    ///
    /// Called from the epoll event loop when the ring fd is readable.
    ///
    /// Loops to handle CQ overflow: when more CQEs are produced than
    /// the CQ can hold, the kernel keeps overflow entries internally.
    /// After draining the visible CQ, an `io_uring_enter()` (via
    /// `submit()`) flushes overflows into the CQ so they can be
    /// drained on the next iteration.
    pub(crate) fn process_completions(&mut self, wakers: &mut WakerList) {
        loop {
            let mut found = false;
            for cqe in self.completion() {
                found = true;
                let ptr = std::ptr::with_exposed_provenance::<Mutex<CompletionState>>(
                    cqe.user_data() as usize,
                );
                let result = cqe.result();
                // SAFETY: every SQE queued to this ring has `user_data` set
                // to the exposed address of the `completion` field of a pinned
                // `IoFuture` (see `IoFuture::poll`), and each SQE produces a
                // single completion (a `submit` requirement). That
                // `IoFuture` aborts the process rather than dropping its
                // completion state while the IO is in flight, so the pointee
                // is still alive. It is only accessed through its mutex.
                let completion = unsafe { &*ptr };
                let CompletionState::Waiting(waker) =
                    std::mem::replace(&mut *completion.lock(), CompletionState::Complete(result))
                else {
                    // Double-completion is a kernel or internal bug.
                    // Abort rather than panic to avoid unwinding.
                    eprintln!(
                        "io_uring: double completion for user_data {:#x}",
                        cqe.user_data()
                    );
                    abort();
                };
                wakers.push(waker);
            }
            if !found {
                break;
            }
            // Only issue a syscall when the kernel is holding overflow
            // entries. The IORING_SQ_CQ_OVERFLOW flag is set in the
            // SQ flags when CQEs couldn't fit in the CQ and are queued
            // internally. io_uring_enter() flushes them into the CQ.
            if !self.submission().cq_overflow() {
                break;
            }
            let _ = self.ring().ring.submit();
        }
    }

    /// Flushes all queued SQEs into the submission queue and submits them.
    ///
    /// Called from the epoll event loop right before `epoll_wait`. This
    /// drains the remote queue, pushes entries into the SQ, and calls
    /// `io_uring_enter()` once.
    pub(crate) fn flush(&mut self) {
        // Drain the remote queue, but only take the lock if an
        // off-thread caller has signaled that entries are available.
        let ring = self.ring();
        if ring.has_remote.load(Ordering::Relaxed) {
            let mut remote = ring.remote_queue.lock();
            // Clear under the lock — the Mutex provides the necessary
            // ordering, so a relaxed store suffices.
            ring.has_remote.store(false, Ordering::Relaxed);
            while let Some(sqe) = remote.pop_front() {
                // SAFETY: entries are only added to the remote queue by
                // `EpollIoUring::queue_sqe`, whose caller guarantees that the
                // entry is valid.
                unsafe {
                    if self.submission().push(&sqe).is_err() {
                        self.ring().ring.submit().expect("io_uring submit failed");
                        self.submission()
                            .push(&sqe)
                            .expect("SQ still full after submit");
                    }
                }
            }
        }

        // Submit all SQ entries — from the fast path or remote queue.
        if !self.submission().is_empty() {
            self.ring().ring.submit().expect("io_uring submit failed");
        }
    }

    /// Pushes `sqe` onto the ring's submission queue.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `sqe` is valid, including that any buffers it references
    /// must outlive the request and `user_data` must refer to a valid completion state
    /// buffer.
    unsafe fn queue_sqe(&mut self, sqe: &squeue::Entry) {
        // Push directly into the SQ.
        // SAFETY: The caller guarantees that `sqe` is valid.
        unsafe {
            if self.submission().push(sqe).is_err() {
                // SQ full — flush it and retry.
                self.ring().ring.submit().expect("io_uring submit failed");
                self.submission()
                    .push(sqe)
                    .expect("SQ still full after submit");
            }
        }
    }
}

impl IoUringSubmit for EpollIoUring {
    fn probe(&self, opcode: u8) -> bool {
        EpollIoUring::probe(self, opcode)
    }

    unsafe fn submit(
        &self,
        sqe: squeue::Entry,
    ) -> impl Future<Output = io::Result<i32>> + Send + '_ {
        IoFuture {
            state: IoFutureState::Init { ring: self, sqe },
        }
    }
}

/// Future returned by [`EpollIoUring::submit`].
///
/// The completion state is embedded in this future, and the io-uring
/// `user_data` is set to the address of the `completion` field. This
/// requires the future to be pinned before first poll.
///
/// **Aborts on drop** if the IO is in flight, because the kernel holds
/// a pointer into this future's memory.
struct IoFuture<'a> {
    state: IoFutureState<'a>,
}

enum IoFutureState<'a> {
    Init {
        ring: &'a EpollIoUring,
        sqe: squeue::Entry,
    },
    Submitted {
        completion: Mutex<CompletionState>,
        done: bool,
        /// Prevent unpinning.
        _pin: PhantomPinned,
    },
}

/// Per-IO completion state, embedded in each [`IoFuture`].
///
/// The io-uring `user_data` is set to the address of this struct (inside
/// the pinned `IoFuture`). `process_completions` dereferences it to
/// deliver the result.
enum CompletionState {
    Waiting(Waker),
    Complete(i32),
}

impl Future for IoFuture<'_> {
    type Output = io::Result<i32>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<i32>> {
        // SAFETY: the only data that relies on being pinned is the
        // `Submitted` state's `completion`, whose address is given to the
        // kernel. It is never moved: `state` is only replaced while it is
        // `Init` (whose fields are `Unpin` and unaliased), and is never
        // replaced or moved out of once it is `Submitted`.
        let this = unsafe { self.get_unchecked_mut() };

        match this.state {
            IoFutureState::Init { .. } => {
                // First poll: transition to Submitted (which contains the
                // completion state the kernel will write to) and extract
                // `ring` and `sqe` from the old Init state.
                let IoFutureState::Init { ring, mut sqe } = std::mem::replace(
                    &mut this.state,
                    IoFutureState::Submitted {
                        completion: Mutex::new(CompletionState::Waiting(cx.waker().clone())),
                        done: false,
                        _pin: PhantomPinned,
                    },
                ) else {
                    unreachable!()
                };
                let IoFutureState::Submitted { completion, .. } = &this.state else {
                    unreachable!()
                };
                let completion: &Mutex<CompletionState> = completion;
                let completion_addr = std::ptr::from_ref(completion).expose_provenance();
                sqe.set_user_data(completion_addr as u64);
                // SAFETY: the caller of `submit` guarantees that `sqe` is valid,
                // produces a single completion, and that its buffers outlive
                // this future. `user_data` is the address of `completion`,
                // which is pinned along with this future and is not dropped
                // while the IO is in flight (see `Drop`).
                unsafe { ring.queue_sqe(&sqe) };
                Poll::Pending
            }
            IoFutureState::Submitted {
                ref completion,
                ref mut done,
                ..
            } => {
                // Subsequent polls: check for completion.
                let mut state = completion.lock();
                match *state {
                    CompletionState::Waiting(ref mut waker) => waker.clone_from(cx.waker()),
                    CompletionState::Complete(result) => {
                        *done = true;
                        return Poll::Ready(if result >= 0 {
                            Ok(result)
                        } else {
                            Err(io::Error::from_raw_os_error(-result))
                        });
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl Drop for IoFuture<'_> {
    fn drop(&mut self) {
        // If the IO was submitted but not yet completed, we must abort because
        // the kernel holds a pointer to our memory and potentially other IO
        // buffers.
        match self.state {
            IoFutureState::Init { .. } | IoFutureState::Submitted { done: true, .. } => {}
            IoFutureState::Submitted {
                done: false,
                ref completion,
                ..
            } => {
                match *completion.lock() {
                    CompletionState::Waiting(_) => {
                        // IO is in flight. The kernel holds a pointer to our
                        // completion state. We cannot free this memory.
                        eprintln!("io_uring future dropped with IO in flight, aborting");
                        abort();
                    }
                    CompletionState::Complete(_) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::io_uring::IoUringDriver;
    use crate::unix::EpollPool;
    use io_uring::opcode;
    use test_with_tracing::test;

    #[test]
    fn opcode_probes_share_the_ring_cache() {
        let pool = EpollPool::new();
        let driver = pool.driver();
        let Some(ring) = driver.io_uring_submitter() else {
            return;
        };
        assert!(ring.probe_cache.get().is_none());
        let read = ring.probe(opcode::Read::CODE);
        let cache = ring.probe_cache.get().unwrap();
        assert_eq!(cache[opcode::Read::CODE as usize], read);
        let readv = ring.probe(opcode::Readv::CODE);
        assert_eq!(cache[opcode::Readv::CODE as usize], readv);
        assert!(std::ptr::eq(cache, ring.probe_cache.get().unwrap()));
        assert!(!ring.probe(255));
    }
}
