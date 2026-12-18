// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minimal RCU (Read-Copy-Update) implementation
//!
//! This crate provides a minimal Read-Copy-Update (RCU) synchronization
//! mechanism specifically designed for OpenVMM use cases. RCU is a
//! synchronization technique that allows multiple readers to access shared data
//! concurrently with writers by ensuring that writers create new versions of
//! data while readers continue using old versions.
//!
//! This is similar to a reader-writer lock except that readers never wait:
//! writers publish the new version of the data and then wait for all readers to
//! finish using the old version before freeing it. This allows for very low
//! overhead on the read side, as readers do not need to acquire locks.
//!
//! ## Usage
//!
//! Basic usage with the global domain:
//!
//! ```rust
//! // Execute code in a read-side critical section
//! let result = minircu::global().run(|| {
//!     // Access shared data safely here.
//!     42
//! });
//!
//! // Wait for all current readers to finish their critical sections.
//! // This is typically called by writers after updating data.
//! minircu::global().synchronize_blocking();
//! ```
//!
//! ## Quiescing
//!
//! To optimize synchronization, threads can explicitly quiesce when it is not
//! expected to enter a critical section for a while. The RCU domain can skip
//! issuing a memory barrier when all threads are quiesced.
//!
//! ```rust
//! use minircu::global;
//!
//! // Mark the current thread as quiesced.
//! global().quiesce();
//! ```
//!
//! ## Asynchronous Support
//!
//! The crate provides async-compatible methods for quiescing and
//! synchronization:
//!
//! ```rust
//! use minircu::global;
//!
//! async fn example() {
//!     // Quiesce whenever future returns Poll::Pending
//!     global().quiesce_on_pending(async {
//!         loop {
//!             // Async code here.
//!             global().run(|| {
//!                 // Access shared data safely here.
//!             });
//!         }
//!     }).await;
//!
//!     // Asynchronous synchronization
//!     global().synchronize(async |duration| {
//!         // This should be a sleep call, e.g. using tokio::time::sleep.
//!         std::future::pending().await
//!     }).await;
//! }
//! ```
//!
//! ## Gotchas
//!
//! * Avoid blocking or long-running operations in critical sections as they can
//!   delay writers or cause deadlocks.
//! * Never call [`synchronize`](RcuDomain::synchronize) or
//!   [`synchronize_blocking`](RcuDomain::synchronize_blocking) from within a critical
//!   section (will panic).
//! * For best performance, ensure all threads in your process call `quiesce`
//!   when a thread is going to sleep or block.
//!
//! ## Implementation Notes
//!
//! On Windows and Linux, the read-side critical section avoids any processor
//! memory barriers. It achieves this by having the write side broadcast a
//! memory barrier to all threads in the process when needed for
//! synchronization, via the `membarrier` syscall on Linux and
//! `FlushProcessWriteBuffers` on Windows.
//!
//! On other platforms, which do not support this functionality, the read-side
//! critical section uses a memory fence. This makes the read side more
//! expensive on these platforms, but it is still cheaper than a mutex or
//! reader-writer lock.

// UNSAFETY: Accessing other threads' TLS data and calling platform memory barriers.
#![expect(unsafe_code)]

/// Provides the environment-specific `membarrier` and `access_fence`
/// implementations.
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(not(any(windows, target_os = "linux")), path = "other.rs")]
mod sys;

use event_listener::Event;
use event_listener::Listener;
use parking_lot::Mutex;
use std::cell::Cell;
use std::future::Future;
use std::future::poll_fn;
use std::ops::Deref;
use std::pin::pin;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Acquire;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::Ordering::Release;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::fence;
use std::task::Poll;
use std::thread::LocalKey;
use std::thread::Thread;
use std::time::Duration;
use std::time::Instant;

// Safety requires native TLS: destructor-free storage must outlive every TLS
// destructor, including the one that unregisters its address from the domain.
// `target_thread_local` is unstable, so restrict this to known native-TLS targets.
// Android and some Linux/Windows targets emulate TLS even with `const` initialization.
#[cfg(not(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl")),
        all(windows, target_env = "msvc"),
        target_os = "macos",
    ),
)))]
compile_error!("minircu requires native TLS; verify TLS lifetimes before adding target support");

/// Defines a new RCU domain, which can be synchronized with separately from
/// other domains.
///
/// Usually you just want to use [`global`], the global domain.
///
/// Don't export this until we have a use case. We may want to make `quiesce`
/// apply to all domains, or something like that.
macro_rules! define_rcu_domain {
    ($(#[$a:meta])* $vis:vis $name:ident) => {
        $(#[$a])*
        $vis const fn $name() -> $crate::RcuDomain {
            static DATA: $crate::RcuData = $crate::RcuData::new(&TLS, &REGISTRATION);
            thread_local! {
                static TLS: $crate::ThreadData = const { $crate::ThreadData::new() };
                static REGISTRATION: $crate::ThreadRegistration =
                    const { $crate::ThreadRegistration::new() };
            }
            $crate::RcuDomain::new(&TLS, &DATA)
        }
    };
}

define_rcu_domain! {
    /// The global RCU domain.
    pub global
}

/// An RCU synchronization domain.
#[derive(Copy, Clone)]
pub struct RcuDomain {
    tls: &'static LocalKey<ThreadData>,
    data: &'static RcuData,
}

/// Domain-global RCU state.
#[doc(hidden)]
#[derive(Debug)]
pub struct RcuData {
    /// The threads that have registered with this domain.
    threads: Mutex<Vec<ThreadEntry>>,
    /// The current sequence number.
    seq: AtomicU64,
    /// The event that is signaled when a thread exits a critical section and
    /// there has been a sequence number update.
    event: Event,
    /// The number of membarriers issued.
    membarriers: AtomicU64,
    /// The domain's per-thread data.
    tls: &'static LocalKey<ThreadData>,
    /// The domain's per-thread registration, which unregisters the thread
    /// when it exits.
    registration: &'static LocalKey<ThreadRegistration>,
}

/// The entry in the thread list for a registered thread.
#[derive(Debug)]
struct ThreadEntry {
    /// The pointer to the sequence number for this thread. The
    /// [`ThreadRegistration`] TLS destructor will remove this entry, so this
    /// is safe to dereference.
    seq_ptr: TlsRef<AtomicU64>,
    /// The last sequence number that a synchronizer can know this thread has
    /// observed, without issuing membarriers or looking at the thread's TLS
    /// data.
    observed_seq: u64,
    /// The thread that this entry is for. Used for debugging and tracing.
    thread: Thread,
}

/// A pointer representing a valid reference to a value.
///
/// The only instances point to the `current_seq` field of a registered
/// thread's TLS [`ThreadData`] and live in the domain's `threads` list, so they
/// can only be accessed with that list's lock held. The thread's TLS
/// [`ThreadRegistration`] destructor removes the entry under the same lock
/// while the thread exits.
///
/// `ThreadData` itself has no destructor, so it is never mutably borrowed
/// (which would conflict with other threads' shared access). Native TLS keeps
/// its storage valid until all TLS destructors have run; see [`ThreadData`].
struct TlsRef<T>(*const T);

impl<T> Deref for TlsRef<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: per the type invariant, the pointer was created from a
        // shared reference to TLS data that is never mutably borrowed and
        // that remains allocated until after this `TlsRef` is removed from
        // the `threads` list (under its lock). This `TlsRef` is only
        // reachable while that lock is held, so the pointee is live for
        // the returned lifetime. The pointee is an atomic, so concurrent
        // access by its owning thread is fine.
        unsafe { &*self.0 }
    }
}

// SAFETY: Since this represents a reference to T, it is `Send` if `&T` is
// `Send`.
unsafe impl<T> Send for TlsRef<T> where for<'a> &'a T: Send {}
// SAFETY: Since this represents a reference to T, it is `Sync` if `&T` is
// `Sync`.
unsafe impl<T> Sync for TlsRef<T> where for<'a> &'a T: Sync {}

impl<T: std::fmt::Debug> std::fmt::Debug for TlsRef<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

impl RcuData {
    /// Used by [`define_rcu_domain!`] to create a new RCU domain.
    #[doc(hidden)]
    pub const fn new(
        tls: &'static LocalKey<ThreadData>,
        registration: &'static LocalKey<ThreadRegistration>,
    ) -> Self {
        RcuData {
            threads: Mutex::new(Vec::new()),
            seq: AtomicU64::new(SEQ_FIRST),
            event: Event::new(),
            membarriers: AtomicU64::new(0),
            tls,
            registration,
        }
    }
}

/// The per-thread TLS data.
///
/// This must not have a destructor: other threads read `current_seq`
/// concurrently, which would conflict with the mutable borrow taken to drop
/// it. [`ThreadRegistration`] unregisters the thread instead.
///
/// Its storage must also outlive `ThreadRegistration`, regardless of TLS
/// destructor order. With native TLS, a `const`-initialized thread local
/// without a destructor remains allocated until all TLS destructors finish.
/// Emulated TLS can free even destructor-free values during TLS destruction,
/// leaving dangling pointers in the domain's thread list. The target check
/// above restricts this crate to platforms known to use native TLS.
#[doc(hidden)]
pub struct ThreadData {
    /// The current sequence number for the thread.
    current_seq: AtomicU64,
}

const _: () = assert!(!std::mem::needs_drop::<ThreadData>());

impl ThreadData {
    /// Used by [`define_rcu_domain!`] to create a new RCU domain.
    #[doc(hidden)]
    pub const fn new() -> Self {
        ThreadData {
            current_seq: AtomicU64::new(SEQ_NONE),
        }
    }
}

/// The per-thread registration with an RCU domain, whose TLS destructor
/// removes the thread from the domain's thread list.
#[doc(hidden)]
pub struct ThreadRegistration(Cell<Option<(&'static RcuData, *const AtomicU64)>>);

impl ThreadRegistration {
    /// Used by [`define_rcu_domain!`] to create a new RCU domain.
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self(Cell::new(None))
    }
}

impl Drop for ThreadRegistration {
    fn drop(&mut self) {
        if let Some((data, seq_ptr)) = self.0.get() {
            {
                let mut threads = data.threads.lock();
                // The entry is missing only if registering it panicked.
                if let Some(i) = threads.iter().position(|x| x.seq_ptr.0 == seq_ptr) {
                    threads.swap_remove(i);
                }
            }
            // Force any later critical section on this thread (from another
            // TLS destructor) to register again, which panics now that this
            // registration is being destroyed, rather than running untracked.
            // This happens after removal so synchronizers never observe it.
            let _ = data
                .tls
                .try_with(|thread| thread.current_seq.store(SEQ_NONE, Relaxed));
            data.event.notify(!0usize);
        }
    }
}

/// The thread has not yet registered with the RCU domain.
const SEQ_NONE: u64 = 0;
/// The bit set when the thread in a critical section.
const SEQ_MASK_BUSY: u64 = 1;
/// The value the sequence number is incremented by each synchronize call.
const SEQ_INCREMENT: u64 = 2;
/// Marks a quiesced thread without losing its last observed epoch.
/// The thread issues a full memory barrier when leaving this state.
/// The sign bit keeps the warm entry check to one signed comparison.
const SEQ_MASK_QUIESCED: u64 = 1 << 63;
/// The first actual sequence number.
const SEQ_FIRST: u64 = 4;

impl RcuDomain {
    #[doc(hidden)]
    pub const fn new(tls: &'static LocalKey<ThreadData>, data: &'static RcuData) -> Self {
        RcuDomain { tls, data }
    }

    /// Runs `f` in a critical section. Calls to
    /// [`synchronize`](Self::synchronize) or
    /// [`synchronize_blocking`](Self::synchronize_blocking) for the same RCU root will
    /// block until `f` returns.
    ///
    /// In general, you should avoid blocking the thread in `f`, since that can
    /// slow calls to [`synchronize`](Self::synchronize) and can potentially
    /// cause deadlocks.
    #[inline]
    pub fn run<F, R>(self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        struct ExitOnDrop {
            domain: RcuDomain,
            seq: u64,
            _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
        }

        impl Drop for ExitOnDrop {
            #[inline]
            fn drop(&mut self) {
                self.domain
                    .tls
                    .with(|thread| thread.exit(self.domain.data, self.seq));
            }
        }

        // Keep TLS lookup independent of the user callback and its return ABI.
        let seq = self.tls.with(|thread| thread.enter(self.data));
        let _guard = ExitOnDrop {
            domain: self,
            seq,
            _thread_bound: std::marker::PhantomData,
        };
        f()
    }

    /// Quiesce the current thread.
    ///
    /// This can speed up calls to [`synchronize`](Self::synchronize) or
    /// [`synchronize_blocking`](Self::synchronize_blocking) by allowing the RCU domain
    /// to skip issuing a membarrier if all threads are quiesced. In return, the
    /// first call to [`run`](Self::run) after this will be slower, as it will
    /// need to issue a memory barrier to leave the quiesced state.
    pub fn quiesce(self) {
        self.tls.with(|x| {
            x.quiesce(self.data);
        });
    }

    /// Runs `fut`, calling [`quiesce`](Self::quiesce) on the current thread
    /// each time `fut` returns `Poll::Pending`.
    pub async fn quiesce_on_pending<Fut>(self, fut: Fut) -> Fut::Output
    where
        Fut: Future,
    {
        let mut fut = pin!(fut);
        poll_fn(|cx| {
            self.tls.with(|x| {
                let r = fut.as_mut().poll(cx);
                x.quiesce(self.data);
                r
            })
        })
        .await
    }

    #[track_caller]
    fn prepare_to_wait(&self) -> Option<u64> {
        // Quiesce this thread so we don't wait on ourselves.
        {
            let this_seq = self.tls.with(|x| x.quiesce(self.data));
            assert!(
                this_seq == SEQ_NONE
                    || this_seq & (SEQ_MASK_QUIESCED | SEQ_MASK_BUSY) == SEQ_MASK_QUIESCED,
                "called synchronize() inside a critical section, {this_seq:#x}",
            );
        }
        // Update the domain's sequence number.
        let seq = self
            .data
            .seq
            .try_update(SeqCst, Relaxed, |seq| {
                seq.checked_add(SEQ_INCREMENT)
                    .filter(|next| next & SEQ_MASK_QUIESCED == 0)
            })
            .expect("RCU sequence number exhausted")
            + SEQ_INCREMENT;
        // We need to make sure all threads are quiesced, not busy, or have
        // observed the new sequence number. To do this, we must synchronize the
        // global sequence number update with changes to each thread's local
        // sequence number. To do that, we will issue a membarrier, to broadcast
        // a memory barrier to all threads in the process.
        //
        // First, try to avoid the membarrier if possible--if all threads are quiesced,
        // then there is no need to issue a membarrier, because quiesced threads will issue
        // a memory barrier when they leave the quiesced state.
        if self
            .data
            .threads
            .lock()
            .iter_mut()
            .all(|t| Self::is_thread_ready(t, seq, false))
        {
            return None;
        }
        // Keep a count for diagnostics purposes.
        self.data.membarriers.fetch_add(1, Relaxed);
        sys::membarrier();
        Some(seq)
    }

    /// Synchronizes the RCU domain, blocking asynchronously until all threads
    /// have exited their critical sections and observed the new sequence
    /// number.
    ///
    /// `sleep` should be a function that sleeps for the specified duration.
    pub async fn synchronize(self, mut sleep: impl AsyncFnMut(Duration)) {
        let Some(seq) = self.prepare_to_wait() else {
            return;
        };
        let mut wait = pin!(self.wait_threads_ready(seq));
        let mut timeout = Duration::from_millis(100);
        loop {
            let mut sleep = pin!(sleep(timeout));
            let ready = poll_fn(|cx| {
                if let Poll::Ready(()) = wait.as_mut().poll(cx) {
                    Poll::Ready(true)
                } else if let Poll::Ready(()) = sleep.as_mut().poll(cx) {
                    Poll::Ready(false)
                } else {
                    Poll::Pending
                }
            })
            .await;
            if ready {
                break;
            }
            self.warn_stall(seq);
            if timeout < Duration::from_secs(10) {
                timeout *= 2;
            }
        }
    }

    /// Like [`synchronize`](Self::synchronize), but blocks the current thread
    /// synchronously.
    #[track_caller]
    pub fn synchronize_blocking(self) {
        let Some(seq) = self.prepare_to_wait() else {
            return;
        };
        let mut timeout = Duration::from_millis(10);
        while !self.wait_threads_ready_sync(seq, Instant::now() + timeout) {
            self.warn_stall(seq);
            if timeout < Duration::from_secs(10) {
                timeout *= 2;
            }
        }
    }

    fn warn_stall(&self, target: u64) {
        for thread in &mut *self.data.threads.lock() {
            if !Self::is_thread_ready(thread, target, true) {
                tracelimit::warn_ratelimited!(thread = thread.thread.name(), "rcu stall");
            }
        }
    }

    async fn wait_threads_ready(&self, target: u64) {
        loop {
            let event = self.data.event.listen();
            if self.all_threads_ready(target, true) {
                break;
            }
            event.await;
        }
    }

    #[must_use]
    fn wait_threads_ready_sync(&self, target: u64, deadline: Instant) -> bool {
        loop {
            let event = self.data.event.listen();
            if self.all_threads_ready(target, true) {
                break;
            }
            if event.wait_deadline(deadline).is_none() {
                return false;
            }
        }
        true
    }

    fn all_threads_ready(&self, target: u64, issued_barrier: bool) -> bool {
        self.data
            .threads
            .lock()
            .iter_mut()
            .all(|thread| Self::is_thread_ready(thread, target, issued_barrier))
    }

    fn is_thread_ready(thread: &mut ThreadEntry, target: u64, issued_barrier: bool) -> bool {
        if thread.observed_seq >= target {
            return true;
        }
        let seq = thread.seq_ptr.load(Relaxed);
        assert_ne!(seq, SEQ_NONE);
        if seq & !(SEQ_MASK_BUSY | SEQ_MASK_QUIESCED) < target {
            // A thread leaving quiescence can temporarily have both bits set.
            if seq & SEQ_MASK_BUSY != 0 {
                // The thread is actively running in a critical section.
                return false;
            }
            if seq & SEQ_MASK_QUIESCED == 0 {
                // The thread is not quiesced. If a barrier was issued, then it
                // has observed the new sequence number. It may be busy (but
                // this CPU has not observed the write yet), but it must be busy
                // with a newer sequence number.
                //
                // If a barrier was not issued, then it is possible that the
                // thread is busy with an older sequence number. In this case,
                // we will need to issue a membarrier to observe the value of
                // the busy bit accurately.
                assert!(seq >= SEQ_FIRST, "{seq}");
                if !issued_barrier {
                    return false;
                }
            }
        }
        thread.observed_seq = target;
        true
    }
}

impl ThreadData {
    #[must_use]
    #[inline]
    fn enter(&self, data: &'static RcuData) -> u64 {
        let mut seq = self.current_seq.load(Relaxed);
        // Mark the thread as busy.
        self.current_seq.store(seq | SEQ_MASK_BUSY, Relaxed);
        if (seq as i64) < SEQ_FIRST as i64 {
            seq = self.enter_slow(data, seq);
        }
        // Ensure the busy bit set is visible to the write side before
        // operating on any RCU data.
        sys::access_fence(SeqCst);
        seq
    }

    #[cold]
    fn enter_slow(&self, data: &'static RcuData, seq: u64) -> u64 {
        // The thread was quiesced or not registered. Register it now. (A busy
        // bit without an epoch means a previous registration attempt
        // panicked, so the thread is still not registered.)
        let unregistered = seq & !SEQ_MASK_BUSY == SEQ_NONE;
        if unregistered {
            self.start(data);
        } else {
            debug_assert!(seq & (SEQ_MASK_QUIESCED | SEQ_MASK_BUSY) != 0, "{seq:#x}");
        }
        // Use a full memory barrier to ensure the write side observes that
        // the thread is no longer quiesced before calling `f`.
        fence(SeqCst);
        // Publish an active epoch so nested readers do not repeat this fence.
        // Acquiring the epoch also observes updates preceding its publication.
        let current = data.seq.load(Acquire);
        self.current_seq.store(current | SEQ_MASK_BUSY, Relaxed);
        // Keep the old epoch as the exit cookie: a writer may have observed
        // the transitional busy state before we acquired its new epoch.
        if unregistered {
            SEQ_MASK_QUIESCED
        } else {
            seq & !SEQ_MASK_QUIESCED
        }
    }

    #[inline]
    fn exit(&self, data: &'static RcuData, seq: u64) {
        sys::access_fence(Release);
        // Clear the busy bit.
        self.current_seq.store(seq, Relaxed);
        // Ensure the busy bit clear is visible to the write side, then read the
        // new sequence number, to synchronize with the sequence update path.
        sys::access_fence(SeqCst);
        let new_seq = data.seq.load(Relaxed);
        // A nested guard's saved busy bit is not a sequence change.
        if new_seq != seq & !SEQ_MASK_BUSY {
            // The domain's current sequence number has changed. Update it and
            // wake up any waiters.
            self.update_seq(data, seq, new_seq);
        }
    }

    #[cold]
    fn start(&self, data: &'static RcuData) {
        // Remember the domain so that we can remove the thread from the list
        // when it exits. Do this first: it panics if the thread is already
        // being torn down, in which case the thread must not be added to the
        // list.
        assert!(data.tls.with(|thread| std::ptr::eq(thread, self)));
        data.registration.with(|registration| {
            assert!(registration.0.get().is_none());
            registration
                .0
                .set(Some((data, &raw const self.current_seq)));
        });
        // Add the thread to the list of known threads in this domain.
        data.threads.lock().push(ThreadEntry {
            seq_ptr: TlsRef(&self.current_seq),
            observed_seq: SEQ_NONE,
            thread: std::thread::current(),
        });
    }

    #[cold]
    fn update_seq(&self, data: &'static RcuData, seq: u64, new_seq: u64) {
        if seq & SEQ_MASK_BUSY != 0 {
            // Nested call. Skip.
            return;
        }
        assert!(
            new_seq >= SEQ_FIRST && new_seq & (SEQ_MASK_BUSY | SEQ_MASK_QUIESCED) == 0,
            "{new_seq}"
        );
        self.current_seq.store(new_seq, Relaxed);
        // Wake up any waiters. We don't know how many threads are still in a
        // critical section, so just wake up the writers every time and let them
        // figure it out.
        data.event.notify(!0usize);
    }

    fn quiesce(&self, data: &'static RcuData) -> u64 {
        let seq = self.current_seq.load(Relaxed);
        if (seq as i64) >= SEQ_FIRST as i64 && seq & SEQ_MASK_BUSY == 0 {
            let quiesced = seq | SEQ_MASK_QUIESCED;
            self.current_seq.store(quiesced, Relaxed);
            data.event.notify(!0usize);
            quiesced
        } else {
            seq
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::RcuDomain;
    use pal_async::DefaultDriver;
    use pal_async::DefaultPool;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use pal_async::timer::PolledTimer;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    async fn sync(driver: &DefaultDriver, rcu: RcuDomain) {
        let mut timer = PolledTimer::new(driver);
        rcu.synchronize(async |timeout| {
            timer.sleep(timeout).await;
        })
        .await
    }

    #[async_test]
    async fn test_rcu_single(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        test_rcu().run(|| {});
        sync(&driver, test_rcu()).await;
    }

    #[async_test]
    async fn test_rcu_nested(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        test_rcu().run(|| {
            test_rcu().run(|| {});
        });
        sync(&driver, test_rcu()).await;
    }

    #[async_test]
    async fn nested_unwind_keeps_outer_reader_busy(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        for quiesced in [false, true] {
            let (entered_send, entered_recv) = std::sync::mpsc::channel();
            let (nested_send, nested_recv) = std::sync::mpsc::channel();
            let (nested_done_send, nested_done_recv) = std::sync::mpsc::channel();
            let (release_send, release_recv) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                if quiesced {
                    test_rcu().run(|| {});
                    test_rcu().quiesce();
                }
                test_rcu().run(|| {
                    entered_send.send(()).unwrap();
                    nested_recv.recv().unwrap();
                    let result = std::panic::catch_unwind(|| {
                        test_rcu().run(|| panic!("nested reader unwind"));
                    });
                    assert!(result.is_err());
                    nested_done_send.send(()).unwrap();
                    release_recv.recv().unwrap();
                });
            });
            entered_recv
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let mut drain = std::pin::pin!(sync(&driver, test_rcu()));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(drain.as_mut().poll(&mut cx).is_pending());
            nested_send.send(()).unwrap();
            nested_done_recv
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            test_rcu().data.event.notify(!0usize);
            assert!(drain.as_mut().poll(&mut cx).is_pending());
            release_send.send(()).unwrap();
            drain.await;
            reader.join().unwrap();
            sync(&driver, test_rcu()).await;
        }
    }

    #[async_test]
    async fn cold_reader_exit_wakes_an_existing_synchronizer(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (resume_send, resume_recv) = std::sync::mpsc::channel();
        let (exited_send, exited_recv) = std::sync::mpsc::channel();
        let (finish_send, finish_recv) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            test_rcu().run(|| {});
            test_rcu().quiesce();
            test_rcu().tls.with(|thread| {
                let seq = thread.current_seq.load(Ordering::Relaxed);
                thread
                    .current_seq
                    .store(seq | super::SEQ_MASK_BUSY, Ordering::Relaxed);
                entered_send.send(()).unwrap();
                resume_recv.recv().unwrap();
                let cookie = thread.enter_slow(test_rcu().data, seq);
                thread.exit(test_rcu().data, cookie);
            });
            exited_send.send(()).unwrap();
            finish_recv.recv().unwrap();
        });
        entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut drain = std::pin::pin!(sync(&driver, test_rcu()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(drain.as_mut().poll(&mut cx).is_pending());
        resume_send.send(()).unwrap();
        exited_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let ready = drain.as_mut().poll(&mut cx).is_ready();
        finish_send.send(()).unwrap();
        reader.join().unwrap();
        assert!(ready, "reader exit did not notify the waiting synchronizer");
    }

    // Test: Register several reader threads, let most of them exit, then
    //       synchronize while one registered reader is still alive.
    // Expected: Each exiting thread removes its own registration (so the
    //       synchronizer never inspects freed TLS), and the survivor's
    //       registration is removed once it exits too.
    #[test]
    fn exited_threads_are_unregistered() {
        define_rcu_domain!(test_rcu);

        let exited: Vec<_> = (0..3)
            .map(|_| std::thread::spawn(|| test_rcu().run(|| {})))
            .collect();
        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (release_send, release_recv) = std::sync::mpsc::channel::<()>();
        let survivor = std::thread::spawn(move || {
            test_rcu().run(|| {});
            entered_send.send(()).unwrap();
            release_recv.recv().unwrap();
        });
        for thread in exited {
            thread.join().unwrap();
        }
        entered_recv.recv().unwrap();
        assert_eq!(test_rcu().data.threads.lock().len(), 1);
        test_rcu().synchronize_blocking();
        assert_eq!(test_rcu().data.threads.lock().len(), 1);

        release_send.send(()).unwrap();
        survivor.join().unwrap();
        assert!(test_rcu().data.threads.lock().is_empty());
        test_rcu().synchronize_blocking();
    }

    #[test]
    fn failed_registration_preserves_existing_cleanup() {
        thread_local! {
            static FIRST_TLS: super::ThreadData = const { super::ThreadData::new() };
            static SECOND_TLS: super::ThreadData = const { super::ThreadData::new() };
            static REGISTRATION: super::ThreadRegistration =
                const { super::ThreadRegistration::new() };
        }
        static FIRST_DATA: super::RcuData = super::RcuData::new(&FIRST_TLS, &REGISTRATION);
        static SECOND_DATA: super::RcuData = super::RcuData::new(&SECOND_TLS, &REGISTRATION);
        let first = RcuDomain::new(&FIRST_TLS, &FIRST_DATA);
        let second = RcuDomain::new(&SECOND_TLS, &SECOND_DATA);

        std::thread::spawn(move || {
            first.run(|| {});
            for _ in 0..2 {
                assert!(
                    std::panic::catch_unwind(|| {
                        RcuDomain::new(&SECOND_TLS, &SECOND_DATA).run(|| {})
                    })
                    .is_err()
                );
                first.run(|| {});
            }
        })
        .join()
        .unwrap();
        assert!(first.data.threads.lock().is_empty());
        assert!(second.data.threads.lock().is_empty());
        first.synchronize_blocking();
        second.synchronize_blocking();
    }

    // Test: Enter a critical section from a TLS destructor that may run after
    //       the thread's registration has been destroyed (TLS destructor order
    //       is unspecified).
    // Expected: Late critical sections either run while the thread is still
    //       registered or consistently panic (never running untracked); either
    //       way, no stale registration for the exited thread remains.
    #[test]
    fn critical_section_during_thread_teardown() {
        define_rcu_domain!(test_rcu);

        struct LateReader(std::sync::mpsc::Sender<[Option<bool>; 2]>);
        impl Drop for LateReader {
            fn drop(&mut self) {
                let run = || {
                    std::panic::catch_unwind(|| {
                        test_rcu().run(|| {
                            let seq_ptr =
                                test_rcu().tls.with(|thread| &raw const thread.current_seq);
                            test_rcu()
                                .data
                                .threads
                                .lock()
                                .iter()
                                .any(|entry| entry.seq_ptr.0 == seq_ptr)
                        })
                    })
                    .ok()
                };
                self.0.send([run(), run()]).unwrap();
            }
        }
        thread_local! {
            static LATE: std::cell::Cell<Option<LateReader>> = const { std::cell::Cell::new(None) };
        }

        for register_first in [false, true] {
            let (send, recv) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                if register_first {
                    test_rcu().run(|| {});
                }
                LATE.set(Some(LateReader(send)));
                test_rcu().run(|| {});
            })
            .join()
            .unwrap();
            let [first, second] = recv.recv().unwrap();
            assert_eq!(first, second);
            assert_ne!(first, Some(false), "critical section ran unregistered");
            assert!(test_rcu().data.threads.lock().is_empty());
            test_rcu().synchronize_blocking();
        }
    }

    #[async_test]
    async fn test_rcu_multi(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        let (thread, thread_driver) = DefaultPool::spawn_on_thread("test");
        thread_driver
            .spawn("test", async { test_rcu().run(|| {}) })
            .await;

        assert_eq!(test_rcu().data.membarriers.load(Ordering::Relaxed), 0);
        sync(&driver, test_rcu()).await;
        assert_eq!(test_rcu().data.membarriers.load(Ordering::Relaxed), 1);

        drop(thread_driver);
        thread.join().unwrap();
    }

    #[async_test]
    async fn test_rcu_multi_quiesce(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        let (thread, thread_driver) = DefaultPool::spawn_on_thread("test");
        thread_driver
            .spawn(
                "test",
                test_rcu().quiesce_on_pending(async { test_rcu().run(|| {}) }),
            )
            .await;

        assert_eq!(test_rcu().data.membarriers.load(Ordering::Relaxed), 0);
        test_rcu().quiesce();
        sync(&driver, test_rcu()).await;
        assert_eq!(test_rcu().data.membarriers.load(Ordering::Relaxed), 0);

        drop(thread_driver);
        thread.join().unwrap();
    }

    // Test: Start two grace periods with a reader entering between them.
    // Expected: Only the second grace period waits for the newer reader.
    #[async_test]
    async fn concurrent_grace_periods_wait_for_their_own_readers(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        let (old_entered_send, old_entered_recv) = std::sync::mpsc::channel();
        let (old_release_send, old_release_recv) = std::sync::mpsc::channel();
        let old_reader = std::thread::spawn(move || {
            test_rcu().run(|| {
                old_entered_send.send(()).unwrap();
                old_release_recv.recv().unwrap();
            });
        });
        old_entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut first = std::pin::pin!(sync(&driver, test_rcu()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(first.as_mut().poll(&mut cx).is_pending());

        let (new_entered_send, new_entered_recv) = std::sync::mpsc::channel();
        let (new_release_send, new_release_recv) = std::sync::mpsc::channel();
        let new_reader = std::thread::spawn(move || {
            test_rcu().run(|| {
                new_entered_send.send(()).unwrap();
                new_release_recv.recv().unwrap();
            });
        });
        new_entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut second = std::pin::pin!(sync(&driver, test_rcu()));
        assert!(second.as_mut().poll(&mut cx).is_pending());

        old_release_send.send(()).unwrap();
        old_reader.join().unwrap();
        assert!(first.as_mut().poll(&mut cx).is_ready());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        new_release_send.send(()).unwrap();
        new_reader.join().unwrap();
        second.await;
        sync(&driver, test_rcu()).await;
    }

    // Test: Release a read-side critical section while keeping its thread alive.
    // Expected: Synchronization waits for section exit, not thread teardown,
    //       remains pending beyond its first timeout while the reader is active,
    //       and remains reusable after quiescence.
    #[async_test]
    async fn blocking_grace_period_waits_and_wakes_after_reader_exit(driver: DefaultDriver) {
        define_rcu_domain!(test_rcu);

        test_rcu().synchronize_blocking();
        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (release_send, release_recv) = std::sync::mpsc::channel();
        let (finish_reader_send, finish_reader_recv) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            test_rcu().run(|| {
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
            });
            // Thread teardown must not provide the synchronizer's wakeup.
            finish_reader_recv.recv().unwrap();
        });
        entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let initial_seq = test_rcu().data.seq.load(Ordering::SeqCst);
        let (finished_send, finished_recv) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            test_rcu().synchronize_blocking();
            finished_send.send(()).unwrap();
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut timer = PolledTimer::new(&driver);
        while test_rcu().data.seq.load(Ordering::SeqCst) == initial_seq {
            assert!(
                std::time::Instant::now() < deadline,
                "writer did not enter synchronization"
            );
            timer.sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            finished_recv.recv_timeout(std::time::Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        release_send.send(()).unwrap();
        let finished = finished_recv.recv_timeout(std::time::Duration::from_secs(5));
        finish_reader_send.send(()).unwrap();
        reader.join().unwrap();
        finished.unwrap();
        writer.join().unwrap();
        test_rcu().quiesce();
        assert_eq!(
            test_rcu().run(|| String::from("read after quiescence")),
            "read after quiescence"
        );
        test_rcu().synchronize_blocking();
    }

    // Test: Expire a synchronization timeout while an older reader is active.
    // Expected: Synchronization stays pending until that reader exits its
    //       critical section, even if its thread remains alive.
    #[test]
    fn expired_timeout_does_not_complete_a_grace_period() {
        define_rcu_domain!(test_rcu);

        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (release_send, release_recv) = std::sync::mpsc::channel();
        let (exited_send, exited_recv) = std::sync::mpsc::channel();
        let (finish_send, finish_recv) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            test_rcu().run(|| {
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
            });
            exited_send.send(()).unwrap();
            finish_recv.recv().unwrap();
        });
        entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();

        let timeout_expired = std::cell::Cell::new(false);
        let mut drain = std::pin::pin!(test_rcu().synchronize(async |_| {
            std::future::poll_fn(|_| {
                if timeout_expired.replace(false) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(drain.as_mut().poll(&mut cx).is_pending());

        timeout_expired.set(true);
        assert!(drain.as_mut().poll(&mut cx).is_pending());

        release_send.send(()).unwrap();
        exited_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let ready = drain.as_mut().poll(&mut cx).is_ready();
        finish_send.send(()).unwrap();
        reader.join().unwrap();
        assert!(ready, "synchronization did not complete after reader exit");
    }

    // Test: Complete a newer grace period before polling an older waiter again.
    // Expected: Both waiters complete after reader exit, without thread teardown.
    #[test]
    fn older_grace_period_completes_after_a_newer_one() {
        define_rcu_domain!(test_rcu);

        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (release_send, release_recv) = std::sync::mpsc::channel();
        let (exited_send, exited_recv) = std::sync::mpsc::channel();
        let (finish_send, finish_recv) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            test_rcu().run(|| {
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
            });
            exited_send.send(()).unwrap();
            finish_recv.recv().unwrap();
        });
        entered_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();

        let mut first =
            std::pin::pin!(test_rcu().synchronize(async |_| std::future::pending().await));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        let mut second =
            std::pin::pin!(test_rcu().synchronize(async |_| std::future::pending().await));
        assert!(second.as_mut().poll(&mut cx).is_pending());

        release_send.send(()).unwrap();
        exited_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let second_ready = second.as_mut().poll(&mut cx).is_ready();
        let first_ready = first.as_mut().poll(&mut cx).is_ready();
        finish_send.send(()).unwrap();
        reader.join().unwrap();
        assert!(second_ready, "newer synchronization did not complete");
        assert!(first_ready, "older synchronization lost reader progress");
    }
}
