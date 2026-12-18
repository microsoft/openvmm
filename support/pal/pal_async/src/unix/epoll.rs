// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! An executor based on epoll.

use super::epoll_uring::EPOLL_URING_STATE;
use super::epoll_uring::EPOLL_URING_TOKEN;
use super::epoll_uring::EpollIoUring;
use super::epoll_uring::EpollUringThreadState;
use super::wait::FdWait;
use crate::fd::FdReadyDriver;
use crate::fd::PollFdReady;
use crate::interest::InterestSlot;
use crate::interest::PollEvents;
use crate::interest::PollInterestSet;
use crate::io_pool::IoBackend;
use crate::io_pool::IoDriver;
use crate::io_pool::IoPool;
use crate::timer::Instant;
use crate::timer::PollTimer;
use crate::timer::TimerDriver;
use crate::timer::TimerQueue;
use crate::timer::TimerQueueId;
use crate::timer::TimerResult;
use crate::wait::WaitDriver;
use crate::waker::WakerList;
use futures::FutureExt;
use futures::task::ArcWake;
use futures::task::waker_ref;
use once_cell::sync::OnceCell;
use pal::unix::Errno;
use pal::unix::SyscallResult;
use pal::unix::while_eintr;
use pal_event::Event;
use parking_lot::Mutex;
use slab::Slab;
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::unix::prelude::*;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

/// An single-threaded task pool backed by epoll.
pub type EpollPool = IoPool<EpollBackend>;

/// A driver to spawn tasks and IO objects on [`EpollPool`].
pub type EpollDriver = IoDriver<EpollBackend>;

/// A weak reference to an [`EpollDriver`].
pub type WeakEpollDriver = crate::io_pool::WeakIoDriver<EpollBackend>;

#[derive(Debug)]
pub struct EpollBackend {
    epfd: EpollFd,
    wake_event: Event,
    state: Mutex<EpollState>,
    io_uring: OnceCell<EpollIoUring>,
}

impl Default for EpollBackend {
    fn default() -> Self {
        let epfd = EpollFd::new().expect("epoll not functional");
        let wake_event = Event::new();
        // Register for notifications when the wake event is signaled. Use
        // edge-triggered mode because we can (we immediately consume the event
        // when it is signaled) and because miri requires it.
        epfd.add(
            wake_event.as_fd().as_raw_fd(),
            libc::EPOLLIN | libc::EPOLLET,
            0,
        )
        .expect("could not add wake event");
        Self {
            epfd,
            wake_event,
            state: Mutex::new(EpollState {
                state: PoolState::Running,
                timers: TimerQueue::default(),
                fd_ready_ops: Slab::new(),
                fd_ready_generation: 0,
            }),
            io_uring: OnceCell::new(),
        }
    }
}

#[derive(Debug)]
struct EpollState {
    state: PoolState,
    timers: TimerQueue,
    /// The registered fd ready operations, looked up by the epoll context
    /// token.
    ///
    /// Tokens are used instead of pointers because epoll registrations are
    /// keyed by file description, not fd: if an fd is closed while another fd
    /// still refers to the same file description, a stale registration can
    /// keep delivering events after the `FdReady` is dropped (`EPOLL_CTL_DEL`
    /// on a reused fd number cannot remove it). With tokens, such events are
    /// ignored rather than dereferencing freed memory.
    fd_ready_ops: Slab<FdReadyEntry>,
    fd_ready_generation: u32,
}

#[derive(Debug)]
struct FdReadyEntry {
    token: u64,
    op: Arc<FdReadyOp>,
}

/// Epoll context tokens below this value are reserved for the wake event (0)
/// and the io-uring ([`EPOLL_URING_TOKEN`]).
const FD_READY_TOKEN_BASE: u64 = 2;
const _: () = assert!(EPOLL_URING_TOKEN < FD_READY_TOKEN_BASE);

impl EpollState {
    /// Inserts `op`, returning its slab key and epoll context token.
    fn insert_fd_ready(&mut self, op: Arc<FdReadyOp>) -> io::Result<(usize, u64)> {
        let entry = self.fd_ready_ops.vacant_entry();
        let key = entry.key();
        // Keep the token's low 32 bits as the key so that lookups are cheap,
        // and use the high 32 bits as a generation to distinguish reuses of the
        // same key.
        let low = u32::try_from(key as u64 + FD_READY_TOKEN_BASE)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        self.fd_ready_generation = self.fd_ready_generation.wrapping_add(1);
        let token = (u64::from(self.fd_ready_generation) << 32) | u64::from(low);
        entry.insert(FdReadyEntry { token, op });
        Ok((key, token))
    }

    /// Returns the operation for the epoll context `token`, if it is still
    /// registered.
    fn fd_ready_op(&self, token: u64) -> Option<&Arc<FdReadyOp>> {
        let key = (token as u32 as u64).checked_sub(FD_READY_TOKEN_BASE)?;
        let entry = self.fd_ready_ops.get(key as usize)?;
        (entry.token == token).then_some(&entry.op)
    }
}

#[derive(Debug)]
enum PoolState {
    Running,
    RunAgain,
    Sleeping(Option<Instant>),
    Waking,
}

impl PoolState {
    fn reset(&mut self) {
        match self {
            PoolState::Running => {}
            PoolState::RunAgain => {}
            PoolState::Sleeping(_) => unreachable!(),
            PoolState::Waking => {}
        }
        *self = PoolState::Running;
    }

    /// Returns true if the wake event must be signaled.
    #[must_use]
    fn wake(&mut self) -> bool {
        match self {
            PoolState::Running => {
                *self = PoolState::RunAgain;
                false
            }
            PoolState::RunAgain => false,
            PoolState::Sleeping(_) => {
                *self = PoolState::Waking;
                true
            }
            PoolState::Waking => false,
        }
    }

    fn can_sleep(&self) -> bool {
        match self {
            PoolState::Running => true,
            PoolState::RunAgain => false,
            PoolState::Sleeping(_) => unreachable!(),
            PoolState::Waking => unreachable!(),
        }
    }

    fn sleep(&mut self, deadline: Option<Instant>) {
        match self {
            PoolState::Running => {}
            PoolState::RunAgain => unreachable!(),
            PoolState::Sleeping(_) => unreachable!(),
            PoolState::Waking => unreachable!(),
        }
        *self = PoolState::Sleeping(deadline);
    }

    /// Returns true if the wake event must be signaled.
    #[must_use]
    fn wake_for_timer(&mut self, deadline: Instant) -> bool {
        match self {
            PoolState::Running => false,
            PoolState::RunAgain => false,
            PoolState::Waking => false,
            &mut PoolState::Sleeping(Some(current_deadline)) if current_deadline <= deadline => {
                false
            }
            PoolState::Sleeping(_) => {
                *self = PoolState::Waking;
                true
            }
        }
    }
}

impl IoBackend for EpollBackend {
    fn name() -> &'static str {
        "epoll"
    }

    fn run<Fut: Future>(self: &Arc<Self>, fut: Fut) -> Fut::Output {
        let mut fut = pin!(fut);

        let waker = waker_ref(self);
        let mut cx = Context::from_waker(&waker);

        let mut wakers = WakerList::default();

        // Set up thread-local state for on-thread io-uring access.
        // The io-uring may not be initialized yet (it's lazy), so we
        // use a null pointer initially and update it on first use.
        let uring_thread_state = EpollUringThreadState::new(std::ptr::null());

        EPOLL_URING_STATE.with(|cell| {
            cell.lend(&uring_thread_state, || {
                let mut state = self.state.lock();
                loop {
                    state.state.reset();

                    // Wake timers.
                    state.timers.wake_expired(&mut wakers);
                    drop(state);

                    // Drain completions before polling so futures see
                    // results from the previous cycle immediately.
                    // Also update the thread-local ring pointer so
                    // queue_sqe takes the fast path for on-thread callers.
                    if let Some(uring) = self.io_uring.get() {
                        // SAFETY: We are on the epoll thread and sole accessor
                        // of the ring's SQ/CQ.
                        unsafe { uring_thread_state.set_ring(uring) }
                            .process_completions(&mut wakers);
                    }

                    wakers.wake();

                    match fut.poll_unpin(&mut cx) {
                        Poll::Ready(r) => break r,
                        Poll::Pending => {}
                    }

                    state = self.state.lock();

                    if state.state.can_sleep() {
                        let deadline = state.timers.next_deadline();
                        state.state.sleep(deadline);
                        drop(state);

                        // Flush queued SQEs before sleeping. This is
                        // the single io_uring_enter() per sleep cycle,
                        // naturally batching all SQEs queued during
                        // RunAgain into one syscall.
                        if let Some(uring) = self.io_uring.get() {
                            // SAFETY: We are on the epoll thread and sole
                            // accessor of the ring's SQ/CQ.
                            unsafe { uring_thread_state.set_ring(uring) }.flush();
                        }

                        let timeout = deadline.map(|deadline| {
                            let now = Instant::now();
                            deadline.max(now) - now
                        });

                        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
                        let n = while_eintr(|| self.epfd.wait(&mut events, timeout))
                            .expect("epoll_wait failed unexpectedly");

                        let mut ready_ops: [Option<(Arc<FdReadyOp>, u32)>; 8] = Default::default();
                        let mut woken = false;
                        {
                            let mut state = self.state.lock();

                            // Block unnecessary wakeups.
                            let _ = state.state.wake();

                            for (event, ready_op) in events[..n].iter().zip(&mut ready_ops) {
                                match event.u64 {
                                    0 => woken = true,
                                    EPOLL_URING_TOKEN => {
                                        // Completions are drained at the top of
                                        // the loop, so nothing to do here.
                                    }
                                    token => {
                                        // The op may have been unregistered
                                        // since `epoll_wait` returned, in which
                                        // case the event is stale.
                                        *ready_op = state
                                            .fd_ready_op(token)
                                            .map(|op| (op.clone(), event.events));
                                    }
                                }
                            }
                        }

                        if woken {
                            self.wake_event.try_wait();
                        }

                        // Call into the ops outside the state lock, since
                        // `FdReady` drops (which can be triggered by waker
                        // drops) take the state lock.
                        for (op, ep_events) in ready_ops.iter().flatten() {
                            op.wake_ready(*ep_events, &mut wakers);
                        }
                        // Drop any op references outside the lock.
                        drop(ready_ops);

                        state = self.state.lock();
                    }
                }
            }) // cell.lend
        }) // EPOLL_URING_STATE.with
    }
}

#[derive(Debug)]
pub(super) struct EpollFd(File);

// Miri only supports epoll_wait.
static USE_EPOLL_PWAIT2: AtomicBool = AtomicBool::new(!cfg!(miri));

impl EpollFd {
    fn new() -> Result<Self, Errno> {
        // SAFETY: epoll_create1 creates a new, uniquely owned fd.
        let epfd = unsafe {
            File::from_raw_fd(libc::epoll_create1(libc::EPOLL_CLOEXEC).syscall_result()?)
        };
        Ok(Self(epfd))
    }

    pub(super) fn add(&self, fd: RawFd, events: i32, context: u64) -> Result<(), Errno> {
        let mut event = libc::epoll_event {
            events: events as u32,
            u64: context,
        };
        // SAFETY: `event` is a valid `epoll_event` for the duration of the
        // call, and the kernel does not retain the pointer. `fd` is not
        // dereferenced by this process; an invalid `fd` just fails the call.
        unsafe {
            libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event)
                .syscall_result()?;
        }
        Ok(())
    }

    fn del(&self, fd: RawFd) -> Result<(), Errno> {
        // SAFETY: EPOLL_CTL_DEL ignores the event pointer, so null is allowed.
        // `fd` is not dereferenced by this process; an invalid `fd` just fails
        // the call.
        unsafe {
            libc::epoll_ctl(
                self.0.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                fd,
                std::ptr::null_mut(),
            )
            .syscall_result()?;
        }
        Ok(())
    }

    fn wait(
        &self,
        events: &mut [libc::epoll_event],
        timeout: Option<Duration>,
    ) -> Result<usize, Errno> {
        let maxevents = events.len() as i32;
        if USE_EPOLL_PWAIT2.load(Ordering::Relaxed) {
            let timeout = timeout.map(|timeout| libc::timespec {
                tv_sec: timeout.as_secs().try_into().unwrap_or(i64::MAX),
                tv_nsec: timeout.subsec_nanos().into(),
            });
            // SAFETY: maxevents matches the writable events slice, timeout points
            // to a valid timespec (or is null), and no signal mask is supplied.
            // Use the syscall directly to avoid requiring glibc 2.35.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_epoll_pwait2,
                    self.0.as_raw_fd(),
                    events.as_mut_ptr(),
                    maxevents,
                    timeout
                        .as_ref()
                        .map_or(std::ptr::null(), std::ptr::from_ref),
                    std::ptr::null::<libc::sigset_t>(),
                    0usize,
                ) as isize
            }
            .syscall_result();
            match result {
                Ok(n) => return Ok(n as usize),
                Err(Errno(libc::ENOSYS)) => {
                    USE_EPOLL_PWAIT2.store(false, Ordering::Relaxed);
                }
                Err(err) => return Err(err),
            }
        }

        let timeout = timeout
            .map(|timeout| timeout.as_millis().try_into().unwrap_or(i32::MAX))
            .unwrap_or(-1);
        // SAFETY: maxevents is set appropriately to write to the events slice.
        let n = unsafe {
            libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), maxevents, timeout)
                .syscall_result()?
        };
        Ok(n as usize)
    }
}

impl ArcWake for EpollBackend {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        let wake = arc_self.state.lock().state.wake();
        if wake {
            arc_self.wake_event.signal();
        }
    }
}

#[derive(Debug)]
pub struct FdReady {
    op: Arc<FdReadyOp>,
    epoll: Arc<EpollBackend>,
    fd: RawFd,
    key: usize,
}

#[derive(Debug)]
struct FdReadyOp {
    inner: Mutex<FdReadyInner>,
}

#[derive(Debug)]
struct FdReadyInner {
    interests: PollInterestSet,
}

impl FdReadyOp {
    fn wake_ready(&self, ep_events: u32, wakers: &mut WakerList) {
        let revents = PollEvents::from_epoll_events(ep_events);
        self.inner.lock().interests.wake_ready(revents, wakers)
    }
}

impl FdReadyDriver for EpollDriver {
    type FdReady = FdReady;

    fn new_fd_ready(&self, fd: RawFd) -> io::Result<Self::FdReady> {
        let op = Arc::new(FdReadyOp {
            inner: Mutex::new(FdReadyInner {
                interests: PollInterestSet::default(),
            }),
        });
        let (key, token) = self.inner.state.lock().insert_fd_ready(op.clone())?;
        let mut events = libc::EPOLLET | libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP;
        // Miri does not support EPOLLPRI.
        if !cfg!(miri) {
            events |= libc::EPOLLPRI;
        }
        if let Err(err) = self.inner.epfd.add(fd, events, token) {
            let _entry = self.inner.state.lock().fd_ready_ops.remove(key);
            return Err(err.into());
        }

        Ok(FdReady {
            op,
            epoll: self.inner.clone(),
            fd,
            key,
        })
    }
}

impl Drop for FdReady {
    fn drop(&mut self) {
        // N.B. This can fail if `self.fd` was closed before `self` is
        // dropped. Since other executors don't behave this way, this might
        // be a common mistake. But it's not recoverable here (e.g. by
        // ignoring EBADF or ENOENT), since `self.fd` might be reused for
        // another file descriptor in the race window between closing the fd
        // and issuing this ioctl.
        //
        // Instead, the user of this object should ensure that `self` is
        // dropped before the associated fd is closed (e.g. by putting the
        // `FdReady` above the `File` or whatever in their struct).
        self.epoll
            .epfd
            .del(self.fd)
            .expect("epoll_ctl unexpectedly failed");

        // Waker destruction may re-enter the driver, so drop the entry outside
        // the lock.
        let _entry = self.epoll.state.lock().fd_ready_ops.remove(self.key);
    }
}

impl PollFdReady for FdReady {
    fn poll_fd_ready(
        &mut self,
        cx: &mut Context<'_>,
        slot: InterestSlot,
        events: PollEvents,
    ) -> Poll<PollEvents> {
        self.op.inner.lock().interests.poll_ready(cx, slot, events)
    }

    fn clear_fd_ready(&mut self, slot: InterestSlot) {
        self.op.inner.lock().interests.clear_ready(slot)
    }
}

impl WaitDriver for EpollDriver {
    type Wait = FdWait<FdReady>;

    fn new_wait(&self, fd: RawFd, read_size: usize) -> io::Result<Self::Wait> {
        Ok(FdWait::new(fd, self.new_fd_ready(fd)?, read_size))
    }
}

impl TimerDriver for EpollDriver {
    type Timer = Timer;

    fn new_timer(&self) -> Self::Timer {
        let id = self.inner.state.lock().timers.add();
        Timer {
            epoll: self.inner.clone(),
            id,
        }
    }
}

impl crate::io_uring::IoUringDriver for EpollDriver {
    type Submitter = EpollIoUring;

    fn io_uring_submitter(&self) -> Option<&EpollIoUring> {
        self.inner
            .io_uring
            .get_or_try_init(|| -> io::Result<_> {
                let wake_event = Event::from(self.inner.wake_event.as_fd().try_clone_to_owned()?);
                EpollIoUring::new(&self.inner.epfd, wake_event)
            })
            .ok()
    }
}

#[derive(Debug)]
pub struct Timer {
    epoll: Arc<EpollBackend>,
    id: TimerQueueId,
}

impl Drop for Timer {
    fn drop(&mut self) {
        let _waker = self.epoll.state.lock().timers.remove(self.id);
    }
}

impl PollTimer for Timer {
    fn poll_timer(&mut self, cx: &mut Context<'_>, deadline: Option<Instant>) -> Poll<Instant> {
        let mut state = self.epoll.state.lock();
        if let Some(deadline) = deadline {
            state.timers.set_deadline(self.id, deadline);
        }
        match state.timers.poll_deadline(cx, self.id) {
            TimerResult::TimedOut(now) => Poll::Ready(now),
            TimerResult::Pending(deadline) => {
                if state.state.wake_for_timer(deadline) {
                    drop(state);
                    self.epoll.wake_event.signal();
                }
                Poll::Pending
            }
        }
    }

    fn set_deadline(&mut self, deadline: Instant) {
        let mut state = self.epoll.state.lock();
        if state.timers.set_deadline(self.id, deadline) && state.state.wake_for_timer(deadline) {
            drop(state);
            self.epoll.wake_event.signal();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::EPOLL_URING_TOKEN;
    use super::EpollBackend;
    use super::EpollFd;
    use super::EpollPool;
    use super::FdReadyInner;
    use super::FdReadyOp;
    use crate::executor_tests;
    use crate::fd::FdReadyDriver;
    use crate::fd::PollFdReady;
    use crate::interest::InterestSlot;
    use crate::interest::PollEvents;
    use crate::timer::PolledTimer;
    use pal_event::Event;
    use parking_lot::Mutex;
    use std::io::Write;
    use std::os::unix::prelude::*;
    use std::sync::Arc;
    use std::task::Poll;
    use std::time::Duration;
    use test_with_tracing::test;

    #[test]
    #[cfg(not(miri))]
    fn submillisecond_timeout() {
        let epfd = EpollFd::new().unwrap();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
        let timeout = Duration::from_micros(250);
        let start = std::time::Instant::now();
        assert_eq!(epfd.wait(&mut events, Some(timeout)).unwrap(), 0);
        let elapsed = start.elapsed();
        if super::USE_EPOLL_PWAIT2.load(std::sync::atomic::Ordering::Relaxed) {
            assert!(elapsed >= timeout);
        } else {
            println!("Submillisecond timeout assertion skipped (no epoll_pwait2 support)");
        }
    }

    #[test]
    fn wait_timeout_modes() {
        let epfd = EpollFd::new().unwrap();
        let event = Event::new();
        epfd.add(event.as_fd().as_raw_fd(), libc::EPOLLIN, 42)
            .unwrap();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
        assert_eq!(epfd.wait(&mut events, Some(Duration::ZERO)).unwrap(), 0);
        event.signal();
        assert_eq!(epfd.wait(&mut events, None).unwrap(), 1);
        let context = events[0].u64;
        assert_eq!(context, 42);
    }

    #[cfg(not(miri))]
    fn deny_epoll_pwait2(errno: i32) {
        use pal::unix::SyscallResult;

        let filter = [
            libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0, // seccomp_data.nr.
            },
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: libc::SYS_epoll_pwait2 as u32,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | errno as u32,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        // SAFETY: Install a valid filter on this child thread only, allowing all
        // syscalls except epoll_pwait2, which returns the selected errno.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
                .syscall_result()
                .unwrap();
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program)
                .syscall_result()
                .unwrap();
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn epoll_pwait2_fallback() {
        use pal::unix::Errno;

        const CHILD_ERRNO: &str = "PAL_ASYNC_TEST_EPOLL_PWAIT2_ERRNO";
        if let Some(errno) = std::env::var_os(CHILD_ERRNO) {
            let errno: i32 = errno.to_str().unwrap().parse().unwrap();
            deny_epoll_pwait2(errno);
            let epfd = EpollFd::new().unwrap();
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
            if errno == libc::ENOSYS {
                assert_eq!(epfd.wait(&mut events, Some(Duration::ZERO)).unwrap(), 0);
                // A subsequent probe would now return EPERM, not ENOSYS.
                deny_epoll_pwait2(libc::EPERM);
                wait_timeout_modes();
                EpollPool::run_with(executor_tests::sleep_tests);
            } else {
                for _ in 0..2 {
                    assert_eq!(
                        epfd.wait(&mut events, Some(Duration::ZERO)),
                        Err(Errno(errno))
                    );
                }
            }
            return;
        }

        for errno in [libc::ENOSYS, libc::EPERM] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::epoll::tests::epoll_pwait2_fallback",
                    "--nocapture",
                ])
                .env(CHILD_ERRNO, errno.to_string())
                .status()
                .unwrap();
            assert!(status.success(), "epoll_pwait2 errno {errno}: {status}");
        }
    }

    #[test]
    fn fd_ready_tokens_reject_stale() {
        let backend = EpollBackend::default();
        let mut state = backend.state.lock();
        let new_op = || {
            Arc::new(FdReadyOp {
                inner: Mutex::new(FdReadyInner {
                    interests: Default::default(),
                }),
            })
        };
        // The reserved tokens never map to an op.
        assert!(state.fd_ready_op(0).is_none());
        assert!(state.fd_ready_op(EPOLL_URING_TOKEN).is_none());

        let (key1, token1) = state.insert_fd_ready(new_op()).unwrap();
        assert!(state.fd_ready_op(token1).is_some());
        drop(state.fd_ready_ops.remove(key1));
        assert!(state.fd_ready_op(token1).is_none());

        // Reusing the slot must not make the old token valid again.
        let op2 = new_op();
        let (key2, token2) = state.insert_fd_ready(op2.clone()).unwrap();
        assert_eq!(key1, key2);
        assert!(state.fd_ready_op(token1).is_none());
        assert!(Arc::ptr_eq(state.fd_ready_op(token2).unwrap(), &op2));
    }

    /// Epoll registrations are keyed by file description, so closing an fd
    /// while a duplicate keeps its file description open leaves a stale
    /// registration that `FdReady::drop` cannot remove once the fd number is
    /// reused. Events from it must be ignored rather than delivered to a freed
    /// (or unrelated) op.
    #[test]
    fn stale_registration_ignored_after_fd_reuse() {
        EpollPool::run_with(async |driver| {
            let (r, mut w) = std::io::pipe().unwrap();
            let fd = r.as_raw_fd();
            let stale = driver.new_fd_ready(fd).unwrap();
            // Keep the file description, and so its registration, alive.
            let _r_dup = r.try_clone().unwrap();
            drop(r);
            let (r2, _w2) = std::io::pipe().unwrap();
            if r2.as_raw_fd() != fd {
                println!("Test case skipped (fd number was not reused)");
                drop(stale);
                return;
            }
            // Register the reused fd number so that dropping `stale` removes
            // this registration instead of its own.
            driver.inner.epfd.add(fd, libc::EPOLLIN, 0).unwrap();
            let stale_key = stale.key;
            drop(stale);

            let (r3, _w3) = std::io::pipe().unwrap();
            let mut other = driver.new_fd_ready(r3.as_raw_fd()).unwrap();
            assert_eq!(other.key, stale_key);

            // Trigger an event on the stale registration and let the executor
            // process it.
            w.write_all(b"x").unwrap();
            PolledTimer::new(&driver)
                .sleep(Duration::from_millis(10))
                .await;

            let ready = std::future::poll_fn(|cx| {
                Poll::Ready(other.poll_fd_ready(cx, InterestSlot::Read, PollEvents::IN))
            })
            .await;
            assert!(ready.is_pending());
        })
    }

    #[test]
    fn waker_works() {
        EpollPool::run_with(|_| executor_tests::waker_tests())
    }

    #[test]
    fn spawn_works() {
        executor_tests::spawn_tests(|| {
            let pool = EpollPool::new();
            (pool.driver(), move || pool.run())
        })
    }

    #[test]
    fn sleep_works() {
        EpollPool::run_with(executor_tests::sleep_tests)
    }

    #[test]
    fn wait_works() {
        EpollPool::run_with(executor_tests::wait_tests)
    }

    #[test]
    fn socket_works() {
        EpollPool::run_with(executor_tests::socket_tests)
    }

    #[test]
    fn process_works() {
        EpollPool::run_with(executor_tests::process_tests)
    }

    #[test]
    fn uring_works() {
        EpollPool::run_with(executor_tests::io_uring_tests::uring_tests)
    }
}
