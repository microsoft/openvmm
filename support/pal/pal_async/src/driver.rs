// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Driver trait.

cfg_select! {
    unix => {
        use crate::fd::FdReadyDriver;
        use crate::fd::PollFdReady;
        #[cfg(target_os = "linux")]
        use crate::io_uring::IoUringDriver;
        #[cfg(target_os = "macos")]
        use crate::process::macos::PollProcessWait;
        #[cfg(target_os = "macos")]
        use crate::process::macos::ProcessWaitDriver;
        use std::os::unix::prelude::*;
    }
    windows => {
        use crate::sys::overlapped::IoOverlapped;
        use crate::sys::overlapped::OverlappedIoDriver;
        use std::os::windows::prelude::*;
    }
}

use crate::socket::PollSocketReady;
use crate::socket::SocketReadyDriver;
use crate::task::Spawn;
use crate::timer::PollTimer;
use crate::timer::TimerDriver;
use crate::wait::PollWait;
use crate::wait::WaitDriver;
use smallbox::SmallBox;
use smallbox::space::S4;
use std::io;
use std::sync::Arc;

/// A generic `Box`-like container of one of the polled types.
pub type PollImpl<T> = SmallBox<T, S4>;

/// A driver that supports polled IO.
pub trait Driver: 'static + Send + Sync {
    /// Returns a new timer.
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer>;

    /// Returns a new object for polling file descriptor readiness.
    ///
    /// # Safety
    ///
    /// `fd` must remain open and refer to the same file until the returned
    /// object is dropped. See [`FdReadyDriver::new_fd_ready`].
    #[cfg(unix)]
    unsafe fn new_dyn_fd_ready(&self, fd: RawFd) -> io::Result<PollImpl<dyn PollFdReady>>;

    /// Creates a new object for polling socket readiness.
    ///
    /// # Safety
    ///
    /// `socket` must remain open and refer to the same socket until the
    /// returned object is dropped.
    #[cfg(windows)]
    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawSocket,
    ) -> io::Result<PollImpl<dyn PollSocketReady>>;

    /// Creates a new object for polling socket readiness.
    ///
    /// # Safety
    ///
    /// `socket` must remain open and refer to the same socket until the
    /// returned object is dropped. See [`FdReadyDriver::new_fd_ready`].
    #[cfg(unix)]
    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawFd,
    ) -> io::Result<PollImpl<dyn PollSocketReady>>;

    /// Creates a new wait.
    ///
    /// # Safety
    ///
    /// `handle` must remain open and refer to the same object until the
    /// returned object is dropped. See [`WaitDriver::new_wait`].
    #[cfg(windows)]
    unsafe fn new_dyn_wait(&self, handle: RawHandle) -> io::Result<PollImpl<dyn PollWait>>;

    /// Creates a new wait.
    ///
    /// Signals will be consumed using reads of `read_size` bytes, with 8-byte
    /// buffer alignment. `read_size` must be at most
    /// [`MAXIMUM_WAIT_READ_SIZE`](super::wait::MAXIMUM_WAIT_READ_SIZE) bytes.
    ///
    /// # Safety
    ///
    /// `fd` must remain open and refer to the same file until the returned
    /// object is dropped. See [`FdReadyDriver::new_fd_ready`].
    #[cfg(unix)]
    unsafe fn new_dyn_wait(
        &self,
        fd: RawFd,
        read_size: usize,
    ) -> io::Result<PollImpl<dyn PollWait>>;

    /// Creates a new process wait from a process ID.
    #[cfg(target_os = "macos")]
    fn new_dyn_process_wait(&self, pid: i32) -> io::Result<PollImpl<dyn PollProcessWait>>;

    /// Creates a new overlapped file handler.
    ///
    /// # Safety
    /// The caller must ensure that they exclusively own `handle`, and that
    /// `handle` stays alive until the new handler is dropped.
    #[cfg(windows)]
    unsafe fn new_dyn_overlapped_file(
        &self,
        handle: RawHandle,
    ) -> io::Result<PollImpl<dyn IoOverlapped>>;

    /// Returns whether the given opcode is supported by the ring.
    #[cfg(target_os = "linux")]
    fn io_uring_probe(&self, opcode: u8) -> bool;

    /// Submits an io-uring SQE for asynchronous execution.
    ///
    /// Returns a future that completes with the IO result. The future **aborts
    /// the process** if dropped while the IO is in flight, since there is no
    /// way to synchronously cancel an in-flight io-uring operation.
    ///
    /// # Safety
    ///
    /// The SQE must be valid for the kernel to execute, and all memory
    /// referenced by the SQE must remain valid for the lifetime of the returned
    /// future.
    ///
    /// The SQE must produce exactly one completion: multishot operations and
    /// flags that suppress or add completions (such as
    /// `IOSQE_CQE_SKIP_SUCCESS`) are not allowed. The SQE's `user_data` is
    /// overwritten by the implementation.
    ///
    /// This can be hard to do safely; in particular, if this future can be
    /// leaked (via [`std::mem::forget`] or otherwise) then the caller must
    /// ensure that any referenced memory also leaks. The easiest way to do that
    /// is to ensure that the future is `await`ed in an async function or block
    /// that owns the underlying memory. So, this is safe:
    ///
    /// ```rust,ignore
    /// async fn write(driver: &impl Driver, file: &File, buf: Vec<u8>) -> io::Result<usize> {
    ///     let sqe = opcode::Write::new(
    ///         types::Fd(file.as_raw_fd()), buf.as_ptr(), buf.len() as u32,
    ///     ).build();
    ///     // SAFETY: `buf` is owned by this async function's state machine.
    ///     // If the outer future is leaked, `buf` leaks with it, so the
    ///     // memory remains valid for the io-uring operation.
    ///     unsafe { driver.io_uring_submit(sqe).await? };
    ///     Ok(buf.len())
    /// }
    /// ```
    ///
    /// But this is not:
    ///
    /// ```rust,ignore
    /// async fn write(driver: &impl Driver, file: &File, buf: &[u8]) -> io::Result<usize> {
    ///     let sqe = opcode::Write::new(
    ///         types::Fd(file.as_raw_fd()), buf.as_ptr(), buf.len() as u32,
    ///     ).build();
    ///     // NOT SAFE: `buf` is a borrow. If the outer future is leaked,
    ///     // the referent can be freed while the io-uring operation is
    ///     // still in flight.
    ///     unsafe { driver.io_uring_submit(sqe).await? };
    ///     Ok(buf.len())
    /// }
    /// ```
    #[cfg(target_os = "linux")]
    unsafe fn io_uring_submit(
        &self,
        sqe: crate::io_uring::Entry,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<i32>> + Send + '_>>;
}

#[cfg(target_os = "macos")]
impl<T> Driver for T
where
    T: 'static
        + Send
        + Sync
        + FdReadyDriver
        + TimerDriver
        + SocketReadyDriver
        + WaitDriver
        + ProcessWaitDriver,
{
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        smallbox::smallbox!(self.new_timer())
    }

    unsafe fn new_dyn_fd_ready(&self, fd: RawFd) -> io::Result<PollImpl<dyn PollFdReady>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe { self.new_fd_ready(fd) }?))
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawFd,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_socket_ready(socket)
        }?))
    }

    unsafe fn new_dyn_wait(
        &self,
        fd: RawFd,
        read_size: usize,
    ) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_wait(fd, read_size)
        }?))
    }

    fn new_dyn_process_wait(&self, pid: i32) -> io::Result<PollImpl<dyn PollProcessWait>> {
        Ok(smallbox::smallbox!(self.new_process_wait_pid(pid)?))
    }
}

#[cfg(target_os = "linux")]
impl<T> Driver for T
where
    T: 'static
        + Send
        + Sync
        + FdReadyDriver
        + TimerDriver
        + SocketReadyDriver
        + WaitDriver
        + IoUringDriver,
{
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        smallbox::smallbox!(self.new_timer())
    }

    unsafe fn new_dyn_fd_ready(&self, fd: RawFd) -> io::Result<PollImpl<dyn PollFdReady>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe { self.new_fd_ready(fd) }?))
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawFd,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_socket_ready(socket)
        }?))
    }

    unsafe fn new_dyn_wait(
        &self,
        fd: RawFd,
        read_size: usize,
    ) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_wait(fd, read_size)
        }?))
    }

    fn io_uring_probe(&self, opcode: u8) -> bool {
        use crate::io_uring::IoUringSubmit as _;

        self.io_uring_submitter()
            .is_some_and(|submitter| submitter.probe(opcode))
    }

    unsafe fn io_uring_submit(
        &self,
        sqe: crate::io_uring::Entry,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<i32>> + Send + '_>> {
        use crate::io_uring::IoUringSubmit as _;

        Box::pin(async move {
            // SAFETY: `IoUringSubmit::submit` has the same contract as this
            // function, which the caller upholds; the returned future awaits
            // the submission future to completion.
            unsafe {
                self.io_uring_submitter()
                    .ok_or(io::ErrorKind::Unsupported)?
                    .submit(sqe)
            }
            .await
        })
    }
}

#[cfg(windows)]
impl<T> Driver for T
where
    T: 'static + Send + Sync + TimerDriver + SocketReadyDriver + WaitDriver + OverlappedIoDriver,
{
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        smallbox::smallbox!(self.new_timer())
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawSocket,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_socket_ready(socket)
        }?))
    }

    unsafe fn new_dyn_wait(&self, handle: RawHandle) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: the inner method has the same contract as this one, which
        // the caller upholds.
        Ok(smallbox::smallbox!(unsafe { self.new_wait(handle) }?))
    }

    unsafe fn new_dyn_overlapped_file(
        &self,
        handle: RawHandle,
    ) -> io::Result<PollImpl<dyn IoOverlapped>> {
        // SAFETY: `OverlappedIoDriver::new_overlapped_file` has the same
        // contract as this function, which the caller upholds.
        Ok(smallbox::smallbox!(unsafe {
            self.new_overlapped_file(handle)
        }?))
    }
}

#[cfg(unix)]
impl Driver for Box<dyn Driver> {
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        self.as_ref().new_dyn_timer()
    }

    unsafe fn new_dyn_fd_ready(&self, fd: RawFd) -> io::Result<PollImpl<dyn PollFdReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_fd_ready(fd) }
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawFd,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_socket_ready(socket) }
    }

    unsafe fn new_dyn_wait(
        &self,
        fd: RawFd,
        read_size: usize,
    ) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_wait(fd, read_size) }
    }

    #[cfg(target_os = "macos")]
    fn new_dyn_process_wait(&self, pid: i32) -> io::Result<PollImpl<dyn PollProcessWait>> {
        self.as_ref().new_dyn_process_wait(pid)
    }

    #[cfg(target_os = "linux")]
    fn io_uring_probe(&self, opcode: u8) -> bool {
        self.as_ref().io_uring_probe(opcode)
    }

    #[cfg(target_os = "linux")]
    unsafe fn io_uring_submit(
        &self,
        sqe: crate::io_uring::Entry,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<i32>> + Send + '_>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().io_uring_submit(sqe) }
    }
}

#[cfg(windows)]
impl Driver for Box<dyn Driver> {
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        self.as_ref().new_dyn_timer()
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawSocket,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_socket_ready(socket) }
    }

    unsafe fn new_dyn_wait(&self, handle: RawHandle) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_wait(handle) }
    }

    unsafe fn new_dyn_overlapped_file(
        &self,
        handle: RawHandle,
    ) -> io::Result<PollImpl<dyn IoOverlapped>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_overlapped_file(handle) }
    }
}

#[cfg(unix)]
impl Driver for Arc<dyn Driver> {
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        self.as_ref().new_dyn_timer()
    }

    unsafe fn new_dyn_fd_ready(&self, fd: RawFd) -> io::Result<PollImpl<dyn PollFdReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_fd_ready(fd) }
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawFd,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_socket_ready(socket) }
    }

    unsafe fn new_dyn_wait(
        &self,
        fd: RawFd,
        read_size: usize,
    ) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_wait(fd, read_size) }
    }

    #[cfg(target_os = "macos")]
    fn new_dyn_process_wait(&self, pid: i32) -> io::Result<PollImpl<dyn PollProcessWait>> {
        self.as_ref().new_dyn_process_wait(pid)
    }

    #[cfg(target_os = "linux")]
    fn io_uring_probe(&self, opcode: u8) -> bool {
        self.as_ref().io_uring_probe(opcode)
    }

    #[cfg(target_os = "linux")]
    unsafe fn io_uring_submit(
        &self,
        sqe: crate::io_uring::Entry,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<i32>> + Send + '_>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().io_uring_submit(sqe) }
    }
}

#[cfg(windows)]
impl Driver for Arc<dyn Driver> {
    fn new_dyn_timer(&self) -> PollImpl<dyn PollTimer> {
        self.as_ref().new_dyn_timer()
    }

    unsafe fn new_dyn_socket_ready(
        &self,
        socket: RawSocket,
    ) -> io::Result<PollImpl<dyn PollSocketReady>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_socket_ready(socket) }
    }

    unsafe fn new_dyn_wait(&self, handle: RawHandle) -> io::Result<PollImpl<dyn PollWait>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_wait(handle) }
    }

    unsafe fn new_dyn_overlapped_file(
        &self,
        handle: RawHandle,
    ) -> io::Result<PollImpl<dyn IoOverlapped>> {
        // SAFETY: forwarding to the same method with the same contract, which
        // the caller upholds.
        unsafe { self.as_ref().new_dyn_overlapped_file(handle) }
    }
}

/// Trait for [`Driver`]s that also implement [`Spawn`].
pub trait SpawnDriver: Spawn + Driver {}

impl<T: Spawn + Driver> SpawnDriver for T {}
