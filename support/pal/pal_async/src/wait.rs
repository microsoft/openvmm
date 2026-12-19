// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wait-related functionality.

use crate::driver::Driver;
use crate::driver::PollImpl;
use crate::stable_io_handle::StableIoHandle;
use std::future::Future;
use std::future::poll_fn;
use std::io;
#[cfg(unix)]
use std::os::unix::prelude::*;
#[cfg(windows)]
use std::os::windows::prelude::*;
use std::task::Context;
use std::task::Poll;

/// A trait for driving kernel event (Windows events or Unix eventfd) waits.
pub trait WaitDriver: Unpin {
    /// The wait object.
    type Wait: 'static + PollWait;

    /// Creates a new wait.
    ///
    /// Prefer [`PolledWait`], which owns the handle.
    ///
    /// # Safety
    ///
    /// `handle` must remain open and refer to the same object until the
    /// returned object is dropped. The backend waits on the raw handle
    /// later, and waiting on a closed or reused handle would operate on an
    /// object this caller does not own.
    #[cfg(windows)]
    unsafe fn new_wait(&self, handle: RawHandle) -> io::Result<Self::Wait>;
    /// Creates a new wait.
    ///
    /// Signals will be consumed using reads of `read_size` bytes, with 8-byte
    /// buffer alignment. `read_size` must be at most [`MAXIMUM_WAIT_READ_SIZE`]
    /// bytes.
    ///
    /// Prefer [`PolledWait`], which owns the file descriptor.
    ///
    /// # Safety
    ///
    /// `fd` must remain open and refer to the same file until the returned
    /// object is dropped. See [`FdReadyDriver::new_fd_ready`](crate::fd::FdReadyDriver::new_fd_ready).
    #[cfg(unix)]
    unsafe fn new_wait(&self, fd: RawFd, read_size: usize) -> io::Result<Self::Wait>;
}

/// The maximum `read_size` for [`WaitDriver::new_wait`].
#[cfg(unix)]
pub const MAXIMUM_WAIT_READ_SIZE: usize = 8;

/// A trait for polling the state of waits.
pub trait PollWait: Unpin + Send + Sync {
    /// Polls a wait for completion, consuming the object's wait signal.
    ///
    /// Depending on the wait object, this may fail. For platform events (e.g.,
    /// eventfd on Linux, and NT events on Windows), this cannot fail.
    fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Cancels a polled wait.
    ///
    /// Returns `true` if the outstanding wait consumed a signal, or `false` if
    /// it was cancelled without consuming one. Cancellation does not drain the
    /// wait object: a signal not consumed by the outstanding wait remains
    /// available to a subsequent wait.
    ///
    /// If cancellation is pending, registers `cx.waker()` to be woken when it
    /// can make progress. Once cancellation completes, no further signals are
    /// consumed until [`Self::poll_wait`] is called again.
    ///
    /// A backend may retain the registered waker after cancellation completes.
    fn poll_cancel_wait(&mut self, cx: &mut Context<'_>) -> Poll<bool>;
}

impl std::fmt::Debug for dyn PollWait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad("PollWait")
    }
}

/// A polled wait object.
#[derive(Debug)]
pub struct PolledWait<T> {
    wait: PollImpl<dyn PollWait>, // must be first so it is dropped before `event`.
    event: T,
}

#[cfg(windows)]
impl<T: AsHandle + StableIoHandle> PolledWait<T> {
    /// Returns a new polled wait object wrapping `event`.
    ///
    /// Typically `T` will be [`pal_event::Event`].
    pub fn new(driver: &(impl ?Sized + Driver), event: T) -> io::Result<Self> {
        // SAFETY: `self` owns `event` and provides no way to replace or close
        // it while `wait` is alive, and `T: StableIoHandle` guarantees that
        // `event` does not close or replace it either. `wait` is declared
        // first so it is dropped before `event`.
        let wait = unsafe { driver.new_dyn_wait(event.as_handle().as_raw_handle())? };
        Ok(Self { wait, event })
    }
}

#[cfg(unix)]
impl<T: AsFd + StableIoHandle> PolledWait<T> {
    /// Returns a new polled wait object wrapping `event`.
    ///
    /// Typically `T` will be [`pal_event::Event`]. The read size for consuming the
    /// fd's signal will be 8 bytes to match the behavior of eventfd.
    pub fn new(driver: &(impl ?Sized + Driver), event: T) -> io::Result<Self> {
        Self::new_with_size(driver, event, 8)
    }

    /// Returns a new polled wait object wrapping `event`, with a specific sized
    /// read to consume the event.
    pub fn new_with_size(
        driver: &(impl ?Sized + Driver),
        event: T,
        read_size: usize,
    ) -> io::Result<Self> {
        // SAFETY: `self` owns `event` and provides no way to replace or close
        // it while `wait` is alive (there is intentionally no `get_mut`), and
        // `T: StableIoHandle` guarantees that `event` does not close or replace it
        // either.
        // `wait` is declared first so it is dropped before `event`, and
        // `into_inner` moves the event out to the caller, so `wait` is dropped
        // while the fd is still open.
        let wait = unsafe { driver.new_dyn_wait(event.as_fd().as_raw_fd(), read_size)? };
        Ok(Self { wait, event })
    }
}

impl<T> PolledWait<T> {
    /// Returns the inner wait object.
    ///
    /// With some drivers, this may leak a signal.
    pub fn into_inner(self) -> T {
        self.event
    }

    /// Gets a reference to the inner wait object.
    //
    // There is intentionally no `get_mut`. With `&mut T`, safe code could
    // replace the wait object, closing the fd that `wait` is registered on
    // while the registration is still live. That violates the safety contract
    // of `new_dyn_wait` and can cause a use-after-free in the epoll backend if
    // the fd number is reused. Do not add one.
    pub fn get(&self) -> &T {
        &self.event
    }

    /// Polls for the wait object to be signaled.
    pub fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wait.poll_wait(cx)
    }

    /// Cancels the wait, reporting whether it consumed a signal.
    ///
    /// See [`PollWait::poll_cancel_wait`] for cancellation semantics.
    pub fn poll_cancel_wait(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        self.wait.poll_cancel_wait(cx)
    }

    /// Waits for the wait object to be signaled.
    pub fn wait(&mut self) -> impl '_ + Unpin + Future<Output = io::Result<()>> {
        poll_fn(move |cx| self.poll_wait(cx))
    }
}
