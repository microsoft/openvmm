// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! io-uring submission trait.

pub use squeue::Entry;

use io_uring::squeue;
use std::future::Future;
use std::io;

/// Component trait for drivers that optionally support io-uring submission.
///
/// All types that participate in the `Driver` blanket impl on Linux must
/// implement this trait. There is no default—implementors must explicitly
/// return an error if they do not support io-uring, so that wrapper types
/// do not silently drop the capability.
#[cfg(target_os = "linux")]
pub trait IoUringDriver {
    /// The type used to submit io-uring operations.
    ///
    /// Use [`NoIoUring`] if the driver does not support io-uring.
    type Submitter: IoUringSubmit;

    /// Returns an io-uring submitter, or the error that keeps the driver from
    /// providing one: an error of kind [`io::ErrorKind::Unsupported`] if the
    /// driver does not support io-uring, or the error with which setting up
    /// its io-uring failed, such as `ENOMEM` from `io_uring_setup`.
    fn io_uring_submitter(&self) -> io::Result<&Self::Submitter>;
}

/// A type that represents the absence of io-uring support.
pub enum NoIoUring {}

impl IoUringSubmit for NoIoUring {
    fn probe(&self, _opcode: u8) -> bool {
        match *self {}
    }

    unsafe fn submit(&self, _sqe: Entry) -> impl Future<Output = io::Result<i32>> + Send + '_ {
        (match *self {}) as std::future::Pending<_>
    }
}

/// Trait for submitting io-uring operations.
pub trait IoUringSubmit: Send + Sync {
    /// Returns whether the given opcode is supported by the ring.
    fn probe(&self, opcode: u8) -> bool;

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
    /// async fn write(uring: &impl IoUringSubmit, file: &File, buf: Vec<u8>) -> io::Result<usize> {
    ///     let sqe = opcode::Write::new(
    ///         types::Fd(file.as_raw_fd()), buf.as_ptr(), buf.len() as u32,
    ///     ).build();
    ///     // SAFETY: `buf` is owned by this async function's state machine.
    ///     // If the outer future is leaked, `buf` leaks with it, so the
    ///     // memory remains valid for the io-uring operation.
    ///     unsafe { uring.submit(sqe).await? };
    ///     Ok(buf.len())
    /// }
    /// ```
    ///
    /// But this is not:
    ///
    /// ```rust,ignore
    /// async fn write(uring: &impl IoUringSubmit, file: &File, buf: &[u8]) -> io::Result<usize> {
    ///     let sqe = opcode::Write::new(
    ///         types::Fd(file.as_raw_fd()), buf.as_ptr(), buf.len() as u32,
    ///     ).build();
    ///     // NOT SAFE: `buf` is a borrow. If the outer future is leaked,
    ///     // the referent can be freed while the io-uring operation is
    ///     // still in flight.
    ///     unsafe { uring.submit(sqe).await? };
    ///     Ok(buf.len())
    /// }
    /// ```
    unsafe fn submit(&self, sqe: Entry) -> impl Future<Output = io::Result<i32>> + Send + '_;
}
