// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for deferred IO, used when an IO can't be completed synchronously.
//!
//! Example:
//!
//! ```rust
//! # use chipset_device::io::{IoResult, deferred::{DeferredRead, defer_read}};
//! # use std::task::Context;
//! struct Device {
//!     deferred: Option<DeferredRead>,
//! }
//!
//! impl Device {
//!     fn read_handler(&mut self, data: &mut [u8]) -> IoResult {
//!         // Defer this request to later.
//!         let (deferred, token) = defer_read();
//!         IoResult::Defer(token.into())
//!     }
//!
//!     fn poll_device(&mut self, _cx: &mut Context<'_>) {
//!         // The data is now available, complete the request.
//!         if let Some(deferred) = self.deferred.take() {
//!             deferred.complete(&[123]);
//!         }
//!     }
//! }
//! ```

use crate::io::IoError;
use crate::io::IoResult;
use inspect::InspectMut;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::task::ready;

/// Token to return in [`IoResult::Defer`] for deferred IOs.
///
/// Create with [`defer_read`] or [`defer_write`].
#[derive(Debug)]
pub struct DeferredToken {
    is_read: bool,
    recv: mesh::OneshotReceiver<Result<Box<[u8]>, IoError>>,
}

impl DeferredToken {
    /// Polls the deferred token for the results of a read operation.
    ///
    /// Copies the results into `bytes`.
    ///
    /// Panics if the deferred token was for a write operation.
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<Result<(), IoError>> {
        assert!(self.is_read, "defer type mismatch");
        let r = ready!(Pin::new(&mut self.recv).poll(cx));
        match r {
            Ok(Ok(data)) => {
                assert_eq!(data.len(), bytes.len(), "defer size mismatch");
                bytes.copy_from_slice(&data);
                Poll::Ready(Ok(()))
            }
            Ok(Err(e)) => Poll::Ready(Err(e)),
            Err(_) => Poll::Ready(Err(IoError::NoResponse)),
        }
    }

    /// Polls the deferred token for the results of a write operation.
    ///
    /// Panics if the deferred token was for a read operation.
    pub fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), IoError>> {
        assert!(!self.is_read, "defer type mismatch");
        let r = ready!(Pin::new(&mut self.recv).poll(cx));
        match r {
            Ok(Ok(_)) => Poll::Ready(Ok(())),
            Ok(Err(e)) => Poll::Ready(Err(e)),
            Err(_) => Poll::Ready(Err(IoError::NoResponse)),
        }
    }

    /// Returns a future that waits for the deferred write to complete.
    ///
    /// Panics if the deferred token was for a read operation.
    pub async fn write_future(mut self) -> Result<(), IoError> {
        std::future::poll_fn(|cx| self.poll_write(cx)).await
    }

    /// Returns a future that waits for the deferred read to complete, and
    /// copies the results into `bytes`.
    ///
    /// Panics if the deferred token was for a write operation.
    pub async fn read_future(mut self, bytes: &mut [u8]) -> Result<(), IoError> {
        std::future::poll_fn(|cx| self.poll_read(cx, bytes)).await
    }
}

/// A deferred read operation.
#[derive(Debug)]
pub struct DeferredRead {
    send: mesh::OneshotSender<Result<Box<[u8]>, IoError>>,
}

impl DeferredRead {
    /// Completes the read operation with the specified data.
    pub fn complete(self, bytes: &[u8]) {
        self.send.send(Ok(bytes.into()));
    }

    /// Completes the read operation with an error.
    pub fn complete_error(self, error: IoError) {
        self.send.send(Err(error));
    }
}

/// A deferred write operation.
#[derive(Debug)]
pub struct DeferredWrite {
    send: mesh::OneshotSender<Result<Box<[u8]>, IoError>>,
}

impl DeferredWrite {
    /// Completes the write operation.
    pub fn complete(self) {
        self.send.send(Ok(Box::default()));
    }

    /// Completes the write operation with an error.
    pub fn complete_error(self, error: IoError) {
        self.send.send(Err(error));
    }
}

/// Creates a deferred IO read operation.
pub fn defer_read() -> (DeferredRead, DeferredToken) {
    let (send, recv) = mesh::oneshot();
    (
        DeferredRead { send },
        DeferredToken {
            is_read: true,
            recv,
        },
    )
}

/// Creates a deferred IO write operation.
pub fn defer_write() -> (DeferredWrite, DeferredToken) {
    let (send, recv) = mesh::oneshot();
    (
        DeferredWrite { send },
        DeferredToken {
            is_read: false,
            recv,
        },
    )
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = Box<T>> + Send>>;
type QueuedOp<T> = Box<dyn FnOnce(Box<T>) -> BoxFuture<T> + Send>;

#[derive(InspectMut)]
#[inspect(untagged, bound = "T: InspectMut")]
enum RunnerState<T> {
    #[inspect(transparent)]
    Idle(#[inspect(mut)] Box<T>),
    Running {
        #[inspect(skip)]
        future: BoxFuture<T>,
        #[inspect(with = "VecDeque::len")]
        queued: VecDeque<QueuedOp<T>>,
    },
    Invalid,
}

/// Runs serialized async operations on device state `T` from synchronous I/O
/// handlers using [`IoResult::Defer`] and [`PollDevice::poll_device`].
///
/// Operations that complete on their first poll finish synchronously with
/// [`IoResult::Ok`] without deferring. Operations that return [`Poll::Pending`]
/// (or arrive while another operation is in flight) are deferred and executed
/// in FIFO order.
///
/// [`PollDevice::poll_device`]: crate::poll_device::PollDevice::poll_device
#[derive(InspectMut)]
#[inspect(transparent, bound = "T: InspectMut")]
pub struct DeferredRunner<T> {
    #[inspect(mut)]
    state: RunnerState<T>,
    #[inspect(skip)]
    waker: Option<Waker>,
}

impl<T: Send + 'static> DeferredRunner<T> {
    /// Creates a new idle runner owning `inner`.
    pub fn new(inner: T) -> Self {
        Self {
            state: RunnerState::Idle(Box::new(inner)),
            waker: None,
        }
    }

    /// Returns a mutable reference to the inner state, panicking if an
    /// operation is still in flight.
    pub fn expect_idle(&mut self) -> &mut T {
        match &mut self.state {
            RunnerState::Idle(inner) => inner,
            RunnerState::Running { .. } | RunnerState::Invalid => {
                panic!("deferred operations must finish before accessing idle state")
            }
        }
    }

    /// Runs an async write operation, completing synchronously with
    /// [`IoResult::Ok`] if it finishes on the first poll, or deferring it.
    pub fn run_write<F, Fut>(&mut self, f: F) -> IoResult
    where
        F: FnOnce(Box<T>) -> Fut + Send + 'static,
        Fut: Future<Output = Box<T>> + Send + 'static,
    {
        self.try_run_write(move |inner| async move { (f(inner).await, Ok(())) })
    }

    /// Runs a fallible async write operation, completing synchronously with
    /// [`IoResult::Ok`] / [`IoResult::Err`] if it finishes on the first poll,
    /// or deferring it.
    pub fn try_run_write<F, Fut>(&mut self, f: F) -> IoResult
    where
        F: FnOnce(Box<T>) -> Fut + Send + 'static,
        Fut: Future<Output = (Box<T>, Result<(), IoError>)> + Send + 'static,
    {
        match std::mem::replace(&mut self.state, RunnerState::Invalid) {
            RunnerState::Idle(inner) => {
                let mut fut = Box::pin(f(inner));
                let waker = self.waker.as_ref().unwrap_or(Waker::noop());
                match fut.as_mut().poll(&mut Context::from_waker(waker)) {
                    Poll::Ready((inner, res)) => {
                        self.state = RunnerState::Idle(inner);
                        match res {
                            Ok(()) => IoResult::Ok,
                            Err(err) => IoResult::Err(err),
                        }
                    }
                    Poll::Pending => {
                        let (done, token) = defer_write();
                        self.state = RunnerState::Running {
                            future: Box::pin(async move {
                                let (inner, res) = fut.await;
                                match res {
                                    Ok(()) => done.complete(),
                                    Err(err) => done.complete_error(err),
                                }
                                inner
                            }),
                            queued: VecDeque::new(),
                        };
                        IoResult::Defer(token)
                    }
                }
            }
            RunnerState::Running { future, mut queued } => {
                let (done, token) = defer_write();
                queued.push_back(Box::new(move |inner| {
                    Box::pin(async move {
                        let (inner, res) = f(inner).await;
                        match res {
                            Ok(()) => done.complete(),
                            Err(err) => done.complete_error(err),
                        }
                        inner
                    })
                }));
                self.state = RunnerState::Running { future, queued };
                IoResult::Defer(token)
            }
            RunnerState::Invalid => unreachable!(),
        }
    }

    /// Runs an async read operation into `data`, completing synchronously with
    /// [`IoResult::Ok`] if it finishes on the first poll, or deferring it.
    ///
    /// The closure receives a zeroed buffer of length `data.len()` and returns
    /// the inner state together with the filled buffer.
    pub fn run_read<F, Fut>(&mut self, data: &mut [u8], f: F) -> IoResult
    where
        F: FnOnce(Box<T>, Box<[u8]>) -> Fut + Send + 'static,
        Fut: Future<Output = (Box<T>, Box<[u8]>)> + Send + 'static,
    {
        self.try_run_read(data, move |inner, buf| async move {
            let (inner, buf) = f(inner, buf).await;
            (inner, Ok(buf))
        })
    }

    /// Runs a fallible async read operation into `data`, completing
    /// synchronously with [`IoResult::Ok`] / [`IoResult::Err`] if it finishes
    /// on the first poll, or deferring it.
    ///
    /// The closure receives a zeroed buffer of length `data.len()` and returns
    /// the inner state together with the filled buffer or an [`IoError`].
    pub fn try_run_read<F, Fut>(&mut self, data: &mut [u8], f: F) -> IoResult
    where
        F: FnOnce(Box<T>, Box<[u8]>) -> Fut + Send + 'static,
        Fut: Future<Output = (Box<T>, Result<Box<[u8]>, IoError>)> + Send + 'static,
    {
        let buf = vec![0u8; data.len()].into_boxed_slice();
        match std::mem::replace(&mut self.state, RunnerState::Invalid) {
            RunnerState::Idle(inner) => {
                let mut fut = Box::pin(f(inner, buf));
                let waker = self.waker.as_ref().unwrap_or(Waker::noop());
                match fut.as_mut().poll(&mut Context::from_waker(waker)) {
                    Poll::Ready((inner, res)) => {
                        self.state = RunnerState::Idle(inner);
                        match res {
                            Ok(buf) => {
                                data.copy_from_slice(&buf);
                                IoResult::Ok
                            }
                            Err(err) => IoResult::Err(err),
                        }
                    }
                    Poll::Pending => {
                        let (done, token) = defer_read();
                        self.state = RunnerState::Running {
                            future: Box::pin(async move {
                                let (inner, res) = fut.await;
                                match res {
                                    Ok(buf) => done.complete(&buf),
                                    Err(err) => done.complete_error(err),
                                }
                                inner
                            }),
                            queued: VecDeque::new(),
                        };
                        IoResult::Defer(token)
                    }
                }
            }
            RunnerState::Running { future, mut queued } => {
                let (done, token) = defer_read();
                queued.push_back(Box::new(move |inner| {
                    Box::pin(async move {
                        let (inner, res) = f(inner, buf).await;
                        match res {
                            Ok(buf) => done.complete(&buf),
                            Err(err) => done.complete_error(err),
                        }
                        inner
                    })
                }));
                self.state = RunnerState::Running { future, queued };
                IoResult::Defer(token)
            }
            RunnerState::Invalid => unreachable!(),
        }
    }

    /// Runs an async background operation (not associated with a guest I/O
    /// token) if the runner is currently idle, doing nothing if another
    /// operation is already in flight.
    pub fn try_run_background<F, Fut>(&mut self, f: F)
    where
        F: FnOnce(Box<T>) -> Fut + Send + 'static,
        Fut: Future<Output = Box<T>> + Send + 'static,
    {
        if !matches!(self.state, RunnerState::Idle(_)) {
            return;
        }
        let RunnerState::Idle(inner) = std::mem::replace(&mut self.state, RunnerState::Invalid)
        else {
            unreachable!()
        };
        let mut fut = Box::pin(f(inner));
        let waker = self.waker.as_ref().unwrap_or(Waker::noop());
        match fut.as_mut().poll(&mut Context::from_waker(waker)) {
            Poll::Ready(inner) => {
                self.state = RunnerState::Idle(inner);
            }
            Poll::Pending => {
                self.state = RunnerState::Running {
                    future: fut,
                    queued: VecDeque::new(),
                };
            }
        }
    }

    /// Drives the currently running operation and any queued operations that
    /// become ready.
    pub fn poll(&mut self, cx: &mut Context<'_>) {
        self.waker = Some(cx.waker().clone());
        while let RunnerState::Running { future, .. } = &mut self.state {
            let Poll::Ready(inner) = future.as_mut().poll(cx) else {
                return;
            };
            let RunnerState::Running { mut queued, .. } =
                std::mem::replace(&mut self.state, RunnerState::Invalid)
            else {
                unreachable!()
            };
            self.state = match queued.pop_front() {
                Some(next) => RunnerState::Running {
                    future: next(inner),
                    queued,
                },
                None => RunnerState::Idle(inner),
            };
        }
    }

    /// Waits for all in-flight and queued operations to finish and returns a
    /// mutable reference to the idle inner state.
    pub async fn finish(&mut self) -> &mut T {
        std::future::poll_fn(|cx| {
            self.poll(cx);
            match self.state {
                RunnerState::Running { .. } => Poll::Pending,
                RunnerState::Idle(_) | RunnerState::Invalid => Poll::Ready(()),
            }
        })
        .await;
        self.expect_idle()
    }
}
