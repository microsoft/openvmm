// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Optional queue quiesce support.
//!
//! A frontend that saves queue state needs a point at which the endpoint holds
//! no guest buffers except completions that the frontend can collect. Endpoints
//! that provide this return `true` from
//! [`Endpoint::supports_queue_quiesce`](crate::Endpoint::supports_queue_quiesce),
//! and each of their queues returns a [`QueueQuiesce`] from
//! [`Queue::supports_quiesce`].
//!
//! A frontend quiesces a queue by moving it into a [`QuiescedQueue`], which has
//! no `rx_avail` method. A quiesced queue therefore never receives RX buffers.

use crate::BufferAccess;
use crate::Queue;
use crate::RxId;
use crate::TxError;
use crate::TxId;
use crate::TxSegment;
use anyhow::Context as _;
use async_trait::async_trait;
use inspect::InspectMut;
use std::task::Context;
use std::task::Poll;

/// Backend support for stopping a queue's host input at a completion boundary.
///
/// A [`QuiescedQueue`] owns a queue while it is quiesced, so the queue receives
/// no [`Queue::rx_avail`] calls. Quiesce stops input from the host, not TX from
/// the frontend: TX posted with [`Queue::tx_avail`] while the queue is
/// quiesced is still accepted and completed. Host packets that arrive in
/// response may be dropped.
#[async_trait]
pub trait QueueQuiesce: Send {
    /// Stops host input and finishes the work that the queue has accepted.
    ///
    /// On success, the queue has released every posted RX buffer that did not
    /// receive a packet. Every completion for RX buffers and TX posted before
    /// this call is available from [`Queue::rx_poll`] and [`Queue::tx_poll`]
    /// without further waiting. Apart from those completions, the queue holds
    /// no buffer IDs or guest-memory segments. Calling this again while
    /// quiesced finishes any TX posted since the previous call.
    ///
    /// If this fails or is cancelled, the queue keeps the RX buffers posted to
    /// it.
    async fn quiesce(
        &mut self,
        pool: &mut dyn BufferAccess,
        token: QuiesceToken,
    ) -> anyhow::Result<()>;

    /// Restarts host input. Does nothing if the queue is not quiesced.
    fn resume(&mut self) -> anyhow::Result<()>;
}

/// Proof that a [`QuiescedQueue`] is calling [`QueueQuiesce::quiesce`].
///
/// Only this module can create a token, so a frontend can quiesce a queue only
/// after giving up access to [`Queue::rx_avail`]. A queue that forwards quiesce
/// to another queue passes the token on.
pub struct QuiesceToken(());

/// A queue that the frontend has taken out of normal operation to quiesce it.
///
/// This type has no `rx_avail` method, so the frontend keeps any RX buffers that
/// become available until it resumes the queue.
///
/// To reach a point where the queue holds no guest buffers, the frontend calls
/// [`quiesce`](Self::quiesce), then calls [`rx_poll`](Self::rx_poll) and
/// [`tx_poll`](Self::tx_poll) until both return zero. If it posts TX after
/// that call, it repeats both steps.
pub struct QuiescedQueue {
    queue: Box<dyn Queue>,
}

impl QuiescedQueue {
    /// Takes `queue` out of normal operation.
    ///
    /// Returns `queue` unchanged if it does not support quiesce. Host input
    /// continues until [`quiesce`](Self::quiesce) succeeds.
    pub fn new(mut queue: Box<dyn Queue>) -> Result<Self, Box<dyn Queue>> {
        if queue.supports_quiesce().is_none() {
            return Err(queue);
        }
        Ok(Self { queue })
    }

    fn backend(&mut self) -> anyhow::Result<&mut dyn QueueQuiesce> {
        self.queue
            .supports_quiesce()
            .context("queue no longer supports quiesce")
    }

    /// Stops host input and finishes the work that the queue has accepted.
    ///
    /// See [`QueueQuiesce::quiesce`].
    pub async fn quiesce(&mut self, pool: &mut dyn BufferAccess) -> anyhow::Result<()> {
        self.backend()?.quiesce(pool, QuiesceToken(())).await
    }

    /// See [`Queue::poll_ready`].
    pub fn poll_ready(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) -> Poll<()> {
        self.queue.poll_ready(cx, pool)
    }

    /// See [`Queue::rx_poll`].
    pub fn rx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        self.queue.rx_poll(pool, packets)
    }

    /// See [`Queue::tx_avail`].
    pub fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        self.queue.tx_avail(pool, segments)
    }

    /// See [`Queue::tx_poll`].
    pub fn tx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        self.queue.tx_poll(pool, done)
    }

    /// Restarts host input and returns the queue to normal operation, for
    /// example when a save is rolled back.
    ///
    /// If a [`quiesce`](Self::quiesce) succeeded, the queue holds no RX
    /// buffers apart from completions that the frontend has not yet polled
    /// with [`rx_poll`](Self::rx_poll). The frontend posts again only buffers
    /// that the queue does not hold. Otherwise, the queue still holds the RX
    /// buffers posted before it was quiesced, and the frontend must not post
    /// them again.
    ///
    /// If the queue cannot resume, returns it, still quiesced, with the error.
    pub fn resume(mut self) -> Result<Box<dyn Queue>, (Self, anyhow::Error)> {
        match self.backend().and_then(|queue| queue.resume()) {
            Ok(()) => Ok(self.queue),
            Err(err) => Err((self, err)),
        }
    }
}

impl InspectMut for QuiescedQueue {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        self.queue.inspect_mut(req);
    }
}

impl std::fmt::Debug for QuiescedQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuiescedQueue").finish_non_exhaustive()
    }
}
