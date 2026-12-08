// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Optional queue quiesce support.
//!
//! A frontend that saves queue state needs a point at which the endpoint holds
//! no guest buffers except completions that the frontend can collect. Endpoints
//! that provide this return `true` from
//! [`Endpoint::supports_queue_quiesce`](crate::Endpoint::supports_queue_quiesce),
//! and each of their queues returns a [`QueueQuiesce`] from
//! [`Queue::supports_quiesce`](crate::Queue::supports_quiesce).

use crate::BufferAccess;
use async_trait::async_trait;

/// Stops a queue's host input at a completion boundary, and restarts it.
///
/// Quiesce stops input from the host, not TX from the frontend:
///
/// * RX buffers posted with [`Queue::rx_avail`](crate::Queue::rx_avail) while
///   the queue is quiesced are ignored and stay owned by the frontend.
/// * TX posted with [`Queue::tx_avail`](crate::Queue::tx_avail) while the
///   queue is quiesced is still accepted and completed. Host packets that
///   arrive in response may be dropped.
///
/// To reach a point where the queue holds no guest buffers, the frontend calls
/// [`quiesce`](Self::quiesce), then calls
/// [`Queue::rx_poll`](crate::Queue::rx_poll) and
/// [`Queue::tx_poll`](crate::Queue::tx_poll) until both return zero. If it
/// posts TX after that call, it repeats both steps.
#[async_trait]
pub trait QueueQuiesce: Send {
    /// Stops host input and finishes the work that the queue has accepted.
    ///
    /// On success, the queue has released every posted RX buffer that did not
    /// receive a packet. Every completion for RX buffers and TX posted before
    /// this call is available from [`Queue::rx_poll`](crate::Queue::rx_poll)
    /// and [`Queue::tx_poll`](crate::Queue::tx_poll) without further waiting.
    /// Apart from those completions, the queue holds no buffer IDs or
    /// guest-memory segments. Calling this again while quiesced finishes any TX
    /// posted since the previous call.
    ///
    /// If this fails or is cancelled, the queue keeps the RX buffers posted to
    /// it, and the frontend must not post them again.
    async fn quiesce(&mut self, pool: &mut dyn BufferAccess) -> anyhow::Result<()>;

    /// Restarts host input, for example when a save is rolled back.
    ///
    /// After a successful [`quiesce`](Self::quiesce), the frontend posts again
    /// the RX buffers that it wants the queue to use. After a failed or
    /// cancelled quiesce, the queue still holds its RX buffers, and the
    /// frontend must not post them again. Does nothing if the queue is not
    /// quiesced.
    fn resume(&mut self) -> anyhow::Result<()>;
}
