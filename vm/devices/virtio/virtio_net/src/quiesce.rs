// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Input quiesce of the virtio-net queue workers.
//!
//! Quiescing input stops the coordinator and the workers, and each worker
//! takes its endpoint queue out of normal operation into a [`QuiescedQueue`],
//! quiesces it, so that it stops admitting host RX and finishes the work that
//! it already accepted, and drains the resulting completions before the
//! workers restart. A worker posts no RX buffers to a quiesced queue: it keeps
//! the buffers that the guest makes available, while transmits continue. The
//! device latches the input gate, which a reset of the device keeps, and its
//! coordinator re-establishes the gate whenever it starts or restarts the
//! endpoint queues; resuming input releases it, returns the queues to normal
//! operation and posts them the RX buffers that they do not hold. Only devices
//! built with [`NicBuilder::save_restore`](crate::NicBuilder::save_restore),
//! whose endpoint queues support quiesce, support input quiesce.

use crate::Coordinator;
use crate::Device;
use crate::EndpointQueueState;
use crate::NetQueue;
use crate::Worker;
use crate::WorkerError;
use anyhow::Context as _;
use inspect::InspectMut;
use net_backend::BufferAccess;
use net_backend::RxId;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxSegment;
use net_backend::quiesce::QuiescedQueue;
use std::future::pending;
use std::task::Context;
use std::task::Poll;
use task_control::StopTask;

/// An endpoint queue that a worker took out of normal operation to gate its
/// host input.
///
/// The worker posts no RX buffers to the queue. It keeps the buffers that the
/// guest makes available and posts them when the queue resumes, together with
/// those that a quiesce released.
#[derive(InspectMut)]
pub(crate) struct QuiescedEndpointQueue {
    #[inspect(mut)]
    queue: QuiescedQueue,
    /// Whether the queue may still hold RX buffers that the worker posted
    /// before it took the queue out of normal operation, which it does until a
    /// quiesce succeeds.
    holds_rx: bool,
    /// The RX buffers that the guest made available while `holds_rx` was set.
    #[inspect(with = "Vec::len")]
    kept_rx: Vec<RxId>,
}

impl Device {
    /// Implements `quiesce_input`.
    pub(crate) async fn quiesce_endpoint_input(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.adapter.save_restore.is_some(),
            "virtio-net input quiesce is unavailable without saved-state configuration"
        );
        self.lifecycle.input_quiesced = true;
        self.quiesce_active_workers(true).await
    }

    /// Implements `resume_input`.
    pub(crate) async fn resume_endpoint_input(&mut self) -> anyhow::Result<()> {
        self.resume_quiesced_input().await?;
        self.lifecycle.input_quiesced = false;
        Ok(())
    }

    /// Quiesces and drains the endpoint queues of the workers, and restarts
    /// the workers if `restart` is set.
    ///
    /// If a queue fails to quiesce, leaves the coordinator and the workers
    /// stopped.
    pub(crate) async fn quiesce_active_workers(&mut self, restart: bool) -> anyhow::Result<()> {
        if !self.coordinator.is_running() && self.coordinator.state().is_none() {
            return Ok(());
        }
        let restart = restart && self.lifecycle.running;
        self.coordinator.stop().await;
        {
            let coordinator = self
                .coordinator
                .state_mut()
                .context("virtio-net coordinator state is unavailable")?;
            coordinator.input_quiesced = self.lifecycle.input_quiesced;
            for worker in &mut coordinator.workers {
                worker.stop().await;
            }
            for worker in &mut coordinator.workers {
                let (queue, state) = worker.get_mut();
                let state =
                    state.context("virtio-net worker state is unavailable during quiesce")?;
                state
                    .quiesce_endpoint(queue)
                    .await
                    .map_err(anyhow::Error::new)?;
            }
            if restart {
                for worker in &mut coordinator.workers {
                    worker.start();
                }
            }
        }
        if restart {
            self.coordinator.start();
        }
        Ok(())
    }

    /// Returns the endpoint queues to normal operation and restarts the
    /// workers and the coordinator.
    async fn resume_quiesced_input(&mut self) -> anyhow::Result<()> {
        if !self.coordinator.is_running() && self.coordinator.state().is_none() {
            return Ok(());
        }
        let running = self.lifecycle.running;
        self.coordinator.stop().await;
        {
            let coordinator = self
                .coordinator
                .state_mut()
                .context("virtio-net coordinator state is unavailable")?;
            coordinator.input_quiesced = false;
            for worker in &mut coordinator.workers {
                worker.stop().await;
            }
            for worker in &mut coordinator.workers {
                let (queue, state) = worker.get_mut();
                let state = state.context("virtio-net worker state is unavailable")?;
                state.resume_endpoint(queue)?;
                if running {
                    worker.start();
                }
            }
        }
        if running {
            self.coordinator.start();
        }
        Ok(())
    }
}

impl Coordinator {
    /// Re-establishes a latched input gate after the endpoint queues restart.
    ///
    /// If the gate cannot be established, waits until the coordinator is
    /// stopped instead of starting the workers.
    pub(crate) async fn establish_input_gate(
        &mut self,
        stop: &mut StopTask<'_>,
    ) -> Result<(), task_control::Cancelled> {
        if self.input_quiesced
            && let Err(err) = stop.until_stopped(self.quiesce_workers()).await?
        {
            // A guest that resets the device while its input is gated restarts
            // the queues, so rate-limit this.
            tracelimit::error_ratelimited!(
                error = err.as_ref() as &dyn std::error::Error,
                "failed to establish virtio-net input gate"
            );
            stop.until_stopped(pending::<()>()).await?;
        }
        Ok(())
    }

    async fn quiesce_workers(&mut self) -> anyhow::Result<()> {
        for worker in &mut self.workers {
            let (queue, state) = worker.get_mut();
            let state = state.context("virtio-net worker state is unavailable")?;
            state
                .quiesce_endpoint(queue)
                .await
                .map_err(anyhow::Error::new)?;
        }
        Ok(())
    }
}

impl NetQueue {
    /// Takes the endpoint queue out of normal operation, unless it already is.
    ///
    /// Fails, keeping the queue in normal operation, if the queue does not
    /// support quiesce.
    fn take_out_of_operation(&mut self) -> anyhow::Result<()> {
        self.state = match self.state.take() {
            Some(EndpointQueueState::Active(queue)) => match QuiescedQueue::new(queue) {
                Ok(queue) => Some(EndpointQueueState::Quiesced(QuiescedEndpointQueue {
                    queue,
                    holds_rx: true,
                    kept_rx: Vec::new(),
                })),
                Err(queue) => {
                    self.state = Some(EndpointQueueState::Active(queue));
                    anyhow::bail!("network endpoint queue does not support quiesce");
                }
            },
            state => state,
        };
        Ok(())
    }
}

impl EndpointQueueState {
    /// Takes a new queue out of normal operation before it gets any RX buffer.
    ///
    /// Returns the queue if it does not support quiesce.
    pub(crate) fn gated(
        queue: Box<dyn net_backend::Queue>,
    ) -> Result<Self, Box<dyn net_backend::Queue>> {
        QuiescedQueue::new(queue).map(|queue| {
            Self::Quiesced(QuiescedEndpointQueue {
                queue,
                holds_rx: false,
                kept_rx: Vec::new(),
            })
        })
    }

    /// See [`net_backend::Queue::poll_ready`].
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        pool: &mut dyn BufferAccess,
    ) -> Poll<()> {
        match self {
            Self::Active(queue) => queue.poll_ready(cx, pool),
            Self::Quiesced(quiesced) => quiesced.queue.poll_ready(cx, pool),
        }
    }

    /// Posts RX buffers that the guest made available to a queue in normal
    /// operation. A quiesced queue gets none: the worker keeps them until the
    /// queue resumes.
    pub(crate) fn post_rx(&mut self, pool: &mut dyn BufferAccess, ids: &[RxId]) {
        match self {
            Self::Active(queue) => queue.rx_avail(pool, ids),
            // Once a quiesce has released the queue's RX buffers, resuming the
            // queue posts every buffer that the worker holds.
            Self::Quiesced(quiesced) => {
                if quiesced.holds_rx {
                    quiesced.kept_rx.extend_from_slice(ids);
                }
            }
        }
    }

    /// See [`net_backend::Queue::rx_poll`].
    pub(crate) fn rx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        match self {
            Self::Active(queue) => queue.rx_poll(pool, packets),
            Self::Quiesced(quiesced) => quiesced.queue.rx_poll(pool, packets),
        }
    }

    /// See [`net_backend::Queue::tx_avail`].
    pub(crate) fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        match self {
            Self::Active(queue) => queue.tx_avail(pool, segments),
            Self::Quiesced(quiesced) => quiesced.queue.tx_avail(pool, segments),
        }
    }

    /// See [`net_backend::Queue::tx_poll`].
    pub(crate) fn tx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        match self {
            Self::Active(queue) => queue.tx_poll(pool, done),
            Self::Quiesced(quiesced) => quiesced.queue.tx_poll(pool, done),
        }
    }

    /// Stops the host input of a queue taken out of normal operation and
    /// finishes the work that the queue accepted. See
    /// [`QuiescedQueue::quiesce`].
    async fn quiesce(&mut self, pool: &mut dyn BufferAccess) -> anyhow::Result<()> {
        let Self::Quiesced(quiesced) = self else {
            anyhow::bail!("network endpoint queue is in normal operation");
        };
        quiesced.queue.quiesce(pool).await?;
        // The queue holds no RX buffers apart from completions, which the
        // worker polls before it resumes the queue.
        quiesced.holds_rx = false;
        quiesced.kept_rx.clear();
        Ok(())
    }
}

impl Worker {
    /// Gates the host input of the worker's endpoint queue and drains the
    /// queue, so that it holds no guest buffers.
    ///
    /// Takes the queue out of normal operation. Then, until the worker has no
    /// TX left for the queue, posts it the TX segments that it has not
    /// accepted yet, quiesces it, and polls its RX and TX completions until
    /// both polls return none. Fails, keeping the queue in normal operation,
    /// if the queue does not support quiesce.
    async fn quiesce_endpoint(&mut self, queue: &mut NetQueue) -> Result<(), WorkerError> {
        queue
            .take_out_of_operation()
            .map_err(WorkerError::Endpoint)?;
        let Some(queue_state) = queue.state.as_mut() else {
            return Ok(());
        };
        for _ in 0..=usize::from(self.virtio_state.tx_queue_size) {
            while self.transmit_pending_segments(queue_state)? {}
            queue_state
                .quiesce(&mut self.active_state.pending_rx_packets)
                .await
                .map_err(WorkerError::Endpoint)?;
            while self.process_endpoint_rx(queue_state)? | self.process_endpoint_tx(queue_state)? {}

            if self.active_state.data.tx_segments.is_empty()
                && self
                    .active_state
                    .pending_tx_packets
                    .iter()
                    .all(Option::is_none)
            {
                return Ok(());
            }
        }
        Err(WorkerError::Endpoint(anyhow::anyhow!(
            "network endpoint did not drain within the queue-size bound"
        )))
    }

    /// Returns the worker's endpoint queue to normal operation and posts it
    /// the RX buffers that it does not hold: every buffer that the worker
    /// holds if a quiesce released the queue's buffers, or else the buffers
    /// that the worker kept while the queue was out of normal operation.
    ///
    /// If the queue cannot resume, keeps it out of normal operation.
    pub(super) fn resume_endpoint(&mut self, queue: &mut NetQueue) -> anyhow::Result<()> {
        if let Some(queue_state @ EndpointQueueState::Quiesced(_)) = &mut queue.state {
            // Poll the RX completions that the queue still holds, so that it
            // holds none of the buffers that are posted again.
            while self
                .process_endpoint_rx(queue_state)
                .map_err(anyhow::Error::new)?
            {}
        }
        let quiesced = match queue.state.take() {
            Some(EndpointQueueState::Quiesced(quiesced)) => quiesced,
            state => {
                queue.state = state;
                return Ok(());
            }
        };
        let mut active = match quiesced.queue.resume() {
            Ok(active) => active,
            Err((queued, err)) => {
                queue.state = Some(EndpointQueueState::Quiesced(QuiescedEndpointQueue {
                    queue: queued,
                    ..quiesced
                }));
                return Err(err);
            }
        };
        let pool = &mut self.active_state.pending_rx_packets;
        if quiesced.holds_rx {
            active.rx_avail(pool, &quiesced.kept_rx);
        } else {
            let count = pool.fill_ready(&mut self.active_state.data.rx_ready);
            active.rx_avail(pool, &self.active_state.data.rx_ready[..count]);
        }
        queue.state = Some(EndpointQueueState::Active(active));
        Ok(())
    }
}
