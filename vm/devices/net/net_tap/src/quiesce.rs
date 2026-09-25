// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Quiesce of a TAP queue.
//!
//! A quiesced queue stops reading from the TAP interface and finishes writing
//! its pending packet. Once that packet is written, the queue releases its
//! free RX buffers, and the frontend collects the completions that it still
//! holds. A failed or cancelled quiesce keeps the free RX buffers.

use crate::TapQueue;
use anyhow::Context as _;
use async_trait::async_trait;
use net_backend::BufferAccess;
use net_backend::quiesce::QueueQuiesce;
use net_backend::quiesce::QuiesceToken;
use std::task::Poll;

#[async_trait]
impl QueueQuiesce for TapQueue {
    async fn quiesce(
        &mut self,
        _pool: &mut dyn BufferAccess,
        _token: QuiesceToken,
    ) -> anyhow::Result<()> {
        self.input_quiesced = true;
        std::future::poll_fn(|cx| {
            self.poll_pending_tx(cx);
            if self.tx.pending.is_none() || self.tx.error.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        if let Some(error) = self.tx.error.take() {
            return Err(error).context("failed to quiesce TAP transmit queue");
        }
        self.inner.rx_free.clear();
        Ok(())
    }

    fn resume(&mut self) -> anyhow::Result<()> {
        self.input_quiesced = false;
        Ok(())
    }
}
