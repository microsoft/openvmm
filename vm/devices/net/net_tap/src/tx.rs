// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Transmit path of a TAP queue.
//!
//! Each `tx_avail` call writes the guest packets that it is given until the
//! TAP interface applies backpressure, because the frontends submit the rest
//! of a batch only when `poll_ready` reports that the queue can accept it.
//! The queue keeps the packet that meets backpressure, and with it the
//! ownership of its descriptors, until `poll_ready` writes it; the call then
//! completes asynchronously, and `tx_poll` returns the packets that it wrote
//! before that packet and then that packet.

use crate::TapQueue;
use crate::VirtioNetHdr;
use crate::build_vnet_hdr;
use crate::fixup_gso_pseudo_header;
use crate::fixup_ipv4_header_checksum;
use crate::fixup_ipv6_payload_length;
use anyhow::Context as _;
use futures::io::AsyncWrite;
use net_backend::BufferAccess;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxSegment;
use net_backend::linearize;
use net_backend::next_packet;
use std::collections::VecDeque;
use std::io;
use std::io::ErrorKind;
use std::io::Write;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use zerocopy::IntoBytes;

/// Transmit state of a [`TapQueue`].
#[derive(Default)]
pub(crate) struct TxState {
    pending: Option<PendingTx>,
    ready: VecDeque<TxId>,
    error: Option<io::Error>,
    retry_submission: bool,
}

/// A packet accepted from the guest and not yet written to the TAP interface.
struct PendingTx {
    id: TxId,
    header: VirtioNetHdr,
    packet: Vec<u8>,
}

fn check_write(written: usize, expected: usize) -> io::Result<()> {
    if written != expected {
        return Err(io::Error::new(
            ErrorKind::WriteZero,
            format!("partial TAP packet write: wrote {written} of {expected} bytes"),
        ));
    }
    Ok(())
}

impl TapQueue {
    /// Writes the pending packet, if any, and reports whether TX completions or a
    /// TX error are ready.
    pub(crate) fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.poll_pending_tx(cx);
        if !self.tx.ready.is_empty()
            || self.tx.error.is_some()
            || (self.tx.pending.is_none() && std::mem::take(&mut self.tx.retry_submission))
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn poll_pending_tx(&mut self, cx: &mut Context<'_>) {
        let Some(pending) = self.tx.pending.as_ref() else {
            return;
        };
        let Some(tap) = self.tap.as_mut() else {
            return;
        };
        let header = pending.header.as_bytes();
        let bufs = [io::IoSlice::new(header), io::IoSlice::new(&pending.packet)];
        if let Poll::Ready(result) = Pin::new(tap).poll_write_vectored(cx, &bufs) {
            let expected = header.len() + pending.packet.len();
            let pending = self.tx.pending.take().unwrap();
            // On an error, never replay a possibly partially written packet.
            match result.and_then(|n| check_write(n, expected)) {
                Ok(()) => self.tx.ready.push_back(pending.id),
                Err(error) => self.tx.error = Some(error),
            }
        }
    }

    /// Wait for the last accepted packet, even if earlier IDs are already ready.
    pub(super) async fn quiesce_tx(&mut self) -> anyhow::Result<usize> {
        std::future::poll_fn(|cx| {
            self.poll_pending_tx(cx);
            if self.tx.pending.is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        // If quiesce is rolled back, tx_poll still needs to surface this error.
        if let Some(error) = &self.tx.error {
            anyhow::bail!("failed to quiesce TAP transmit queue: {error}");
        }
        Ok(self.tx.ready.len())
    }

    /// Implements `tx_avail`: writes the packets of `segments` until the TAP
    /// interface applies backpressure.
    pub(crate) fn transmit(
        &mut self,
        pool: &mut dyn BufferAccess,
        segments: &mut &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        // This endpoint advertises in-order completion. A new synchronous
        // completion must not overtake IDs the frontend has yet to poll.
        if segments.is_empty() {
            return Ok((false, 0));
        }
        if self.tx.pending.is_some() || !self.tx.ready.is_empty() || self.tx.error.is_some() {
            // Some frontends retry before draining completions. Tell them
            // once when the queue can accept the rejected submission.
            self.tx.retry_submission = true;
            return Ok((false, 0));
        }
        self.tx.retry_submission = false;

        let submitted = *segments;
        let mut consumed = 0;
        let tap = self.tap.as_mut().context("TAP queue is unavailable")?;
        while !segments.is_empty() {
            let (metadata, packet_segments, _) = next_packet(segments);
            let segment_count = packet_segments.len();
            let id = metadata.id;
            let header = build_vnet_hdr(metadata);
            let mut packet = linearize(pool, segments)?;
            // TAP can't request an IPv4 header checksum, and NDIS guests
            // can leave IPv6 payload length zero on segmentation offloads.
            if metadata.flags.offload_ip_header_checksum() && metadata.flags.is_ipv4() {
                fixup_ipv4_header_checksum(&mut packet, metadata.l2_len as usize);
            }
            if (metadata.flags.offload_tcp_segmentation()
                || metadata.flags.offload_udp_segmentation())
                && metadata.flags.is_ipv6()
            {
                fixup_ipv6_payload_length(&mut packet, metadata.l2_len as usize);
            }
            // Convert the LSO length-less pseudo-header seed to the convention the
            // kernel's GSO path expects (pseudo-header with the full L4 length) so
            // segmentation produces correct per-segment checksums.
            if metadata.flags.offload_tcp_segmentation()
                || metadata.flags.offload_udp_segmentation()
            {
                fixup_gso_pseudo_header(&mut packet, metadata.l2_len as usize);
            }
            consumed += segment_count;
            let header_bytes = header.as_bytes();
            let bufs = [io::IoSlice::new(header_bytes), io::IoSlice::new(&packet)];
            match tap.write_vectored(&bufs) {
                Ok(n) => check_write(n, header_bytes.len() + packet.len())?,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    // This call now completes asynchronously. Return the
                    // already written IDs via `tx_poll` before the pending ID.
                    let mut earlier = &submitted[..consumed - segment_count];
                    while !earlier.is_empty() {
                        let (metadata, _, rest) = next_packet(earlier);
                        self.tx.ready.push_back(metadata.id);
                        earlier = rest;
                    }
                    self.tx.pending = Some(PendingTx { id, header, packet });
                    return Ok((false, consumed));
                }
                Err(error) => return Err(error).context("failed to write TAP packet"),
            }
        }
        Ok((true, consumed))
    }

    /// Implements `tx_poll`.
    pub(crate) fn poll_tx_done(&mut self, done: &mut [TxId]) -> Result<usize, TxError> {
        if self.tx.ready.is_empty()
            && let Some(error) = self.tx.error.take()
        {
            return Err(TxError::Fatal(error.into()));
        }
        let count = done.len().min(self.tx.ready.len());
        for (destination, id) in done.iter_mut().zip(self.tx.ready.drain(..count)) {
            *destination = id;
        }
        Ok(count)
    }
}
