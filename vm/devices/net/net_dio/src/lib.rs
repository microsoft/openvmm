// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! An endpoint built on the vmswitch DirectIO interface.

#![cfg(windows)]
#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub mod resolver;

use anyhow::Context as _;
use async_trait::async_trait;
use inspect::InspectMut;
use net_backend::BufferAccess;
use net_backend::Endpoint;
use net_backend::Queue;
use net_backend::QueueConfig;
use net_backend::RssConfig;
use net_backend::RxId;
use net_backend::RxMetadata;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxSegment;
use net_backend::next_packet;
use pal_async::driver::Driver;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use vmswitch::dio;

/// An endpoint that uses vmswitch's DirectIO interface to plug in to a
/// switch.
pub struct DioEndpoint {
    nic: Arc<Mutex<Option<dio::DioNic>>>,
}

impl DioEndpoint {
    pub fn new(nic: dio::DioNic) -> Self {
        Self {
            nic: Arc::new(Mutex::new(Some(nic))),
        }
    }
}

impl InspectMut for DioEndpoint {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {
        // TODO
    }
}

#[async_trait]
impl Endpoint for DioEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "dio"
    }

    async fn get_queues(
        &mut self,
        mut config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn Queue>>,
    ) -> anyhow::Result<()> {
        assert_eq!(config.len(), 1);
        let config = config.drain(..).next().unwrap();
        queues.push(Box::new(DioQueue::new(&config.driver, self.nic.clone())));
        Ok(())
    }

    // Dropping the queue cancels and waits for outstanding DirectIO operations.
    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        // RX buffers are filled and TX packets are completed in the order they
        // were made available (see `DioQueue`: `free` is drained FIFO, and
        // `tx_avail` completes synchronously in order).
        true
    }
}

/// A DirectIO queue.
pub struct DioQueue {
    slot: Arc<Mutex<Option<dio::DioNic>>>,
    nic: Option<dio::DioQueue>,
    free: VecDeque<RxId>,
}

impl InspectMut for DioQueue {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {
        // TODO
    }
}

impl Drop for DioQueue {
    fn drop(&mut self) {
        // Return the NIC to the endpoint.
        *self.slot.lock() = self.nic.take().map(|x| x.into_inner())
    }
}

impl DioQueue {
    fn new(driver: &(impl ?Sized + Driver), slot: Arc<Mutex<Option<dio::DioNic>>>) -> Self {
        let nic = slot.lock().take();
        Self {
            slot,
            nic: nic.map(|nic| dio::DioQueue::new(driver, nic)),
            free: VecDeque::new(),
        }
    }
}

/// Writes `frame` to the buffer at the front of `free` and returns the buffer's
/// ID.
///
/// If the frame does not fit, drops it and returns `None`, leaving the buffer in
/// place for a later frame.
fn receive_frame(
    free: &mut VecDeque<RxId>,
    pool: &mut dyn BufferAccess,
    frame: &[u8],
) -> Option<RxId> {
    let &id = free.front()?;
    if frame.len() > pool.capacity(id) as usize {
        return None;
    }
    pool.write_packet(
        id,
        &RxMetadata {
            offset: 0,
            len: frame.len(),
            ..Default::default()
        },
        frame,
    );
    free.pop_front()
}

impl Queue for DioQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, _pool: &mut dyn BufferAccess) -> Poll<()> {
        // TX completes synchronously. Without RX buffers, readable input cannot
        // make progress and would leave a TX-only queue continuously ready.
        if !self.free.is_empty()
            && let Some(nic) = &mut self.nic
        {
            nic.poll_read_ready(cx)
        } else {
            Poll::Pending
        }
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.free.extend(done);
    }

    fn rx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let mut n_packets = 0;
        if let Some(nic) = &mut self.nic {
            // Transmit incoming packets to the guest until there are no more
            // available. Dropped frames count towards the limit so that they
            // cannot keep this loop running.
            for _ in 0..packets.len() {
                if self.free.is_empty() {
                    break;
                }
                match nic.read_with(|frame| receive_frame(&mut self.free, pool, frame)) {
                    Ok(Some(id)) => {
                        packets[n_packets] = id;
                        n_packets += 1;
                    }
                    Ok(None) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => {
                        // The DIO endpoint is in a bad state.
                        //
                        // Disconnect the NIC, but do not fail the operation
                        // since that would indicate a guest error.
                        tracing::error!(error = &e as &dyn std::error::Error, "dio error");
                        self.nic = None;
                        break;
                    }
                }
            }
        }
        Ok(n_packets)
    }

    fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        mut segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        let n = segments.len();
        if let Some(nic) = &mut self.nic {
            let mem = pool.guest_memory();
            while !segments.is_empty() {
                let (metadata, this, rest) = next_packet(segments);
                segments = rest;
                nic.write_with(metadata.len as usize, |mut buf| -> anyhow::Result<_> {
                    for segment in this {
                        let (this, rest) = buf.split_at_mut(segment.len as usize);
                        mem.read_at(segment.gpa, this)
                            .context("failed to write guest memory")?;
                        buf = rest;
                    }
                    Ok(())
                })
                .unwrap_or(Ok(()))?;
            }
        }
        Ok((true, n))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        _done: &mut [TxId],
    ) -> Result<usize, TxError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::GuestMemory;
    use net_backend::tests::Bufs;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;

    #[async_test]
    async fn disconnected_queue_can_stop_and_restart(driver: DefaultDriver) {
        // Model the disconnected NIC state left by a receive error.
        let mut endpoint = DioEndpoint {
            nic: Arc::new(Mutex::new(None)),
        };
        for _ in 0..2 {
            let mut queues = Vec::new();
            endpoint
                .get_queues(
                    vec![QueueConfig {
                        driver: Box::new(driver.clone()),
                        enabled_rx_offloads: Default::default(),
                    }],
                    None,
                    &mut queues,
                )
                .await
                .unwrap();
            drop(queues);
            endpoint.stop().await;
        }
    }

    #[test]
    fn oversized_frame_is_dropped_and_buffer_reused() {
        let mem = GuestMemory::allocate(0x10000);
        let mut pool = Bufs::new(mem.clone());
        let (small, next) = (RxId(1), RxId(2));
        pool.set_capacity(small, 64);
        let mut free = VecDeque::from([small, next]);

        // One byte too long: nothing is written, even though `next` has room.
        assert!(receive_frame(&mut free, &mut pool, &[0xaa; 65]).is_none());
        assert_eq!(free.len(), 2);
        assert!(pool.rx_metadata(small).is_none());
        assert!(pool.rx_metadata(next).is_none());
        let mut data = [0; 65];
        mem.read_at(small.0 as u64 * 2048, &mut data).unwrap();
        assert_eq!(data, [0; 65]);

        // A frame that exactly fills the buffer lands in the one kept above.
        let id = receive_frame(&mut free, &mut pool, &[0xbb; 64]).unwrap();
        assert_eq!(id.0, small.0);
        assert_eq!(pool.rx_metadata(small).unwrap().len, 64);
        mem.read_at(small.0 as u64 * 2048, &mut data).unwrap();
        assert_eq!(data[..64], [0xbb; 64]);
        assert_eq!(data[64], 0);

        // The next frame moves on to the next buffer.
        let id = receive_frame(&mut free, &mut pool, &[0xcc; 60]).unwrap();
        assert_eq!(id.0, next.0);
        assert_eq!(pool.rx_metadata(next).unwrap().len, 60);
        assert!(free.is_empty());
    }
}
