// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::Tap;
use crate::TapQueue;
use crate::VirtioNetHdr;
use guestmem::GuestMemory;
use net_backend::Queue;
use net_backend::RxId;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxMetadata;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use net_backend::tests::Bufs;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::pipe::PolledPipe;
use parking_lot::Mutex;
use std::fs::File;
use std::future::poll_fn;
use std::io;
use std::io::Read;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use test_with_tracing::test;

// Writes of PIPE_BUF bytes are atomic, like a TAP frame, and the reader
// controls exactly when space becomes available.
const FRAME: usize = libc::PIPE_BUF;
const HEADER: usize = size_of::<VirtioNetHdr>();

fn full_pipe(driver: &DefaultDriver) -> (TapQueue, PolledPipe, usize) {
    let (read, write) = io::pipe().unwrap();
    let tap = Tap {
        tap: File::from(OwnedFd::from(write)),
    };
    let mut queue = TapQueue::new(
        driver,
        Arc::new(Mutex::new(Some(tap))),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let writer = queue.tap.as_mut().unwrap();
    let mut frames = 0;
    loop {
        match writer.write(&[0; FRAME]) {
            Ok(FRAME) => frames += 1,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            other => panic!("unexpected pipe write: {other:?}"),
        }
    }
    assert!(frames > 0);
    (queue, PolledPipe::new(driver, read).unwrap(), frames)
}

fn packet(id: u32, len: u32) -> [TxSegment; 2] {
    [
        TxSegment {
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(id),
                len,
                segment_count: 2,
                ..Default::default()
            }),
            gpa: 0,
            len: 1,
        },
        TxSegment {
            ty: TxSegmentType::Tail,
            gpa: 1,
            len: len - 1,
        },
    ]
}

#[test]
fn blocked_batch_retains_packet_and_completes_each_id_in_order() {
    DefaultPool::run_with(async |driver| {
        let (mut queue, reader, frames) = full_pipe(&driver);
        let mut data = vec![0; frames * FRAME];
        reader.get().read_exact(&mut data).unwrap();
        let batch: Vec<_> = (0..frames as u32 + 2)
            .flat_map(|id| packet(id, (FRAME - HEADER) as u32))
            .collect();
        let mem = GuestMemory::allocate(FRAME);
        let mut pool = Bufs::new(mem.clone());
        mem.write_at(0, &[42]).unwrap();
        let (sync, consumed) = queue.tx_avail(&mut pool, &batch).unwrap();
        assert!(!sync);
        assert_eq!(consumed, 2 * (frames + 1));
        let rest = &batch[consumed..];
        assert_eq!(queue.tx_avail(&mut pool, rest).unwrap(), (false, 0));

        // Change the guest's bytes before the blocked write is retried.
        mem.write_at(0, &[99]).unwrap();
        reader.get().read_exact(&mut data).unwrap();
        let mut done = [TxId(u32::MAX)];
        for id in 0..=frames as u32 {
            poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
            assert_eq!(queue.tx_avail(&mut pool, rest).unwrap(), (false, 0));
            assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 1);
            assert_eq!(done[0].0, id);
        }
        let mut frame = [0; FRAME];
        reader.get().read_exact(&mut frame).unwrap();
        assert_eq!(frame[HEADER], 42);
        // Virtio-net retries before draining IDs, then waits for queue
        // readiness before submitting again. No unrelated traffic is needed.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
        assert!(queue.poll_ready(&mut cx, &mut pool).is_pending());
        assert_eq!(queue.tx_avail(&mut pool, rest).unwrap(), (true, 2));
        reader.get().read_exact(&mut frame).unwrap();
        assert_eq!(frame[HEADER], 99);
        assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
        assert_eq!(
            reader.get().read(&mut frame).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn partial_deferred_write_is_fatal_and_not_replayed() {
    DefaultPool::run_with(async |driver| {
        let (mut queue, reader, frames) = full_pipe(&driver);
        let capacity = frames * FRAME;
        let mut pool = Bufs::new(GuestMemory::allocate(capacity));
        // The payload alone fills the pipe, leaving no room for the header.
        let segments = packet(7, capacity as u32);
        assert_eq!(queue.tx_avail(&mut pool, &segments).unwrap(), (false, 2));
        let mut buf = vec![0; capacity];
        reader.get().read_exact(&mut buf).unwrap();
        poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
        assert!(reader.get().read(&mut buf).unwrap() > 0);
        // Poll again while the fatal error is outstanding and the fd writable.
        poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
        let Err(TxError::Fatal(err)) = queue.tx_poll(&mut pool, &mut [TxId(0)]) else {
            panic!("a partial packet must not be completed");
        };
        assert!(err.to_string().contains("partial TAP packet write"));
        assert_eq!(
            reader.get().read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn failed_deferred_write_does_not_complete_the_packet() {
    DefaultPool::run_with(async |driver| {
        let (mut queue, reader, _) = full_pipe(&driver);
        let mut pool = Bufs::new(GuestMemory::allocate(FRAME));
        let segments = packet(7, (FRAME - HEADER) as u32);
        assert_eq!(queue.tx_avail(&mut pool, &segments).unwrap(), (false, 2));
        drop(reader);
        poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
        let mut done = [TxId(u32::MAX)];
        let Err(TxError::Fatal(err)) = queue.tx_poll(&mut pool, &mut done) else {
            panic!("a write error must not complete the packet");
        };
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    });
}

#[test]
fn quiesce_waits_for_the_blocked_packet_before_reporting_tx_ids() {
    DefaultPool::run_with(async |driver| {
        let (mut queue, reader, frames) = full_pipe(&driver);
        let mut pool = Bufs::new(GuestMemory::allocate(FRAME));
        let mut data = vec![0; frames * FRAME];
        reader.get().read_exact(&mut data).unwrap();
        let batch: Vec<_> = (0..=frames as u32)
            .flat_map(|id| packet(id, (FRAME - HEADER) as u32))
            .collect();
        assert_eq!(
            queue.tx_avail(&mut pool, &batch).unwrap(),
            (false, batch.len())
        );

        // All but the last ID are ready, but the last write still needs space.
        queue.rx_avail(&mut pool, &[RxId(3)]);
        let mut quiesce = queue.quiesce(&mut pool);
        assert!(futures::poll!(&mut quiesce).is_pending());
        drop(quiesce);
        assert_eq!(queue.inner.rx_free.front().map(|id| id.0), Some(3));
        reader.get().read_exact(&mut data).unwrap();
        let result = queue.quiesce(&mut pool).await.unwrap();
        assert_eq!(result.tx_ready, frames + 1);
        let mut done = vec![TxId(u32::MAX); frames + 1];
        assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), frames + 1);
        assert!(done.iter().map(|id| id.0).eq(0..=frames as u32));
        assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    });
}

#[test]
fn failed_quiesce_preserves_the_tx_error_for_rollback() {
    DefaultPool::run_with(async |driver| {
        let (mut queue, reader, _) = full_pipe(&driver);
        let mut pool = Bufs::new(GuestMemory::allocate(FRAME));
        let segments = packet(7, (FRAME - HEADER) as u32);
        queue.rx_avail(&mut pool, &[RxId(4)]);
        assert_eq!(queue.tx_avail(&mut pool, &segments).unwrap(), (false, 2));
        drop(reader);
        assert!(queue.quiesce(&mut pool).await.is_err());
        assert_eq!(queue.inner.rx_free.front().map(|id| id.0), Some(4));
        queue.resume().unwrap();
        let Err(TxError::Fatal(err)) = queue.tx_poll(&mut pool, &mut [TxId(0)]) else {
            panic!("rollback lost the pending transmit error");
        };
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
    });
}
