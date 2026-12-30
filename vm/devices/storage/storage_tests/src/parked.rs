// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A reusable test that a disk can be flushed while other requests are parked.
//!
//! A storage controller that is stopped keeps the requests it has issued but
//! does not poll them until it is started again. The disk is still flushed in
//! that state, so a request that is not being polled must not hold up a flush.

use disk_backend::Disk;
use futures::FutureExt;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use scsi_buffers::OwnedRequestBuffers;
use std::pin::pin;
use std::time::Duration;

/// Tests that [`Disk::sync_cache`] completes while reads and writes that have
/// been issued are no longer polled.
///
/// The disk must be writable and hold at least four sectors.
pub async fn test_flush_with_parked_requests(driver: &DefaultDriver, disk: &Disk) {
    let len = disk.sector_size() as usize;
    let mem = GuestMemory::allocate(len);
    let write_buffers = OwnedRequestBuffers::linear(0, len, false);
    let read_buffers = OwnedRequestBuffers::linear(0, len, true);
    let write_buffers = write_buffers.buffer(&mem);
    let read_buffers = read_buffers.buffer(&mem);

    // More than one request is needed to catch a lock that is handed over in
    // order: the second request then waits in line ahead of the flush.
    let mut writes: Vec<_> = (0..2)
        .map(|sector| Box::pin(disk.write_vectored(&write_buffers, sector, false)))
        .collect();
    let mut reads: Vec<_> = (2..4)
        .map(|sector| Box::pin(disk.read_vectored(&read_buffers, sector)))
        .collect();
    for request in &mut writes {
        let _ = request.as_mut().now_or_never();
    }
    for request in &mut reads {
        let _ = request.as_mut().now_or_never();
    }

    let mut timer = PolledTimer::new(driver);
    let mut flush = pin!(disk.sync_cache().fuse());
    futures::select! {
        r = flush => r.unwrap(),
        _ = timer.sleep(Duration::from_secs(10)).fuse() => {
            panic!("flush did not complete while other requests were parked")
        }
    }
}
