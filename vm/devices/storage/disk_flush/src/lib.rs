// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Flushes a disk on request from outside the VM worker, for example before a
//! snapshot is taken of the disk's backing storage.

#![forbid(unsafe_code)]

pub mod resolver;

use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::UnmapBehavior;
use disk_backend::WeakDisk;
use futures::future::Either;
use inspect::Inspect;
use mesh::error::RemoteError;
use mesh::rpc::Rpc;
use scsi_buffers::RequestBuffers;
use std::pin::pin;

/// Flush requests for one disk.
pub type FlushRequests = mesh::Receiver<Rpc<(), Result<(), RemoteError>>>;

/// A disk whose flush requests are answered by a separate task for as long as
/// the disk is in use.
///
/// The task waits for requests from outside the VM, so its channel cannot tell
/// it that the VM dropped the disk. This wrapper does: dropping the disk drops
/// `_in_use`, which ends the task. Without that the task outlives the disk and
/// keeps the thread it runs on from exiting, so the VM worker cannot stop.
#[derive(Inspect)]
pub struct FlushableDisk {
    inner: Disk,
    #[inspect(skip)]
    _in_use: mesh::OneshotSender<()>,
}

impl FlushableDisk {
    /// Wraps `inner` and returns the task that answers `requests` for it.
    ///
    /// The task ends when the requester goes away or the returned disk is
    /// dropped.
    pub fn new(
        inner: Disk,
        requests: FlushRequests,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (_in_use, dropped) = mesh::oneshot();
        let task = serve_flush(inner.downgrade(), requests, dropped);
        (Self { inner, _in_use }, task)
    }
}

/// Answers flush requests for `disk` until the requester goes away or the
/// disk is dropped.
///
/// The task holds only a weak reference, so the disk closes as soon as the VM
/// drops it rather than when the task next wakes up.
async fn serve_flush(
    disk: WeakDisk,
    mut requests: FlushRequests,
    dropped: mesh::OneshotReceiver<()>,
) {
    let mut dropped = pin!(dropped);
    loop {
        let rpc = match futures::future::select(pin!(requests.recv()), dropped.as_mut()).await {
            Either::Left((Ok(rpc), _)) => rpc,
            Either::Left((Err(_), _)) | Either::Right(_) => break,
        };
        let Some(disk) = disk.upgrade() else {
            break;
        };
        rpc.handle_failable(async |()| disk.sync_cache().await)
            .await;
    }
}

impl DiskIo for FlushableDisk {
    fn disk_type(&self) -> &str {
        "flush"
    }

    fn sector_count(&self) -> u64 {
        self.inner.sector_count()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        self.inner.disk_id()
    }

    fn physical_sector_size(&self) -> u32 {
        self.inner.physical_sector_size()
    }

    fn is_fua_respected(&self) -> bool {
        self.inner.is_fua_respected()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> impl Future<Output = Result<(), DiskError>> + Send {
        self.inner.unmap(sector, count, block_level_only)
    }

    fn unmap_behavior(&self) -> UnmapBehavior {
        self.inner.unmap_behavior()
    }

    fn optimal_unmap_sectors(&self) -> u32 {
        self.inner.optimal_unmap_sectors()
    }

    fn pr(&self) -> Option<&dyn disk_backend::pr::PersistentReservation> {
        self.inner.pr()
    }

    fn eject(&self) -> impl Future<Output = Result<(), DiskError>> + Send {
        self.inner.eject()
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.inner.read_vectored(buffers, sector).await
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.inner.write_vectored(buffers, sector, fua).await
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.inner.sync_cache().await
    }

    async fn wait_resize(&self, sector_count: u64) -> u64 {
        self.inner.wait_resize(sector_count).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::rpc::RpcSend;
    use pal_async::DefaultDriver;
    use pal_async::DefaultPool;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use test_with_tracing::test;

    #[derive(Inspect)]
    struct CountingDisk(#[inspect(skip)] Arc<AtomicUsize>);

    impl DiskIo for CountingDisk {
        fn disk_type(&self) -> &str {
            "counting"
        }
        fn sector_count(&self) -> u64 {
            8
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn disk_id(&self) -> Option<[u8; 16]> {
            None
        }
        fn physical_sector_size(&self) -> u32 {
            512
        }
        fn is_fua_respected(&self) -> bool {
            true
        }
        fn is_read_only(&self) -> bool {
            false
        }
        async fn unmap(&self, _: u64, _: u64, _: bool) -> Result<(), DiskError> {
            Ok(())
        }
        fn unmap_behavior(&self) -> UnmapBehavior {
            UnmapBehavior::Ignored
        }
        async fn read_vectored(&self, _: &RequestBuffers<'_>, _: u64) -> Result<(), DiskError> {
            Ok(())
        }
        async fn write_vectored(
            &self,
            _: &RequestBuffers<'_>,
            _: u64,
            _: bool,
        ) -> Result<(), DiskError> {
            Ok(())
        }
        async fn sync_cache(&self) -> Result<(), DiskError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    type FlushSender = mesh::Sender<Rpc<(), Result<(), RemoteError>>>;

    fn flushable(
        flushes: &Arc<AtomicUsize>,
    ) -> (Disk, FlushSender, impl Future<Output = ()> + Send + 'static) {
        let inner = Disk::new(CountingDisk(flushes.clone())).unwrap();
        let (send, recv) = mesh::channel();
        let (disk, task) = FlushableDisk::new(inner, recv);
        (Disk::new(disk).unwrap(), send, task)
    }

    #[async_test]
    async fn flush_reaches_disk_until_it_is_dropped(driver: DefaultDriver) {
        let flushes = Arc::new(AtomicUsize::new(0));
        let (disk, send, task) = flushable(&flushes);
        driver.spawn("flush", task).detach();

        send.call_failable(|rpc| rpc, ()).await.unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);

        drop(disk);
        send.call_failable(|rpc| rpc, ()).await.unwrap_err();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_the_disk_lets_its_thread_exit() {
        // The VM worker joins the thread its devices run on, and a pool thread
        // runs until its last task ends. The requester still holds its end of
        // the channel then, so the task has to end with the disk.
        let flushes = Arc::new(AtomicUsize::new(0));
        let (thread, driver) = DefaultPool::spawn_on_thread("flush-test");
        let (disk, _send, task) = flushable(&flushes);
        driver.spawn("flush", task).detach();
        drop(driver);
        drop(disk);

        let (joined, exited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            thread.join().unwrap();
            joined.send(()).unwrap();
        });
        exited
            .recv_timeout(Duration::from_secs(10))
            .expect("the thread exits once the disk is dropped");
    }

    #[async_test]
    async fn wrapper_forwards_to_the_disk(driver: DefaultDriver) {
        let flushes = Arc::new(AtomicUsize::new(0));
        let (disk, _send, task) = flushable(&flushes);
        driver.spawn("flush", task).detach();

        assert_eq!(disk.sector_count(), 8);
        assert!(!disk.is_read_only());
        disk.sync_cache().await.unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }
}
