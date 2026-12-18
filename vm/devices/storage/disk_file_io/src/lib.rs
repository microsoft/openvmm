// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared Linux file I/O primitives for disk backends.

#![cfg(target_os = "linux")]
// UNSAFETY: Submits io_uring operations with caller-owned buffers.
#![expect(unsafe_code)]

use io_uring::opcode;
use io_uring::types;
use pal_async::driver::Driver;
use scsi_buffers::IoBuffer;
use scsi_buffers::RequestBuffers;
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Submission queue capacity for raw and VHDX.
pub const DEFAULT_RING_ENTRIES: u32 = 256;

const MAX_READ_IOVECS: usize = libc::UIO_MAXIOV as usize;

/// Requests capacity for the current executor's ring, keeping an existing ring.
pub fn configure_ring(driver: &dyn Driver) -> io::Result<()> {
    match driver.io_uring_set_entries(DEFAULT_RING_ENTRIES) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

/// Caches ring configuration per disk and executor thread.
#[derive(Debug)]
pub struct RingPolicy(u64);

thread_local! {
    static CONFIGURED: Cell<u64> = const { Cell::new(0) };
}

impl RingPolicy {
    /// Creates a disk-specific policy.
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        assert_ne!(id, 0, "disk ring policy IDs exhausted");
        Self(id)
    }

    /// Configures the current executor once for this disk.
    pub fn configure(&self, driver: &dyn Driver) -> io::Result<()> {
        CONFIGURED.with(|configured| {
            if configured.get() == self.0 {
                return Ok(());
            }
            configure_ring(driver)?;
            configured.set(self.0);
            Ok(())
        })
    }
}

impl Default for RingPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Direct guest read errors.
#[derive(Debug, thiserror::Error)]
pub enum GuestReadError {
    /// Guest memory could not be locked.
    #[error("failed to lock guest read buffers")]
    Access(#[from] guestmem::AccessError),
    /// File I/O failed.
    #[error("failed to read disk file")]
    Io(#[from] io::Error),
}

/// Reads exactly into lockable guest buffers.
pub async fn read_guest_exact(
    driver: &dyn Driver,
    file: Arc<File>,
    buffers: &RequestBuffers<'_>,
    offset: u64,
) -> Result<(), GuestReadError> {
    let length = buffers.len();
    validate_offset(offset, length)?;
    let guest_memory = buffers.guest_memory().clone();
    let mut completed = 0;
    while completed < length {
        let remaining = buffers.subrange(completed, length - completed);
        // Bound the guest pages before locking: one vector per page is the worst case.
        let first_page = guestmem::PAGE_SIZE - remaining.range().offset();
        let chunk_len = remaining
            .len()
            .min(first_page + (MAX_READ_IOVECS - 1) * guestmem::PAGE_SIZE);
        let chunk = remaining.subrange(0, chunk_len);
        let locked = chunk.lock_with_capacity::<16>(true)?;
        let io_vecs = locked.io_vecs();
        let entry = if io_vecs.len() == 1 {
            opcode::Read::new(
                types::Fd(file.as_raw_fd()),
                io_vecs[0].as_ptr().cast_mut().cast(),
                io_vecs[0].len().min(i32::MAX as usize) as u32,
            )
            .offset(offset + completed as u64)
            .build()
        } else {
            if !driver.io_uring_probe(opcode::Readv::CODE) {
                return Err(io::Error::from(io::ErrorKind::Unsupported).into());
            }
            opcode::Readv::new(
                types::Fd(file.as_raw_fd()),
                io_vecs.as_ptr().cast(),
                io_vecs.len() as u32,
            )
            .offset(offset + completed as u64)
            .build()
        };
        // SAFETY: The file, guest owner, locked buffers and iovecs stay alive across await.
        match unsafe { driver.io_uring_submit(entry) }.await {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read").into()),
            Ok(count) => completed += count as usize,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    drop(guest_memory);
    Ok(())
}

/// Vectored write durability.
#[derive(Clone, Copy)]
pub enum WriteSync {
    /// No synchronization.
    None,
    /// Synchronize data.
    Data,
}

/// Reads exactly into an owned buffer, retrying interruptions and short reads.
pub async fn read_owned_exact(
    driver: &dyn Driver,
    file: Arc<File>,
    mut buffer: Vec<u8>,
    offset: u64,
) -> io::Result<Vec<u8>> {
    validate_offset(offset, buffer.len())?;

    let mut completed = 0;
    while completed < buffer.len() {
        let length = (buffer.len() - completed).min(i32::MAX as usize);
        let entry = opcode::Read::new(
            types::Fd(file.as_raw_fd()),
            buffer[completed..].as_mut_ptr(),
            length as u32,
        )
        .offset(offset + completed as u64)
        .build();

        // SAFETY: The file and buffer are owned across the await.
        match unsafe { driver.io_uring_submit(entry) }.await {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read")),
            Ok(count) => completed += count as usize,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }

    Ok(buffer)
}

/// Issues a vectored read.
///
/// # Safety
///
/// Buffers and iovecs must remain valid until completion. Dropping an
/// in-flight submission aborts the process.
pub async unsafe fn read_vectored(
    driver: &dyn Driver,
    file: Arc<File>,
    buffers: &[IoBuffer<'_>],
    offset: u64,
) -> io::Result<i32> {
    let entry = opcode::Readv::new(
        types::Fd(file.as_raw_fd()),
        buffers.as_ptr().cast(),
        buffers.len() as u32,
    )
    .offset(offset)
    .build();
    // SAFETY: The caller guarantees buffer and iovec lifetimes.
    unsafe { driver.io_uring_submit(entry) }.await
}

/// Issues a vectored write.
///
/// # Safety
///
/// Buffers and iovecs must remain valid until completion. Dropping an
/// in-flight submission aborts the process.
pub async unsafe fn write_vectored(
    driver: &dyn Driver,
    file: Arc<File>,
    buffers: &[IoBuffer<'_>],
    offset: u64,
    sync: WriteSync,
) -> io::Result<i32> {
    let entry = opcode::Writev::new(
        types::Fd(file.as_raw_fd()),
        buffers.as_ptr().cast(),
        buffers.len() as u32,
    )
    .offset(offset)
    .rw_flags(match sync {
        WriteSync::None => 0,
        WriteSync::Data => libc::RWF_DSYNC,
    })
    .build();
    // SAFETY: The caller guarantees buffer and iovec lifetimes.
    unsafe { driver.io_uring_submit(entry) }.await
}

/// Synchronizes a file.
pub async fn sync_all(driver: &dyn Driver, file: Arc<File>) -> io::Result<i32> {
    // SAFETY: No buffers; the file is owned across await.
    unsafe { driver.io_uring_submit(opcode::Fsync::new(types::Fd(file.as_raw_fd())).build()) }.await
}

/// Punches a hole without changing the file size.
pub async fn punch_hole(
    driver: &dyn Driver,
    file: Arc<File>,
    offset: u64,
    length: u64,
) -> io::Result<i32> {
    // SAFETY: No buffers; the file is owned across await.
    unsafe {
        driver.io_uring_submit(
            opcode::Fallocate::new(types::Fd(file.as_raw_fd()), length)
                .offset(offset)
                .mode(libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE)
                .build(),
        )
    }
    .await
}

fn validate_offset(offset: u64, length: usize) -> io::Result<()> {
    offset
        .checked_add(length as u64)
        .filter(|end| *end <= i64::MAX as u64)
        .map(|_| ())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::GuestMemory;
    use guestmem::GuestMemoryAccess;
    use guestmem::MemoryRead;
    use pal_async::async_test;
    use scsi_buffers::BounceBuffer;
    use scsi_buffers::OwnedRequestBuffers;
    use std::io::Write;
    use std::ptr::NonNull;
    use std::sync::atomic::AtomicUsize;

    struct TrackingMemory {
        memory: guestmem::AlignedHeapMemory,
        locks: Arc<LockStats>,
    }

    #[derive(Default)]
    struct LockStats {
        max: AtomicUsize,
        calls: AtomicUsize,
    }

    // SAFETY: The mapping is owned by this backing and valid for max_address().
    unsafe impl GuestMemoryAccess for TrackingMemory {
        fn mapping(&self) -> Option<NonNull<u8>> {
            self.memory.mapping()
        }

        fn max_address(&self) -> u64 {
            self.memory.max_address()
        }

        fn lock_kernel_gpns(
            &self,
            gpns: &[u64],
        ) -> Result<bool, guestmem::GuestMemoryBackingError> {
            self.locks.max.fetch_max(gpns.len(), Ordering::Relaxed);
            self.locks.calls.fetch_add(1, Ordering::Relaxed);
            Ok(false)
        }
    }

    #[async_test]
    async fn ring_policy_is_cached_per_disk_and_executor(driver: pal_async::DefaultDriver) {
        let policy = RingPolicy::new();
        policy.configure(&driver).unwrap();
        assert_eq!(CONFIGURED.with(Cell::get), policy.0);
        policy.configure(&driver).unwrap();
        assert_eq!(CONFIGURED.with(Cell::get), policy.0);
        let other = RingPolicy::new();
        other.configure(&driver).unwrap();
        assert_ne!(policy.0, other.0);
        assert_eq!(CONFIGURED.with(Cell::get), other.0);
    }

    #[async_test]
    async fn existing_ring_capacity_is_not_a_configuration_error() {
        let pool = pal_async::DefaultPool::new();
        let driver = pool.driver();
        driver.io_uring_set_entries(64).unwrap();
        if !driver.io_uring_probe(opcode::Read::CODE) {
            return;
        }
        configure_ring(&driver).unwrap();
        RingPolicy::new().configure(&driver).unwrap();
        assert_eq!(
            driver
                .io_uring_set_entries(DEFAULT_RING_ENTRIES)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[async_test]
    async fn direct_guest_reads_handle_fragmentation_and_eof(driver: pal_async::DefaultDriver) {
        if !driver.io_uring_probe(opcode::Read::CODE) || !driver.io_uring_probe(opcode::Readv::CODE)
        {
            return;
        }
        let mut file = tempfile::tempfile().unwrap();
        let data = (0..4096).map(|value| value as u8).collect::<Vec<_>>();
        file.write_all(&data).unwrap();
        let file = Arc::new(file);
        let memory = GuestMemory::allocate(3 * 4096);
        let owned = OwnedRequestBuffers::new_unaligned(&[0, 2], 7, 4096);
        read_guest_exact(&driver, file.clone(), &owned.buffer(&memory), 0)
            .await
            .unwrap();
        let mut actual = [0; 4096];
        owned.buffer(&memory).reader().read(&mut actual).unwrap();
        assert_eq!(actual.as_slice(), data);

        let short = OwnedRequestBuffers::linear(0, 4096, true);
        assert!(matches!(
            read_guest_exact(&driver, file, &short.buffer(&memory), 1).await,
            Err(GuestReadError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[async_test]
    async fn large_fragmented_guest_reads_bound_each_lock(driver: pal_async::DefaultDriver) {
        if !driver.io_uring_probe(opcode::Readv::CODE) {
            return;
        }
        let pages = 2 * MAX_READ_IOVECS + 3;
        let length = (pages - 1) * guestmem::PAGE_SIZE;
        let data = (0..length).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&data).unwrap();
        let locks = Arc::new(LockStats::default());
        let memory = GuestMemory::new(
            "tracked-read",
            TrackingMemory {
                memory: guestmem::AlignedHeapMemory::new(pages * guestmem::PAGE_SIZE),
                locks: locks.clone(),
            },
        );
        let gpns = (0..pages as u64).rev().collect::<Vec<_>>();
        let buffers = OwnedRequestBuffers::new_unaligned(&gpns, 7, length);
        read_guest_exact(&driver, Arc::new(file), &buffers.buffer(&memory), 0)
            .await
            .unwrap();
        let mut actual = vec![0; length];
        buffers.buffer(&memory).reader().read(&mut actual).unwrap();
        assert_eq!(actual, data);
        assert_eq!(locks.max.load(Ordering::Relaxed), MAX_READ_IOVECS);
        assert!(locks.calls.load(Ordering::Relaxed) >= 3);
    }

    #[async_test]
    async fn owned_reads_validate_offsets_and_report_eof(driver: pal_async::DefaultDriver) {
        let mut file = tempfile::tempfile().unwrap();
        let data = (0..512).map(|value| value as u8).collect::<Vec<_>>();
        file.write_all(&data).unwrap();
        let file = Arc::new(file);
        assert!(
            read_owned_exact(&driver, file.clone(), Vec::new(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            read_owned_exact(&driver, file.clone(), vec![0; 1], u64::MAX)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        if driver.io_uring_probe(opcode::Read::CODE) {
            assert_eq!(
                read_owned_exact(&driver, file.clone(), vec![0; 257], 19)
                    .await
                    .unwrap(),
                data[19..276]
            );
            assert_eq!(
                read_owned_exact(&driver, file, vec![0; 513], 0)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[async_test]
    async fn owned_and_vectored_io_share_the_same_file(driver: pal_async::DefaultDriver) {
        if !driver.io_uring_probe(opcode::Read::CODE)
            || !driver.io_uring_probe(opcode::Readv::CODE)
            || !driver.io_uring_probe(opcode::Writev::CODE)
            || !driver.io_uring_probe(opcode::Fsync::CODE)
        {
            return;
        }
        let file = tempfile::tempfile().unwrap();
        file.set_len(4096).unwrap();
        let file = Arc::new(file);
        let mut buffer = BounceBuffer::new(4096);
        buffer.as_mut_bytes().fill(0x5a);

        // SAFETY: The bounce buffer remains owned across the await.
        let written =
            unsafe { write_vectored(&driver, file.clone(), buffer.io_vecs(), 0, WriteSync::None) }
                .await
                .unwrap();
        assert_eq!(written, 4096);
        assert_eq!(sync_all(&driver, file.clone()).await.unwrap(), 0);
        buffer.as_mut_bytes().fill(0);
        // SAFETY: The bounce buffer remains owned across the await.
        let read = unsafe { read_vectored(&driver, file.clone(), buffer.io_vecs(), 0) }
            .await
            .unwrap();
        assert_eq!(read, 4096);
        assert!(buffer.as_mut_bytes().iter().all(|byte| *byte == 0x5a));
        assert_eq!(
            read_owned_exact(&driver, file, vec![0; 512], 1024)
                .await
                .unwrap(),
            vec![0x5a; 512]
        );
    }
}
