// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

mod readwriteat;

use self::readwriteat::ReadWriteAt;
use blocking::unblock;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::resolve::ResolveDiskParameters;
use disk_backend::resolve::ResolvedDisk;
use disk_backend_resources::FileDiskHandle;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use inspect::Inspect;
use scsi_buffers::BounceBuffer;
use scsi_buffers::RequestBuffers;
use std::fs;
use std::sync::Arc;
use thiserror::Error;
use vm_resource::ResolveResource;
use vm_resource::declare_static_resolver;
use vm_resource::kind::DiskHandleKind;

pub struct FileDiskResolver;
declare_static_resolver!(FileDiskResolver, (DiskHandleKind, FileDiskHandle));

#[derive(Debug, Error)]
pub enum ResolveFileDiskError {
    #[error("i/o error")]
    Io(#[source] std::io::Error),
    #[error("invalid disk")]
    InvalidDisk(#[source] disk_backend::InvalidDisk),
}

impl ResolveResource<DiskHandleKind, FileDiskHandle> for FileDiskResolver {
    type Output = ResolvedDisk;
    type Error = ResolveFileDiskError;

    fn resolve(
        &self,
        rsrc: FileDiskHandle,
        input: ResolveDiskParameters<'_>,
    ) -> Result<Self::Output, Self::Error> {
        ResolvedDisk::new(
            FileDisk::open(rsrc.0, input.read_only).map_err(ResolveFileDiskError::Io)?,
        )
        .map_err(ResolveFileDiskError::InvalidDisk)
    }
}

#[derive(Debug, Inspect)]
pub struct FileDisk {
    file: Arc<fs::File>,
    metadata: Metadata,
    sector_shift: u32,
    aligned_buffers: bool,
}

#[derive(Debug, Inspect)]
pub struct Metadata {
    pub disk_size: u64,
    pub sector_size: u32,
    pub physical_sector_size: u32,
    pub read_only: bool,
}

/// A zeroed I/O buffer.
enum FileIoBuffer {
    /// A plain heap allocation.
    Unaligned(Vec<u8>),
    /// A buffer aligned to [`BounceBuffer::ALIGNMENT`], for handles opened for
    /// unbuffered I/O.
    Aligned(BounceBuffer),
}

impl FileIoBuffer {
    /// Returns the buffer memory.
    ///
    /// This requires exclusive access because [`BounceBuffer`] also exposes
    /// its memory as shared atomics.
    fn as_mut_bytes(&mut self) -> &mut [u8] {
        match self {
            FileIoBuffer::Unaligned(buffer) => buffer,
            FileIoBuffer::Aligned(buffer) => buffer.as_mut_bytes(),
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for FileDisk {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

impl FileDisk {
    pub fn open(file: fs::File, read_only: bool) -> Result<Self, std::io::Error> {
        let metadata = Metadata {
            disk_size: file.metadata()?.len(),
            sector_size: 512,
            physical_sector_size: 4096,
            read_only,
        };
        Ok(Self::with_metadata(file, metadata))
    }

    /// Opens the disk using the specified metadata.
    ///
    /// This ensures that no metadata queries are made to the file, which may be
    /// appropriate if this is wrapped in another disk implementation that
    /// retrieves metadata in another way.
    pub fn with_metadata(file: fs::File, metadata: Metadata) -> Self {
        assert!(metadata.sector_size.is_power_of_two());
        assert!(metadata.sector_size >= 512);
        let sector_shift = metadata.sector_size.trailing_zeros();
        FileDisk {
            file: Arc::new(file),
            metadata,
            sector_shift,
            aligned_buffers: false,
        }
    }

    /// Allocates I/O buffers aligned to [`BounceBuffer::ALIGNMENT`], as
    /// required for handles opened with `FILE_FLAG_NO_BUFFERING` or
    /// `O_DIRECT`.
    ///
    /// `required_alignment` is the buffer alignment, in bytes, that the
    /// underlying device enforces. Fails if it or the sector size exceeds
    /// [`BounceBuffer::ALIGNMENT`], so that the disk fails to open rather than
    /// failing guest I/O.
    pub fn with_aligned_buffers(mut self, required_alignment: u32) -> Result<Self, std::io::Error> {
        for (what, size) in [
            ("sector size", self.metadata.sector_size),
            ("device buffer alignment", required_alignment),
        ] {
            if size as usize > BounceBuffer::ALIGNMENT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "{what} {size} exceeds the I/O buffer alignment {}",
                        BounceBuffer::ALIGNMENT
                    ),
                ));
            }
        }
        self.aligned_buffers = true;
        Ok(self)
    }

    pub fn into_inner(self) -> fs::File {
        Arc::try_unwrap(self.file).expect("no outstanding IOs")
    }
}

impl FileDisk {
    fn io_buffer(&self, len: usize) -> FileIoBuffer {
        if self.aligned_buffers {
            FileIoBuffer::Aligned(BounceBuffer::new(len))
        } else {
            FileIoBuffer::Unaligned(vec![0; len])
        }
    }

    pub async fn read(&self, buffers: &RequestBuffers<'_>, sector: u64) -> Result<(), DiskError> {
        if ((sector << self.sector_shift) + buffers.len() as u64) > self.metadata.disk_size {
            return Err(DiskError::IllegalBlock);
        }
        let mut buffer = self.io_buffer(buffers.len());
        let file = self.file.clone();
        let offset = sector << self.sector_shift;
        let mut buffer = unblock(move || -> Result<_, std::io::Error> {
            let bytes = buffer.as_mut_bytes();
            let count = file.read_at(bytes, offset)?;
            if count != bytes.len() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short disk read",
                ))
            } else {
                Ok(buffer)
            }
        })
        .await
        .map_err(DiskError::Io)?;
        buffers.writer().write(buffer.as_mut_bytes())?;
        Ok(())
    }

    pub async fn write(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        _fua: bool,
    ) -> Result<(), DiskError> {
        if ((sector << self.sector_shift) + buffers.len() as u64) > self.metadata.disk_size {
            return Err(DiskError::IllegalBlock);
        }
        // The handle may be writable even when the disk is read-only, so the
        // disk has to enforce its own flag.
        if self.metadata.read_only {
            return Err(DiskError::ReadOnly);
        }
        let mut buffer = self.io_buffer(buffers.len());
        let file = self.file.clone();
        buffers.reader().read(buffer.as_mut_bytes())?;
        let offset = sector << self.sector_shift;
        unblock(move || -> Result<(), std::io::Error> {
            let bytes = buffer.as_mut_bytes();
            let count = file.write_at(bytes, offset)?;
            if count != bytes.len() {
                Err(std::io::Error::other("short disk write"))
            } else {
                Ok(())
            }
        })
        .await
        .map_err(DiskError::Io)?;
        Ok(())
    }

    pub async fn flush(&self) -> Result<(), DiskError> {
        let file = self.file.clone();
        unblock(move || file.sync_all())
            .await
            .map_err(DiskError::Io)?;
        Ok(())
    }
}

impl DiskIo for FileDisk {
    fn disk_type(&self) -> &str {
        "file"
    }

    fn sector_count(&self) -> u64 {
        self.metadata.disk_size >> self.sector_shift
    }

    fn sector_size(&self) -> u32 {
        self.metadata.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.metadata.read_only
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        self.metadata.physical_sector_size
    }

    fn is_fua_respected(&self) -> bool {
        false
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.read(buffers, sector).await
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.write(buffers, sector, fua).await
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.flush().await
    }

    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        _block_level_only: bool,
    ) -> Result<(), DiskError> {
        // Range first, then read-only, as in `write`. The unmap itself is
        // ignored, but a read-only disk never reports one as done.
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.sector_count())
        {
            return Err(DiskError::IllegalBlock);
        }
        if self.metadata.read_only {
            return Err(DiskError::ReadOnly);
        }
        Ok(())
    }

    fn unmap_behavior(&self) -> disk_backend::UnmapBehavior {
        disk_backend::UnmapBehavior::Ignored
    }
}

#[cfg(test)]
mod tests {
    use super::FileDisk;
    use super::Metadata;
    use disk_backend::Disk;
    use disk_backend::DiskError;
    use disk_backend::DiskIo;
    use guestmem::GuestMemory;
    use pal_async::async_test;
    use scsi_buffers::OwnedRequestBuffers;
    use test_with_tracing::test;

    const SECTOR_SIZE: usize = 512;
    const DISK_SIZE: u64 = 1024 * 1024;

    fn file_disk() -> Disk {
        let file = tempfile::tempfile().unwrap();
        file.set_len(DISK_SIZE).unwrap();
        Disk::new(FileDisk::open(file, false).unwrap()).unwrap()
    }

    #[async_test]
    async fn short_read_returns_error() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let disk = FileDisk::open(file.try_clone().unwrap(), false).unwrap();
        file.set_len((SECTOR_SIZE + SECTOR_SIZE / 2) as u64)
            .unwrap();

        let mem = GuestMemory::allocate(SECTOR_SIZE);
        mem.write_at(0, &[0xcd; SECTOR_SIZE]).unwrap();
        let buffers = OwnedRequestBuffers::linear(0, SECTOR_SIZE, true);
        let result = disk.read(&buffers.buffer(&mem), 1).await;

        assert!(
            matches!(result, Err(DiskError::Io(ref error)) if error.kind() == std::io::ErrorKind::UnexpectedEof),
            "{result:?}"
        );
        let mut contents = [0; SECTOR_SIZE];
        mem.read_at(0, &mut contents).unwrap();
        assert_eq!(contents, [0xcd; SECTOR_SIZE]);
    }

    #[async_test]
    async fn sector_range_conformance() {
        storage_tests::sector_range::test_disk_sector_range_conformance(&file_disk()).await;
    }

    /// Aligned buffers cannot satisfy sector sizes or device alignment
    /// requirements larger than their own alignment.
    #[test]
    fn aligned_buffers_reject_oversized_sectors() {
        let alignment = scsi_buffers::BounceBuffer::ALIGNMENT as u32;
        let disk = |sector_size| {
            FileDisk::with_metadata(
                tempfile::tempfile().unwrap(),
                Metadata {
                    disk_size: DISK_SIZE,
                    sector_size,
                    physical_sector_size: sector_size,
                    read_only: false,
                },
            )
        };
        for required_alignment in [1, 512, alignment] {
            disk(512).with_aligned_buffers(required_alignment).unwrap();
        }
        for (sector_size, required_alignment) in [(alignment * 2, 512), (512, alignment * 2)] {
            let err = disk(sector_size)
                .with_aligned_buffers(required_alignment)
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        }
    }

    /// Returns a file whose first sector holds `0xab`, and a read-only disk
    /// over a writable handle to it. The handle is writable on purpose: the
    /// operating system would refuse a write through a read-only handle, and
    /// the disk must refuse it on its own.
    async fn read_only_disk_over_writable_file() -> (std::fs::File, FileDisk) {
        let file = tempfile::tempfile().unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let writable = FileDisk::open(file.try_clone().unwrap(), false).unwrap();
        let mem = GuestMemory::allocate(SECTOR_SIZE);
        mem.write_at(0, &[0xab; SECTOR_SIZE]).unwrap();
        writable
            .write(
                &OwnedRequestBuffers::linear(0, SECTOR_SIZE, false).buffer(&mem),
                0,
                false,
            )
            .await
            .unwrap();
        let disk = FileDisk::open(file.try_clone().unwrap(), true).unwrap();
        (file, disk)
    }

    #[async_test]
    async fn read_only_refuses_writes() {
        let (_file, disk) = read_only_disk_over_writable_file().await;
        let mem = GuestMemory::allocate(SECTOR_SIZE);
        mem.write_at(0, &[0xcd; SECTOR_SIZE]).unwrap();
        let buffers = OwnedRequestBuffers::linear(0, SECTOR_SIZE, false);

        let r = disk.write_vectored(&buffers.buffer(&mem), 0, false).await;
        assert!(matches!(r, Err(DiskError::ReadOnly)), "{r:?}");

        // An out-of-range write still fails with IllegalBlock.
        let r = disk
            .write_vectored(&buffers.buffer(&mem), disk.sector_count(), false)
            .await;
        assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");

        disk.read(
            &OwnedRequestBuffers::linear(0, SECTOR_SIZE, true).buffer(&mem),
            0,
        )
        .await
        .unwrap();
        let mut contents = [0; SECTOR_SIZE];
        mem.read_at(0, &mut contents).unwrap();
        assert_eq!(contents, [0xab; SECTOR_SIZE]);
    }

    #[async_test]
    async fn read_only_refuses_unmap() {
        let (_file, disk) = read_only_disk_over_writable_file().await;

        let r = disk.unmap(0, 1, false).await;
        assert!(matches!(r, Err(DiskError::ReadOnly)), "{r:?}");

        let r = disk.unmap(disk.sector_count(), 1, false).await;
        assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");
    }

    /// `Disk::unmap` answers an ignored unmap itself, so a caller that holds
    /// the backend directly is the only one that reaches this range check.
    #[async_test]
    async fn unmap_checks_the_range() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let disk = FileDisk::open(file, false).unwrap();

        disk.unmap(0, 1, false).await.unwrap();
        let r = disk.unmap(disk.sector_count(), 1, false).await;
        assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");
        let r = disk.unmap(1, u64::MAX, false).await;
        assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");
    }

    #[async_test]
    async fn read_only_sector_range_conformance() {
        let (_file, disk) = read_only_disk_over_writable_file().await;
        storage_tests::sector_range::test_disk_sector_range_conformance(&Disk::new(disk).unwrap())
            .await;
    }

    /// The range check here is in byte units, computing `sector << sector_shift`.
    /// A left shift discards high bits without panicking, so a large enough
    /// sector wraps to a small byte offset and passes the check.
    ///
    /// This is the one defect in this area whose symptom was silent wrong data
    /// rather than a panic, so the test asserts both that the request is
    /// rejected and that it did not return the contents of sector 0.
    #[async_test]
    async fn sector_does_not_wrap_when_shifted() {
        let disk = file_disk();
        let mem = GuestMemory::allocate(SECTOR_SIZE);

        mem.write_at(0, &[0xcd; SECTOR_SIZE]).unwrap();
        disk.write_vectored(
            &OwnedRequestBuffers::linear(0, SECTOR_SIZE, false).buffer(&mem),
            0,
            false,
        )
        .await
        .unwrap();
        mem.write_at(0, &[0; SECTOR_SIZE]).unwrap();

        // `1 << 55` shifted left by 9 (512-byte sectors) is `1 << 64`, which
        // truncates to a byte offset of zero.
        let r = disk
            .read_vectored(
                &OwnedRequestBuffers::linear(0, SECTOR_SIZE, true).buffer(&mem),
                1 << 55,
            )
            .await;

        let mut buf = [0; SECTOR_SIZE];
        mem.read_at(0, &mut buf).unwrap();
        assert_ne!(buf, [0xcd; SECTOR_SIZE], "read returned sector 0");
        assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");
    }

    #[async_test]
    async fn truncated_file_read_does_not_copy_padding() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let control = file.try_clone().unwrap();
        let disk = Disk::new(FileDisk::open(file, false).unwrap()).unwrap();
        control.set_len(0).unwrap();
        let memory = GuestMemory::allocate(SECTOR_SIZE);
        memory.write_at(0, &[0x73; SECTOR_SIZE]).unwrap();
        let range = OwnedRequestBuffers::linear(0, SECTOR_SIZE, true);
        let result = disk.read_vectored(&range.buffer(&memory), 0).await;
        assert!(matches!(
            result,
            Err(DiskError::Io(ref err)) if err.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        let mut actual = [0; SECTOR_SIZE];
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, [0x73; SECTOR_SIZE]);
    }

    #[async_test]
    async fn large_copy_only_file_roundtrip() {
        let size = 2 * 1024 * 1024;
        let file = tempfile::tempfile().unwrap();
        file.set_len(size as u64).unwrap();
        let disk = Disk::new(FileDisk::open(file, false).unwrap()).unwrap();
        let memory = GuestMemory::new(
            "non-lockable-test-memory",
            guestmem::NonLockable(guestmem::AlignedHeapMemory::new(size)),
        );
        let expected = vec![0x5a; size];
        memory.write_at(0, &expected).unwrap();
        disk.write_vectored(
            &OwnedRequestBuffers::linear(0, size, false).buffer(&memory),
            0,
            false,
        )
        .await
        .unwrap();
        memory.fill_at(0, 0, size).unwrap();
        disk.read_vectored(
            &OwnedRequestBuffers::linear(0, size, true).buffer(&memory),
            0,
        )
        .await
        .unwrap();
        let mut actual = vec![0; size];
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[async_test]
    async fn copy_only_file_roundtrip_with_explicit_flush() {
        let disk = file_disk();
        assert!(!disk.is_fua_respected());
        let memory = GuestMemory::new(
            "non-lockable-test-memory",
            guestmem::NonLockable(guestmem::AlignedHeapMemory::new(SECTOR_SIZE)),
        );
        memory.write_at(0, &[0x42; SECTOR_SIZE]).unwrap();
        disk.write_vectored(
            &OwnedRequestBuffers::linear(0, SECTOR_SIZE, false).buffer(&memory),
            0,
            false,
        )
        .await
        .unwrap();
        disk.sync_cache().await.unwrap();
        memory.fill_at(0, 0, SECTOR_SIZE).unwrap();
        disk.read_vectored(
            &OwnedRequestBuffers::linear(0, SECTOR_SIZE, true).buffer(&memory),
            0,
        )
        .await
        .unwrap();
        let mut actual = [0; SECTOR_SIZE];
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, [0x42; SECTOR_SIZE]);
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use disk_backend::Disk;
    use guestmem::GuestMemory;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use scsi_buffers::OwnedRequestBuffers;
    use std::io::Read;
    use std::io::Seek;
    use std::io::SeekFrom;
    use std::io::Write;
    use std::path::Path;
    use test_with_tracing::test;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;

    const SECTOR_512: usize = 512;
    const TWO_SECTORS_512: usize = SECTOR_512 * 2;
    const SECTOR_4K: usize = 4096;
    const META_DISK_SIZE: u64 = 0x4000;
    const META_FILE_SIZE: usize = 0x4200;
    const GUEST_MEM_3_PAGES: usize = SECTOR_4K * 3;
    const INACCESSIBLE_GPA: u64 = 0x2000;

    const INITIAL_4K_BYTE: u8 = 0x6d;
    const WRITE_PAGE2_BYTE: u8 = 0x19;
    const WRITE_PAGE0_BYTE: u8 = 0xb3;
    const SCRATCH_4K_BYTE: u8 = 0x88;
    const RO_FILL_BYTE: u8 = 0x93;
    const ERR_FILL_BYTE: u8 = 0x32;
    const GROW_INITIAL_BYTE: u8 = 0x51;
    const GROW_APPENDED_BYTE: u8 = 0xa7;
    const GROW_SCRATCH_BYTE: u8 = 0x6c;

    fn open_rw_file(path: &Path) -> fs::File {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    }

    fn read_entire_file(file: &mut fs::File) -> Vec<u8> {
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn create_metadata_disk(
        dir: &Path,
        fill_byte: u8,
        file_size: usize,
        disk_size: u64,
        sector_size: u32,
    ) -> (FileDisk, Vec<u8>) {
        let mut file = tempfile::tempfile_in(dir).unwrap();
        let initial = vec![fill_byte; file_size];
        file.write_all(&initial).unwrap();
        let disk = FileDisk::with_metadata(
            file,
            Metadata {
                disk_size,
                sector_size,
                physical_sector_size: sector_size,
                read_only: false,
            },
        );
        (disk, initial)
    }

    fn resolve_file_disk(driver: DefaultDriver, file: fs::File, read_only: bool) -> Disk {
        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        FileDiskResolver
            .resolve(
                FileDiskHandle(file),
                ResolveDiskParameters {
                    read_only,
                    driver_source: &source,
                },
            )
            .unwrap()
            .0
    }

    async fn read_linear_sector(
        disk: &Disk,
        memory: &GuestMemory,
        sector: u64,
        len: usize,
    ) -> Vec<u8> {
        let bufs = OwnedRequestBuffers::linear(0, len, true);
        disk.read_vectored(&bufs.buffer(memory), sector)
            .await
            .unwrap();
        let mut bytes = vec![0u8; len];
        memory.read_at(0, &mut bytes).unwrap();
        bytes
    }

    fn read_guest_bytes(mem: &GuestMemory, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        mem.read_at(0, &mut out).unwrap();
        out
    }

    fn append_file_bytes(file: &mut fs::File, data: &[u8]) {
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(data).unwrap();
    }

    fn repeat_pages(page_bytes: &[u8], page_len: usize) -> Vec<u8> {
        page_bytes
            .iter()
            .flat_map(|&byte| std::iter::repeat_n(byte, page_len))
            .collect()
    }

    fn open_disk_with_clone(path: &Path, initial: &[u8]) -> (FileDisk, fs::File) {
        fs::write(path, initial).unwrap();
        let file = open_rw_file(path);
        let cloned = file.try_clone().unwrap();
        (FileDisk::open(file, false).unwrap(), cloned)
    }

    // Test: Scatter/gather two 4K sectors inside a metadata-bounded file.
    // Expected: Sector scaling, page order, sync, and no-op unmap preserve
    //           exact file data, adjacent sectors, and the excluded footer.
    #[async_test]
    async fn scatter_gather_respects_metadata_and_preserves_footer() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let (disk, mut expected) = create_metadata_disk(
            dir.path(),
            INITIAL_4K_BYTE,
            META_FILE_SIZE,
            META_DISK_SIZE,
            SECTOR_4K as u32,
        );
        let mem = GuestMemory::allocate(GUEST_MEM_3_PAGES);
        let init_mem = repeat_pages(&[WRITE_PAGE0_BYTE, 0, WRITE_PAGE2_BYTE], SECTOR_4K);
        mem.write_at(0, &init_mem).unwrap();
        let bufs = OwnedRequestBuffers::new(&[2, 0]);
        disk.write_vectored(&bufs.buffer(&mem), 1, true)
            .await
            .unwrap();
        disk.sync_cache().await.unwrap();
        disk.unmap(1, 2, false).await.unwrap();

        mem.fill_at(0, SCRATCH_4K_BYTE, GUEST_MEM_3_PAGES).unwrap();
        disk.read_vectored(&bufs.buffer(&mem), 1).await.unwrap();
        let expected_mem = repeat_pages(
            &[WRITE_PAGE0_BYTE, SCRATCH_4K_BYTE, WRITE_PAGE2_BYTE],
            SECTOR_4K,
        );
        assert_eq!(read_guest_bytes(&mem, GUEST_MEM_3_PAGES), expected_mem);
        expected[SECTOR_4K..SECTOR_4K * 2].fill(WRITE_PAGE2_BYTE);
        expected[SECTOR_4K * 2..SECTOR_4K * 3].fill(WRITE_PAGE0_BYTE);
        assert_eq!(read_entire_file(&mut disk.into_inner()), expected);
    }

    // Test: Read and write at the sector index covering an excluded footer.
    // Expected: Both requests fail with DiskError::IllegalBlock and leave the
    //           underlying file bytes unchanged.
    #[async_test]
    async fn metadata_bounds_reject_footer_sector_io() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let (disk, initial) = create_metadata_disk(
            dir.path(),
            INITIAL_4K_BYTE,
            META_FILE_SIZE,
            META_DISK_SIZE,
            SECTOR_4K as u32,
        );
        let mem = GuestMemory::allocate(SECTOR_4K);
        let req = OwnedRequestBuffers::linear(0, SECTOR_4K, false);
        let footer_sector = META_DISK_SIZE / SECTOR_4K as u64;
        assert!(matches!(
            disk.write_vectored(&req.buffer(&mem), footer_sector, false)
                .await,
            Err(DiskError::IllegalBlock)
        ));
        assert!(matches!(
            disk.read_vectored(&req.buffer(&mem), footer_sector).await,
            Err(DiskError::IllegalBlock)
        ));
        assert_eq!(read_entire_file(&mut disk.into_inner()), initial);
    }

    // Test: Resolve a read-only file resource and issue reads and discard.
    // Expected: File bytes stay readable while the resolved read-only policy
    //           rejects discard without altering the underlying file.
    #[async_test]
    async fn resolver_preserves_read_only_policy(driver: DefaultDriver) {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let mut file = tempfile::tempfile_in(dir.path()).unwrap();
        file.write_all(&[RO_FILL_BYTE; TWO_SECTORS_512]).unwrap();
        let disk = resolve_file_disk(driver, file, true);
        let mem = GuestMemory::allocate(SECTOR_512);
        assert_eq!(
            read_linear_sector(&disk, &mem, 1, SECTOR_512).await,
            [RO_FILL_BYTE; SECTOR_512]
        );
        assert!(matches!(
            disk.unmap(0, 1, false).await,
            Err(DiskError::ReadOnly)
        ));
        assert_eq!(
            read_linear_sector(&disk, &mem, 0, SECTOR_512).await,
            [RO_FILL_BYTE; SECTOR_512]
        );
    }

    // Test: Write through an OS read-only handle and an inaccessible guest
    //       buffer.
    // Expected: Both failures propagate instead of reporting success, and
    //           neither modifies the backing file.
    #[async_test]
    async fn backing_and_guest_access_errors_propagate() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = dir.path().join("disk");
        fs::write(&path, [ERR_FILL_BYTE; TWO_SECTORS_512]).unwrap();
        let ro_disk = FileDisk::open(fs::File::open(&path).unwrap(), false).unwrap();
        let mem = GuestMemory::allocate(SECTOR_512);
        let bufs = OwnedRequestBuffers::linear(0, SECTOR_512, false);
        assert!(matches!(
            ro_disk.write(&bufs.buffer(&mem), 0, false).await,
            Err(DiskError::Io(_))
        ));

        let rw_disk = FileDisk::open(open_rw_file(&path), false).unwrap();
        let bad_write = OwnedRequestBuffers::linear(INACCESSIBLE_GPA, SECTOR_512, false);
        let bad_read = OwnedRequestBuffers::linear(INACCESSIBLE_GPA, SECTOR_512, true);
        assert!(matches!(
            rw_disk.write(&bad_write.buffer(&mem), 0, false).await,
            Err(DiskError::MemoryAccess(guestmem::AccessError::Memory(_)))
        ));
        assert!(matches!(
            rw_disk.read(&bad_read.buffer(&mem), 0).await,
            Err(DiskError::MemoryAccess(guestmem::AccessError::Memory(_)))
        ));
        assert_eq!(fs::read(path).unwrap(), [ERR_FILL_BYTE; TWO_SECTORS_512]);
    }

    // Test: Grow a regular file after opening its disk view.
    // Expected: The original virtual size remains authoritative for reads and
    //           writes, while valid sectors and appended file bytes survive.
    #[async_test]
    async fn open_size_snapshot_rejects_later_file_growth() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = dir.path().join("disk");
        let initial = [GROW_INITIAL_BYTE; TWO_SECTORS_512];
        let appended = [GROW_APPENDED_BYTE; SECTOR_512];
        let (disk, mut external) = open_disk_with_clone(&path, &initial);
        append_file_bytes(&mut external, &appended);

        let mem = GuestMemory::allocate(SECTOR_512);
        let scratch = [GROW_SCRATCH_BYTE; SECTOR_512];
        mem.write_at(0, &scratch).unwrap();
        let read = OwnedRequestBuffers::linear(0, SECTOR_512, true);
        let write = OwnedRequestBuffers::linear(0, SECTOR_512, false);
        let rd_err = disk.read(&read.buffer(&mem), 2).await.unwrap_err();
        let wr_err = disk.write(&write.buffer(&mem), 2, false).await.unwrap_err();
        assert!(matches!(rd_err, DiskError::IllegalBlock));
        assert!(matches!(wr_err, DiskError::IllegalBlock));
        assert_eq!(read_guest_bytes(&mem, SECTOR_512), scratch);
        disk.read(&read.buffer(&mem), 1).await.unwrap();
        assert_eq!(read_guest_bytes(&mem, SECTOR_512), initial[..SECTOR_512]);
        let expected_file = [initial.as_slice(), &appended].concat();
        assert_eq!(fs::read(&path).unwrap(), expected_file);
    }
}
