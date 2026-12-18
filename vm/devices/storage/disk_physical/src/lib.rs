// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A disk backed by a Windows physical disk, such as `\\.\PhysicalDriveN`.
//!
//! The disk's size and sector sizes are queried from the device. I/O is
//! performed by `disk_file::FileDisk`, so the handle must be opened for
//! synchronous I/O, with or without `FILE_FLAG_NO_BUFFERING`.

#![cfg(windows)]
#![deny(unsafe_code)]

mod geometry;
pub mod resolver;

use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_file::FileDisk;
use inspect::Inspect;
use scsi_buffers::RequestBuffers;
use std::fs::File;

/// Classification of a Windows file handle for physical disk detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleKind {
    /// A whole physical disk, such as `\\.\PhysicalDriveN`.
    WholeDisk,
    /// A partition or volume on a disk, such as `\\.\C:`.
    PartitionOrVolume,
    /// Not a disk device (for example, a regular file or directory).
    Other,
}

/// A disk backed by a Windows physical disk.
#[derive(Debug, Inspect)]
pub struct PhysicalDisk {
    #[inspect(flatten)]
    file: FileDisk,
}

impl PhysicalDisk {
    /// Classifies `file` as a whole physical disk, a partition or volume, or
    /// another handle kind.
    ///
    /// Fails if `file` was opened for overlapped I/O.
    pub fn classify(file: &File) -> std::io::Result<HandleKind> {
        geometry::classify_handle(file)
    }

    /// Fails unless `file` is a whole physical disk, such as
    /// `\\.\PhysicalDriveN`. Partitions and volumes, such as `\\.\C:`, are
    /// rejected.
    pub fn ensure_physical_disk(file: &File) -> std::io::Result<()> {
        geometry::ensure_whole_disk(file)
    }

    /// Opens a physical disk, querying its size and sector sizes.
    ///
    /// Fails if `file` is not a whole physical disk, was opened for overlapped
    /// I/O, or requires buffers more strictly aligned than `FileDisk` provides.
    pub fn open(file: File, read_only: bool) -> std::io::Result<Self> {
        // FileDisk issues blocking reads and writes, which cannot complete on
        // an overlapped handle.
        pal::windows::fs::ensure_synchronous(&file)?;
        Self::ensure_physical_disk(&file)?;
        let geometry = geometry::query_disk_geometry(&file)?;
        let alignment = geometry::query_buffer_alignment(&file)?;
        // The handle may have been opened for unbuffered I/O, which requires
        // aligned buffers.
        let file = FileDisk::with_metadata(
            file,
            disk_file::Metadata {
                disk_size: geometry.disk_size,
                sector_size: geometry.sector_size,
                physical_sector_size: geometry.physical_sector_size,
                read_only,
            },
        )
        .with_aligned_buffers(alignment)?;
        Ok(Self { file })
    }
}

impl DiskIo for PhysicalDisk {
    fn disk_type(&self) -> &str {
        "physical"
    }

    fn sector_count(&self) -> u64 {
        self.file.sector_count()
    }

    fn sector_size(&self) -> u32 {
        self.file.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.file.is_read_only()
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        self.file.physical_sector_size()
    }

    fn is_fua_respected(&self) -> bool {
        self.file.is_fua_respected()
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.file.read_vectored(buffers, sector).await
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.file.write_vectored(buffers, sector, fua).await
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.file.sync_cache().await
    }

    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> Result<(), DiskError> {
        self.file.unmap(sector, count, block_level_only).await
    }

    fn unmap_behavior(&self) -> disk_backend::UnmapBehavior {
        self.file.unmap_behavior()
    }
}

#[cfg(test)]
mod tests {
    use super::HandleKind;
    use super::PhysicalDisk;

    const DISK_SIZE: u64 = 1024 * 1024;

    /// I/O blocks, so overlapped handles are rejected before any device query.
    #[test]
    fn rejects_overlapped_handle() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(DISK_SIZE)
            .unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&path)
            .unwrap();
        let err = PhysicalDisk::open(file, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("synchronous I/O"), "{err}");
    }

    /// Regular files and directories are not physical disks, so they are
    /// rejected rather than having their contents exposed as a disk.
    #[test]
    fn rejects_files_and_directories() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

        let dir = tempfile::tempdir().unwrap();
        let file = tempfile::tempfile_in(dir.path()).unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir.path())
            .unwrap();
        for handle in [file, directory] {
            assert_eq!(PhysicalDisk::classify(&handle).unwrap(), HandleKind::Other);
            let err = PhysicalDisk::ensure_physical_disk(&handle).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            let err = PhysicalDisk::open(handle, false).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("not a whole physical disk"),
                "{err}"
            );
        }
    }
}
