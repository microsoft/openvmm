// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Declaring unsafe trait functions for manual memory management.
#![expect(unsafe_code)]

/// Trait for mapping process memory into a partition.
pub trait PartitionMemoryMap: Send + Sync {
    /// Returns a mapper for backend-allocated files. When present, partition
    /// mapping uses individual backed spans rather than whole VA regions:
    /// backend-owned spans use this mapper and ordinary spans use `map_range`.
    #[cfg(target_os = "linux")]
    fn backing_mapper(&self) -> Option<&dyn PartitionBackingMapper> {
        None
    }

    /// Unmaps any ranges in the given guest physical address range.
    ///
    /// The specified range may overlap zero, one, or many ranges mapped with
    /// `map_range`. Any overlapped ranges must be completely contained in the
    /// specified range.
    ///
    /// The hypervisor must ensure that this operation does not fail as long as
    /// the preconditions are satisfied.
    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()>;

    /// Maps a range from process memory into the VM.
    ///
    /// This may fail if the range overlaps any other mapped range.
    ///
    /// # Safety
    /// The caller must ensure that the VA region (data..data+size) is not
    /// reused for the lifetime of this mapping.
    unsafe fn map_range(
        &self,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()>;

    /// Prefetches any memory in the given range so that it can be accessed
    /// quickly by the partition without exits.
    fn prefetch_range(&self, _addr: u64, _size: u64) -> anyhow::Result<()> {
        Ok(())
    }

    /// Pins a range in memory so that it can be accessed by assigned devices.
    fn pin_range(&self, _addr: u64, _size: u64) -> anyhow::Result<()> {
        Ok(())
    }

    /// Maps a range residing in a remote process.
    ///
    /// This may fail if the range overlaps any other mapped range.
    ///
    /// # Safety
    /// The caller must ensure that the VA region (data..data+size) within
    /// `process` is not reused for the lifetime of this mapping.
    #[cfg(windows)]
    unsafe fn map_remote_range(
        &self,
        process: std::os::windows::io::BorrowedHandle<'_>,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()>;
}

/// A span of backend-owned memory to register in a partition.
#[cfg(target_os = "linux")]
pub struct PartitionBackingMapping<'a> {
    /// The guest physical address range.
    pub range: memory_range::MemoryRange,
    /// The host mapping of the backing at `file_offset`.
    pub data: *mut u8,
    /// A file returned by this backend's RAM allocator.
    pub file: &'a std::sync::Arc<std::os::fd::OwnedFd>,
    /// Offset in `file`.
    pub file_offset: u64,
    /// Whether the guest may write to the mapping.
    pub writable: bool,
    /// Whether the guest may execute from the mapping.
    pub executable: bool,
}

/// Maps spans of files allocated by the hypervisor backend.
///
/// Unmapping uses [`PartitionMemoryMap::unmap_range`], before the host backing
/// is removed. A backend must retain any file references it needs after mapping.
#[cfg(target_os = "linux")]
pub trait PartitionBackingMapper: Send + Sync {
    /// Registers a backed span.
    ///
    /// # Safety
    /// `mapping.file` must come from this backend's RAM allocator.
    /// `mapping.data` must map that file and offset for the whole range and
    /// remain valid until the partition mapping is removed.
    unsafe fn map_backing(&self, mapping: PartitionBackingMapping<'_>) -> anyhow::Result<()>;
}

/// Interface for acquiring host access to guest memory.
///
/// Some isolated hypervisors do not make a guest page accessible to userspace
/// merely because the guest marked it shared. The VMM must also ask the
/// hypervisor to grant the host permission to touch the existing backing.
pub trait PartitionHostAccess: Send + Sync {
    /// Acquires host access without changing guest visibility.
    ///
    /// Called on a contained mapping fault. Confirmed grants remain until a
    /// guest attribute conflict requires their release.
    /// Repeated acquisition and read-to-write upgrades must be supported.
    ///
    /// An error does not promise that no page in the range was granted.
    /// The backend owns permission-state recovery and backing lifetime on failure.
    fn acquire_host_access(&self, addr: u64, size: u64, write: bool) -> anyhow::Result<()>;
}
