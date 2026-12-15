// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Memory-related abstractions.

// UNSAFETY: Manual pointer manipulation, dealing with mmap, and a signal handler.
#![expect(unsafe_code)]
#![expect(missing_docs)]
#![expect(clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc)]

pub mod alloc;
pub mod unix;
pub mod windows;

cfg_select! {
    unix => {
        use unix as sys;
    }
    windows => {
        use windows as sys;
    }
}

pub use sys::AsMappableRef;
#[cfg(target_os = "linux")]
pub use sys::HugepageAllocationError;
pub use sys::Mappable;
pub use sys::MappableRef;
pub use sys::SparseMapping;
pub use sys::alloc_shared_memory;
#[cfg(target_os = "linux")]
pub use sys::alloc_shared_memory_hugetlb_sparse;
pub use sys::alloc_shared_memory_large_pages;
#[cfg(target_os = "linux")]
pub use sys::allocate_shared_memory_hugetlb_range;
pub use sys::copy_on_write::new_mappable_from_file_copy_on_write;
#[cfg(target_os = "linux")]
pub use sys::discard_shared_memory;
pub use sys::new_mappable_from_file;

use std::mem::MaybeUninit;
use std::sync::atomic::AtomicU8;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

#[derive(Debug, Error)]
pub enum SparseMappingError {
    #[error("out of bounds")]
    OutOfBounds,
    #[error(transparent)]
    Memory(trycopy::MemoryError),
}

/// Computes the reservation alignment for a mapping of `len` bytes.
///
/// Larger mappings are aligned to large-page boundaries (2 MB, then 1 GB) so
/// that they can back large pages without the caller having to ask. The result
/// is always at least `minimum_alignment` and at least the system page size.
///
/// Returns an error if `minimum_alignment` is not a power of two.
fn reservation_alignment(len: usize, minimum_alignment: usize) -> std::io::Result<usize> {
    if !minimum_alignment.is_power_of_two() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "alignment must be a power of two",
        ));
    }
    const SIZE_2M: usize = 0x200000;
    const SIZE_1G: usize = 0x40000000;
    let default_alignment = if len < SIZE_2M {
        SparseMapping::page_size()
    } else if len < SIZE_1G {
        SIZE_2M
    } else {
        SIZE_1G
    };
    Ok(default_alignment.max(minimum_alignment))
}

impl SparseMapping {
    /// Gets the supported page size for sparse mappings.
    pub fn page_size() -> usize {
        sys::page_size()
    }

    fn check(&self, offset: usize, len: usize) -> Result<(), SparseMappingError> {
        if self.len() < offset || self.len() - offset < len {
            return Err(SparseMappingError::OutOfBounds);
        }
        Ok(())
    }

    /// Reads a type `T` from `offset` in the sparse mapping using a single read instruction.
    ///
    /// Panics if `T` is not 1, 2, 4, or 8 bytes in size.
    pub fn read_volatile<T: FromBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
    ) -> Result<T, SparseMappingError> {
        assert!(self.is_local(), "cannot read from remote mappings");

        self.check(offset, size_of::<T>())?;
        // SAFETY: the bounds have been checked above.
        unsafe { trycopy::try_read_volatile(self.as_ptr().byte_add(offset).cast()) }
            .map_err(SparseMappingError::Memory)
    }

    /// Writes a type `T` at `offset` in the sparse mapping using a single write instruciton.
    ///
    /// Panics if `T` is not 1, 2, 4, or 8 bytes in size.
    pub fn write_volatile<T: IntoBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
        value: &T,
    ) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot write to remote mappings");

        self.check(offset, size_of::<T>())?;
        // SAFETY: the bounds have been checked above.
        unsafe { trycopy::try_write_volatile(self.as_ptr().byte_add(offset).cast(), value) }
            .map_err(SparseMappingError::Memory)
    }

    /// Tries to write into the sparse mapping.
    pub fn write_at(&self, offset: usize, data: &[u8]) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot write to remote mappings");

        self.check(offset, data.len())?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let dest = self.as_ptr().cast::<u8>().add(offset);
            trycopy::try_copy(data.as_ptr(), dest, data.len()).map_err(SparseMappingError::Memory)
        }
    }

    /// Tries to read from the sparse mapping.
    pub fn read_at(&self, offset: usize, data: &mut [u8]) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot read from remote mappings");

        self.check(offset, data.len())?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let src = (self.as_ptr() as *const u8).add(offset);
            trycopy::try_copy(src, data.as_mut_ptr(), data.len())
                .map_err(SparseMappingError::Memory)
        }
    }

    /// Tries to read a type `T` from `offset`.
    pub fn read_plain<T: FromBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
    ) -> Result<T, SparseMappingError> {
        if matches!(size_of::<T>(), 1 | 2 | 4 | 8) {
            self.read_volatile(offset)
        } else {
            let mut obj = MaybeUninit::<T>::uninit();
            // SAFETY: `obj` is a valid target for writes.
            unsafe {
                self.read_at(
                    offset,
                    std::slice::from_raw_parts_mut(obj.as_mut_ptr().cast::<u8>(), size_of::<T>()),
                )?;
            }
            // SAFETY: `obj` was fully initialized by `read_at`.
            Ok(unsafe { obj.assume_init() })
        }
    }

    /// Tries to fill a region of the sparse mapping with `val`.
    pub fn fill_at(&self, offset: usize, val: u8, len: usize) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot fill remote mappings");

        self.check(offset, len)?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let dest = self.as_ptr().cast::<u8>().add(offset);
            trycopy::try_write_bytes(dest, val, len).map_err(SparseMappingError::Memory)
        }
    }

    /// Gets a slice for accessing the mapped data directly.
    ///
    /// This is safe from a Rust memory model perspective, since the underlying
    /// VA is either mapped and is owned in a shared state by this object (in
    /// which case &[AtomicU8] access from multiple threads is fine), or the VA
    /// is not mapped but is reserved and so will not be mapped by another Rust
    /// object.
    ///
    /// In the latter case, actually accessing the data may cause a fault, which
    /// will likely lead to a process crash, so care must nonetheless be taken
    /// when using this method.
    pub fn atomic_slice(&self, start: usize, len: usize) -> &[AtomicU8] {
        assert!(self.len() >= start && self.len() - start >= len);
        // SAFETY: slice is within the mapped range
        unsafe { std::slice::from_raw_parts((self.as_ptr() as *const AtomicU8).add(start), len) }
    }
}

#[cfg(test)]
mod tests {
    mod copy_on_write;

    use super::*;
    use std::io::Write;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    static BUF: [u8; 65536] = [0xcc; 65536];

    #[test]
    fn test_typed_access_round_trip() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();

        mapping.write_volatile(page_size + 1, &0x12u8).unwrap();
        mapping.write_volatile(page_size + 2, &0x3456u16).unwrap();
        mapping
            .write_volatile(page_size + 4, &0x789abcdeu32)
            .unwrap();
        mapping
            .write_volatile(page_size + 8, &0x0123456789abcdefu64)
            .unwrap();

        assert_eq!(mapping.read_volatile::<u8>(page_size + 1).unwrap(), 0x12);
        assert_eq!(mapping.read_volatile::<u16>(page_size + 2).unwrap(), 0x3456);
        assert_eq!(
            mapping.read_volatile::<u32>(page_size + 4).unwrap(),
            0x789abcde
        );
        assert_eq!(
            mapping.read_volatile::<u64>(page_size + 8).unwrap(),
            0x0123456789abcdef
        );
        assert_eq!(mapping.read_plain::<u8>(page_size + 1).unwrap(), 0x12);
        assert_eq!(mapping.read_plain::<u16>(page_size + 2).unwrap(), 0x3456);
        assert_eq!(
            mapping.read_plain::<u32>(page_size + 4).unwrap(),
            0x789abcde
        );
        assert_eq!(
            mapping.read_plain::<u64>(page_size + 8).unwrap(),
            0x0123456789abcdef
        );

        let expected = [
            &[0x12][..],
            &0x3456u16.to_ne_bytes(),
            &0x789abcdeu32.to_ne_bytes(),
            &0x0123456789abcdefu64.to_ne_bytes(),
        ]
        .concat();
        let mut bytes = [0; 15];
        mapping.read_at(page_size + 1, &mut bytes).unwrap();
        assert_eq!(bytes.as_slice(), expected);
    }

    #[test]
    fn test_read_plain_large_object_across_pages() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        let pattern = std::array::from_fn::<_, 17, _>(|i| i as u8);
        mapping.write_at(page_size - 8, &pattern).unwrap();
        assert_eq!(
            mapping.read_plain::<[u8; 17]>(page_size - 8).unwrap(),
            pattern
        );
    }

    #[test]
    fn test_access_bounds_and_empty_ranges() {
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        for offset in [
            mapping.len() - 1,
            mapping.len(),
            mapping.len() + 1,
            usize::MAX,
        ] {
            assert!(matches!(
                mapping.read_at(offset, &mut [0; 2]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_at(offset, &[0; 2]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 2),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.read_volatile::<u16>(offset),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_volatile(offset, &0u16),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.read_plain::<[u8; 17]>(offset),
                Err(SparseMappingError::OutOfBounds)
            ));
        }

        mapping.read_at(mapping.len(), &mut []).unwrap();
        mapping.write_at(mapping.len(), &[]).unwrap();
        mapping.fill_at(mapping.len(), 0, 0).unwrap();
        for offset in [mapping.len() + 1, usize::MAX] {
            assert!(matches!(
                mapping.read_at(offset, &mut []),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_at(offset, &[]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 0),
                Err(SparseMappingError::OutOfBounds)
            ));
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    #[test]
    fn test_unmapped_accesses_return_memory_errors() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();
        mapping.unmap(page_size, page_size).unwrap();

        for offset in [page_size - 1, page_size] {
            assert!(matches!(
                mapping.read_at(offset, &mut [0; 2]),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.write_at(offset, &[0; 2]),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 2),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.read_volatile::<u16>(offset),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.write_volatile(offset, &0u16),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.read_plain::<[u8; 17]>(offset),
                Err(SparseMappingError::Memory(_))
            ));
        }

        mapping.alloc(page_size, page_size).unwrap();
        assert_eq!(mapping.read_plain::<u16>(page_size).unwrap(), 0);
        mapping.write_volatile(page_size, &0x1234u16).unwrap();
        assert_eq!(mapping.read_plain::<u16>(page_size).unwrap(), 0x1234);
    }

    #[test]
    fn test_atomic_slice_shares_mapping_contents() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(page_size + 1, 0xa5, 2).unwrap();

        let slice = mapping.atomic_slice(page_size + 1, 2);
        assert_eq!(slice[0].load(Ordering::Relaxed), 0xa5);
        slice[0].store(0x12, Ordering::Relaxed);
        assert_eq!(slice[1].fetch_add(1, Ordering::Relaxed), 0xa5);
        let mut bytes = [0xff; 4];
        mapping.read_at(page_size, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 0x12, 0xa6, 0]);
    }

    #[test]
    fn test_zero_mapping_rejects_writes() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(page_size).unwrap();
        mapping.map_zero(0, page_size).unwrap();

        let mut bytes = vec![0xff; page_size];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; page_size]);
        assert!(matches!(
            mapping.write_at(0, &[1]),
            Err(SparseMappingError::Memory(_))
        ));
        assert!(matches!(
            mapping.fill_at(0, 1, page_size),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; page_size]);
    }

    #[cfg(unix)]
    #[test]
    fn test_set_writable_preserves_data_and_neighbors() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        mapping.set_writable(page_size, page_size, false).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0xa5);
        assert!(matches!(
            mapping.write_volatile(page_size, &0u8),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.write_volatile(0, &0x12u8).unwrap();
        mapping.set_writable(page_size, page_size, true).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0xa5);
        mapping.write_volatile(page_size, &0x34u8).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0x34);
        assert_eq!(mapping.read_plain::<u8>(0).unwrap(), 0x12);
    }

    #[test]
    fn test_shared_file_offsets_and_handle_lifetime() {
        // Windows section offsets must be aligned to its 64 KB allocation granularity.
        let granularity = SparseMapping::page_size().max(0x10000);
        let original = (0..3 * granularity)
            .map(|i| (i / granularity) as u8)
            .collect::<Vec<_>>();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&original).unwrap();
        let mappable = new_mappable_from_file(&file, true, false).unwrap();

        let mapping = SparseMapping::new(2 * granularity).unwrap();
        mapping
            .map_file(0, granularity, &mappable, 0, false)
            .unwrap();
        mapping
            .map_file(
                granularity,
                granularity,
                &mappable,
                granularity as u64,
                true,
            )
            .unwrap();
        let read_only = SparseMapping::new(granularity).unwrap();
        read_only
            .map_file(0, granularity, &mappable, granularity as u64, false)
            .unwrap();
        // Only drop the file once views of it are mapped. On Windows, temp
        // files are delete-on-close, and the section does not hold a file
        // handle: closing the last file handle while no views exist lets NTFS
        // truncate the file, so later views would read zeros. A mapped view
        // blocks that truncation. See `new_mappable_from_file`.
        drop(file);
        drop(mappable);

        let mut bytes = vec![0xff; 2 * granularity];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, original[..2 * granularity]);
        mapping.write_at(granularity + 7, &[0xaa, 0xbb]).unwrap();
        let mut shared_bytes = vec![0xff; granularity];
        read_only.read_at(0, &mut shared_bytes).unwrap();
        let mut expected = original[granularity..2 * granularity].to_vec();
        expected[7..9].copy_from_slice(&[0xaa, 0xbb]);
        assert_eq!(shared_bytes, expected);
        assert!(matches!(
            read_only.write_at(7, &[0]),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(&bytes[..granularity], &original[..granularity]);
        assert_eq!(&bytes[granularity..], expected);
    }

    #[cfg(unix)]
    #[test]
    fn test_reservation_rejects_invalid_size_and_alignment() {
        let high_bit = 1usize << (usize::BITS - 1);
        for (len, alignment) in [
            (0, 1),
            (SparseMapping::page_size(), 3),
            (usize::MAX, 1),
            (high_bit, high_bit),
        ] {
            assert_eq!(
                SparseMapping::new_with_minimum_alignment(len, alignment)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn test_invalid_mapping_ranges_preserve_contents() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();
        let shmem = alloc_shared_memory(page_size, "invalid-ranges").unwrap();

        for (offset, len) in [
            (1, page_size),
            (0, page_size - 1),
            (mapping.len(), page_size),
            (usize::MAX - page_size + 1, page_size),
            (mapping.len() + page_size, 0),
        ] {
            let invalid_input = std::io::ErrorKind::InvalidInput;
            assert_eq!(
                mapping.alloc(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.map_zero(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.unmap(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.commit(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.decommit(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping
                    .map_file(offset, len, &shmem, 0, true)
                    .unwrap_err()
                    .kind(),
                invalid_input
            );
            #[cfg(unix)]
            assert_eq!(
                mapping.set_writable(offset, len, false).unwrap_err().kind(),
                invalid_input
            );
        }

        for offset in [0, page_size, mapping.len()] {
            assert_eq!(
                mapping
                    .map_file(offset, 0, &shmem, 0, true)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    #[cfg(unix)]
    #[test]
    fn test_zero_length_mapping_operations_preserve_contents() {
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        for offset in [0, mapping.len()] {
            mapping.commit(offset, 0).unwrap();
            mapping.decommit(offset, 0).unwrap();
            #[cfg(target_os = "linux")]
            mapping.madvise_hugepage(offset, 0).unwrap();
            assert_eq!(
                mapping.unmap(offset, 0).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_hugetlb_rejects_invalid_page_sizes() {
        for size in [0, 3, 0x200001] {
            assert_eq!(
                alloc_shared_memory_large_pages(0x200000, "invalid-hugetlb", Some(size), None)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    fn test_with(range_size: usize) {
        let page_size = SparseMapping::page_size();

        let mapping = SparseMapping::new(range_size).unwrap();
        mapping.alloc(page_size, page_size).unwrap();
        let slice = unsafe {
            std::slice::from_raw_parts_mut(mapping.as_ptr().add(page_size).cast::<u8>(), page_size)
        };
        slice.copy_from_slice(&BUF[..page_size]);
        mapping.unmap(page_size, page_size).unwrap();

        mapping.alloc(range_size - page_size, page_size).unwrap();
        let slice = unsafe {
            std::slice::from_raw_parts_mut(
                mapping.as_ptr().add(range_size - page_size).cast::<u8>(),
                page_size,
            )
        };
        slice.copy_from_slice(&BUF[..page_size]);
        mapping.unmap(range_size - page_size, page_size).unwrap();
        drop(mapping);
    }

    #[test]
    fn test_sparse_mapping() {
        test_with(0x100000);
        test_with(0x200000);
        test_with(0x200000 + SparseMapping::page_size());
        test_with(0x40000000);
        test_with(0x40000000 + SparseMapping::page_size());
    }

    #[test]
    fn test_sparse_mapping_minimum_alignment() {
        SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), 0).unwrap_err();

        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), 1).unwrap();
        assert_eq!(mapping.as_ptr().addr() % SparseMapping::page_size(), 0);

        let alignment = 0x10000;
        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), alignment)
                .unwrap();
        assert_eq!(mapping.as_ptr().addr() % alignment, 0);

        // Alignments larger than the allocation granularity are honored on
        // both platforms.
        let alignment = 0x200000;
        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), alignment)
                .unwrap();
        assert_eq!(mapping.as_ptr().addr() % alignment, 0);
    }

    #[test]
    fn test_sparse_mapping_default_alignment() {
        // A small mapping only needs page alignment.
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        assert_eq!(mapping.as_ptr().addr() % SparseMapping::page_size(), 0);

        // Mappings of at least 2 MB are aligned to a 2 MB boundary so that they
        // can back large pages.
        let mapping = SparseMapping::new(0x200000).unwrap();
        assert_eq!(mapping.as_ptr().addr() % 0x200000, 0);

        // Mappings of at least 1 GB are aligned to a 1 GB boundary.
        let mapping = SparseMapping::new(0x40000000).unwrap();
        assert_eq!(mapping.as_ptr().addr() % 0x40000000, 0);
    }

    #[test]
    fn test_overlapping_mappings() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(0x10 * page_size).unwrap();
        mapping.alloc(page_size, 0x4 * page_size).unwrap();
        mapping.alloc(page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x2 * page_size, 0x3 * page_size).unwrap();
        mapping.alloc(0, 0x10 * page_size).unwrap();
        mapping.alloc(0x8 * page_size, 0x8 * page_size).unwrap();
        mapping.unmap(0xc * page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x9 * page_size, 0x4 * page_size).unwrap();
        mapping.unmap(0x3 * page_size, 0xb * page_size).unwrap();

        mapping.alloc(0x5 * page_size, 0x4 * page_size).unwrap();
        mapping.alloc(0x6 * page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x6 * page_size, page_size).unwrap();
        mapping.alloc(0x4 * page_size, 0x3 * page_size).unwrap();

        let shmem = alloc_shared_memory(0x4 * page_size, "test").unwrap();
        mapping
            .map_file(0x5 * page_size, 0x4 * page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x6 * page_size, 0x2 * page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x6 * page_size, page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x4 * page_size, 0x3 * page_size, &shmem, 0, true)
            .unwrap();

        drop(mapping);
    }

    #[test]
    fn test_failed_overlapping_map_file_preserves_existing_sections() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(6 * page_size).unwrap();
        let shmem = alloc_shared_memory(3 * page_size, "orig").unwrap();
        mapping
            .map_file(page_size, 3 * page_size, &shmem, 0, true)
            .unwrap();
        for i in 0..3usize {
            mapping
                .write_at((i + 1) * page_size, &[0xA0 + i as u8; 8])
                .unwrap();
        }

        // A read-only file backing mapped writable fails in the OS mapper.
        let ro_temp = tempfile::NamedTempFile::new().unwrap();
        ro_temp.as_file().set_len(2 * page_size as u64).unwrap();
        let ro_file = std::fs::File::open(ro_temp.path()).unwrap();
        let ro_mappable = new_mappable_from_file(&ro_file, false, false).unwrap();

        // Interior overlap failure (page 2 of pages 1..4).
        mapping
            .map_file(2 * page_size, page_size, &ro_mappable, 0, true)
            .unwrap_err();
        // Overlap + uncovered trailing gap failure (pages 3..5).
        mapping
            .map_file(3 * page_size, 2 * page_size, &ro_mappable, 0, true)
            .unwrap_err();

        let mut buf = [0u8; 8];
        for i in 0..3usize {
            mapping.read_at((i + 1) * page_size, &mut buf).unwrap();
            assert_eq!(buf, [0xA0 + i as u8; 8]);
        }
        // Uncovered gap at page 4 must remain unmapped.
        assert!(mapping.read_at(4 * page_size, &mut buf).is_err());
        // Restored views must remain writable.
        mapping.write_at(2 * page_size, &[0x55; 8]).unwrap();
        mapping.read_at(2 * page_size, &mut buf).unwrap();
        assert_eq!(buf, [0x55; 8]);
    }

    #[cfg(windows)]
    #[test]
    #[should_panic(expected = "protection was modified")]
    fn test_overlapping_map_over_protected_section_panics() {
        use windows_sys::Win32::System::Memory::PAGE_READONLY;

        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        let shmem = alloc_shared_memory(3 * page_size, "orig").unwrap();
        mapping.map_file(0, 3 * page_size, &shmem, 0, true).unwrap();
        mapping.protect(0, page_size, PAGE_READONLY).unwrap();

        let _ = mapping.map_file(page_size, page_size, &shmem, 0, true);
    }

    #[cfg(windows)]
    #[test]
    #[should_panic(expected = "protection was modified")]
    fn test_partial_unmap_of_protected_section_panics() {
        use windows_sys::Win32::System::Memory::PAGE_READONLY;

        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        let shmem = alloc_shared_memory(3 * page_size, "orig").unwrap();
        mapping.map_file(0, 3 * page_size, &shmem, 0, true).unwrap();
        mapping.protect(0, page_size, PAGE_READONLY).unwrap();

        let _ = mapping.unmap(page_size, page_size);
    }

    #[cfg(windows)]
    #[test]
    fn test_whole_unmap_of_protected_section_succeeds() {
        use windows_sys::Win32::System::Memory::PAGE_READONLY;

        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        let shmem = alloc_shared_memory(3 * page_size, "orig").unwrap();
        mapping.map_file(0, 3 * page_size, &shmem, 0, true).unwrap();
        mapping.protect(0, page_size, PAGE_READONLY).unwrap();
        mapping.unmap(0, 3 * page_size).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn test_failed_protect_does_not_block_split_or_overlap() {
        use windows_sys::Win32::System::Memory::PAGE_READWRITE;

        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        let temp = tempfile::NamedTempFile::new().unwrap();
        temp.as_file().set_len(3 * page_size as u64).unwrap();
        let ro_file = std::fs::File::open(temp.path()).unwrap();
        let ro_mappable = new_mappable_from_file(&ro_file, false, false).unwrap();

        mapping
            .map_file(0, 3 * page_size, &ro_mappable, 0, false)
            .unwrap();
        // Raising a read-only section to read-write fails and must not mark
        // the view as having modified protections.
        mapping.protect(0, page_size, PAGE_READWRITE).unwrap_err();

        mapping.unmap(page_size, page_size).unwrap();
        mapping
            .map_file(0, page_size, &ro_mappable, 0, false)
            .unwrap();
    }

    #[test]
    fn test_decommit_zeros_pages() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate and write a pattern.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        mapping.write_at(page_size, &pattern).unwrap();

        // Verify data is present.
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);

        // Decommit the first page.
        mapping.decommit(0, page_size).unwrap();

        // Read it back — should be zeros (on Linux, kernel gives zero pages;
        // on Windows, the page is decommitted so we skip this read there).
        #[cfg(unix)]
        {
            let mut buf = vec![0xFFu8; page_size];
            mapping.read_at(0, &mut buf).unwrap();
            assert!(
                buf.iter().all(|&b| b == 0),
                "decommitted page should be zeros"
            );
        }

        // Second page should still have its data.
        let mut buf2 = vec![0u8; page_size];
        mapping.read_at(page_size, &mut buf2).unwrap();
        assert_eq!(buf2, pattern);
    }

    #[test]
    fn test_commit_after_decommit() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate and write data.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xCDu8; page_size];
        mapping.write_at(0, &pattern).unwrap();

        // Decommit then recommit.
        mapping.decommit(0, page_size).unwrap();
        mapping.commit(0, page_size).unwrap();

        // After recommit, the page should be accessible and zeroed.
        let mut buf = vec![0xFFu8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == 0),
            "recommitted page should be zeros"
        );
    }

    #[test]
    fn test_commit_idempotent() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate (commit) pages.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xEFu8; 4 * page_size];
        mapping.write_at(0, &pattern).unwrap();

        // Commit the same range again — should be a no-op, no error.
        mapping.commit(0, 4 * page_size).unwrap();
        mapping.commit(0, page_size).unwrap();
        mapping.commit(page_size, page_size).unwrap();

        let mut buf = vec![0u8; 4 * page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_madvise_hugepage() {
        let page_size = SparseMapping::page_size();
        let size = 2 * 1024 * 1024;
        let mapping = SparseMapping::new(size).unwrap();
        mapping.alloc(0, size).unwrap();

        mapping.madvise_hugepage(0, size).unwrap();

        // Memory should still work after the madvise.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);

        // Decommit should still zero pages with THP enabled.
        mapping.decommit(0, page_size).unwrap();
        #[cfg(unix)]
        {
            let mut buf = vec![0xFFu8; page_size];
            mapping.read_at(0, &mut buf).unwrap();
            assert!(
                buf.iter().all(|&b| b == 0),
                "decommitted page should be zeros even with THP"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_madvise_hugepage_shared() {
        let page_size = SparseMapping::page_size();
        let size = 2 * 1024 * 1024;
        let shmem = alloc_shared_memory(size, "test-thp").unwrap();
        let mapping = SparseMapping::new(size).unwrap();
        mapping.map_file(0, size, &shmem, 0, true).unwrap();

        mapping.madvise_hugepage(0, size).unwrap();

        // Memory should still work after the madvise.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_alloc_numa_node0() {
        let page_size = SparseMapping::page_size();
        let size = 4 * page_size;
        let mapping = SparseMapping::new(size).unwrap();

        // Allocate with NUMA node 0 (always present).
        #[cfg(unix)]
        {
            mapping.alloc(0, size).unwrap();
            mapping.mbind_at(0, size, 0).unwrap();
        }
        #[cfg(windows)]
        mapping.alloc_numa(0, size, Some(0)).unwrap();

        // Memory should be accessible and writable.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_map_file_numa_node0() {
        let page_size = SparseMapping::page_size();
        let size = 4 * page_size;
        let mapping = SparseMapping::new(size).unwrap();
        let shmem = alloc_shared_memory(size, "test-numa").unwrap();

        // Map with NUMA node 0 (always present).
        #[cfg(unix)]
        {
            mapping.map_file(0, size, &shmem, 0, true).unwrap();
            mapping.mbind_at(0, size, 0).unwrap();
        }
        #[cfg(windows)]
        mapping
            .map_file_numa(0, size, &shmem, 0, true, Some(0))
            .unwrap();

        // Memory should be accessible and writable.
        let pattern = vec![0xCDu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_alloc_numa_invalid_node() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(page_size).unwrap();

        // A very large NUMA node number should fail with an error (not panic).
        let result = cfg_select! {
            unix => {{
                mapping.alloc(0, page_size).unwrap();
                mapping.mbind_at(0, page_size, 99999)
            }}
            windows => mapping.alloc_numa(0, page_size, Some(99999)),
        };
        assert!(result.is_err());
    }
}
