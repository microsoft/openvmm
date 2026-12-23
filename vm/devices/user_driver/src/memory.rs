// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Traits and types for sharing host memory with the device.

use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// The 4KB page size used by user-mode devices.
pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SIZE32: u32 = 4096;
pub const PAGE_SIZE64: u64 = PAGE_SIZE as u64;

/// A mapped buffer that can be accessed by the host or the device.
///
/// # Safety
/// The implementor must ensure that the VA region from `base()..base() + len()`
/// is non-null and remains mapped, readable, and writable for the lifetime of
/// the object, that `base()` and `len()` always return the same values, and
/// that the region is never accessed through non-atomic Rust references (it is
/// shared with the device and accessed via [`MemoryBlock`]'s mapped I/O
/// operations or atomic bytes).
pub unsafe trait MappedDmaTarget: Send + Sync {
    /// The virtual address of the mapped memory.
    fn base(&self) -> *const u8;

    /// The length of the buffer in bytes.
    fn len(&self) -> usize;

    /// 4KB page numbers used to refer to the memory when communicating with the
    /// device.
    fn pfns(&self) -> &[u64];

    /// The pfn_bias on confidential platforms (aka vTOM) applied to PFNs in [`Self::pfns()`],
    fn pfn_bias(&self) -> u64;

    /// Returns a view of a subset of the buffer.
    ///
    /// Returns `None` if the default implementation should be used.
    ///
    /// This should not be implemented except by internal implementations.
    #[doc(hidden)]
    fn view(&self, offset: usize, len: usize) -> Option<MemoryBlock> {
        let _ = (offset, len);
        None
    }
}

struct RestrictedView {
    mem: Arc<dyn MappedDmaTarget>,
    len: usize,
    offset: usize,
}

impl RestrictedView {
    /// Wraps `mem` and provides a restricted view of it.
    fn new(mem: Arc<dyn MappedDmaTarget>, offset: usize, len: usize) -> Self {
        let mem_len = mem.len();
        assert!(mem_len >= offset && mem_len - offset >= len);
        Self { len, offset, mem }
    }
}

// SAFETY: Passing through to the underlying impl after restricting the bounds
// (which were validated in `new`).
unsafe impl MappedDmaTarget for RestrictedView {
    fn base(&self) -> *const u8 {
        // In bounds of `mem`'s region, as verified in `new`.
        self.mem.base().wrapping_add(self.offset)
    }

    fn len(&self) -> usize {
        self.len
    }

    fn pfns(&self) -> &[u64] {
        let start = self.offset / PAGE_SIZE;
        let count = (self.base().addr() % PAGE_SIZE + self.len + 0xfff) / PAGE_SIZE;
        let pages = self.mem.pfns();
        &pages[start..][..count]
    }

    fn pfn_bias(&self) -> u64 {
        self.mem.pfn_bias()
    }

    fn view(&self, offset: usize, len: usize) -> Option<MemoryBlock> {
        // Keep nested views within this view, not just within `mem`.
        assert!(self.len >= offset && self.len - offset >= len);
        Some(MemoryBlock::new(RestrictedView::new(
            self.mem.clone(),
            self.offset.strict_add(offset),
            len,
        )))
    }
}

/// A DMA target.
#[derive(Clone)]
pub struct MemoryBlock {
    base: *const u8,
    len: usize,
    mem: Arc<dyn MappedDmaTarget>,
}

impl std::fmt::Debug for MemoryBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBlock")
            .field("base", &self.base)
            .field("len", &self.len)
            .field("pfns", &self.pfns())
            .field("pfn_bias", &self.pfn_bias())
            .finish()
    }
}

// SAFETY: The inner MappedDmaTarget is Send + Sync, so a view of it is too.
unsafe impl Send for MemoryBlock {}
// SAFETY: The inner MappedDmaTarget is Send + Sync, so a view of it is too.
unsafe impl Sync for MemoryBlock {}

impl MemoryBlock {
    /// Creates a new memory block backed by `mem`.
    pub fn new<T: 'static + MappedDmaTarget>(mem: T) -> Self {
        // Query the region only after `mem` has reached its final location, so
        // that the pointer stays valid even if `mem` owns the memory through a
        // `Box` (moving which would invalidate earlier pointers).
        let mem = Arc::new(mem);
        Self {
            base: mem.base(),
            len: mem.len(),
            mem,
        }
    }

    /// Returns a view of a subset of the buffer.
    pub fn subblock(&self, offset: usize, len: usize) -> Self {
        match self.mem.view(offset, len) {
            Some(view) => view,
            None => Self::new(RestrictedView::new(self.mem.clone(), offset, len)),
        }
    }

    /// Get the base address of the buffer.
    pub fn base(&self) -> *const u8 {
        self.base
    }

    /// Gets the length of the buffer in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Gets the PFNs of the underlying memory.
    pub fn pfns(&self) -> &[u64] {
        self.mem.pfns()
    }

    /// Gets the pfn_bias of the underlying memory.
    pub fn pfn_bias(&self) -> u64 {
        self.mem.pfn_bias()
    }

    /// Returns true if the PFNs are contiguous.
    ///
    /// TODO: Fallback allocations are here for now, but we should eventually
    /// allow the caller to require these. See `DmaClient::allocate_dma_buffer`.
    pub fn contiguous_pfns(&self) -> bool {
        for [curr, next] in self.pfns().array_windows() {
            if *curr + 1 != *next {
                return false;
            }
        }

        true
    }

    /// Gets the buffer as an atomic slice.
    pub fn as_slice(&self) -> &[AtomicU8] {
        // SAFETY: Per the `MappedDmaTarget` contract, `base..base + len` (as
        // captured from `mem`) is non-null, mapped readable and writable while
        // `mem` (owned by `self`) is alive, with no ordinary Rust references.
        // `AtomicU8` has the size and alignment of `u8` and permits the shared
        // mutation that the device and other threads perform.
        unsafe { std::slice::from_raw_parts(self.base.cast(), self.len) }
    }

    fn checked_ptr(&self, offset: usize, len: usize) -> *mut u8 {
        assert!(offset <= self.len && len <= self.len - offset);
        self.base.wrapping_add(offset).cast_mut()
    }

    /// Loads an aligned DMA control word with sequential consistency.
    pub fn load_u32(&self, offset: usize) -> u32 {
        let src = self.checked_ptr(offset, size_of::<u32>());
        // SAFETY: The checked word is in the live DMA mapping.
        unsafe { trycopy::try_atomic_load_u32(src.cast()) }.expect("DMA control load failed")
    }

    /// Stores an aligned DMA control word with sequential consistency.
    pub fn store_u32(&self, offset: usize, value: u32) {
        let dst = self.checked_ptr(offset, size_of::<u32>());
        // SAFETY: The checked word is in the writable DMA mapping with no ordinary Rust references.
        unsafe { trycopy::try_atomic_store_u32(dst.cast(), value) }
            .expect("DMA control store failed")
    }

    /// Loads an aligned DMA word with acquire ordering.
    pub fn load_acquire_u64(&self, offset: usize) -> u64 {
        let src = self.checked_ptr(offset, size_of::<u64>());
        // SAFETY: The checked word is in the live DMA mapping.
        unsafe { trycopy::try_atomic_load_u64(src.cast()) }.expect("DMA word load failed")
    }

    /// Reads from the buffer into `data`. The device may change the contents
    /// during the copy; synchronize via the device protocol, not the copy.
    pub fn read_at(&self, offset: usize, data: &mut [u8]) {
        let src = self.checked_ptr(offset, data.len());
        // SAFETY: The checked DMA range stays mapped and data is exclusive.
        unsafe { trycopy::try_copy(src, data.as_mut_ptr(), data.len()) }.expect("DMA read failed");
    }

    /// Reads an object at `offset`, using a single load for 1, 2, 4 or 8 bytes.
    pub fn read_obj<T: FromBytes + Immutable + KnownLayout>(&self, offset: usize) -> T {
        let src = self.checked_ptr(offset, size_of::<T>());
        // SAFETY: The checked DMA range stays mapped and T accepts all bit patterns.
        unsafe { trycopy::try_read_volatile(src.cast()) }.expect("DMA read failed")
    }

    /// Writes into the buffer from `data`.
    pub fn write_at(&self, offset: usize, data: &[u8]) {
        let dst = self.checked_ptr(offset, data.len());
        // SAFETY: The checked DMA range stays writable without non-atomic references.
        unsafe { trycopy::try_copy(data.as_ptr(), dst, data.len()) }.expect("DMA write failed");
    }

    /// Writes an object at `offset`, using a single store for 1, 2, 4 or 8 bytes.
    pub fn write_obj<T: IntoBytes + Immutable + KnownLayout>(&self, offset: usize, data: &T) {
        let dst = self.checked_ptr(offset, size_of::<T>());
        // SAFETY: The checked DMA range stays writable and T has no padding.
        unsafe { trycopy::try_write_volatile(dst.cast(), data) }.expect("DMA write failed");
    }

    /// Zeroes `len` bytes in the buffer starting at `offset`.
    pub fn write_zeros(&self, offset: usize, len: usize) {
        let dst = self.checked_ptr(offset, len);
        // SAFETY: The checked DMA range stays writable without non-atomic references.
        unsafe { trycopy::try_write_bytes(dst, 0, len) }.expect("DMA zero failed");
    }

    /// Returns the offset of the beginning of the buffer in the first page
    /// returned by [`Self::pfns`].
    pub fn offset_in_page(&self) -> u32 {
        self.base.addr() as u32 % PAGE_SIZE as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[repr(C, align(4096))]
    struct Page([AtomicU8; PAGE_SIZE]);

    /// Page-aligned heap memory with fake PFNs.
    struct HeapDmaTarget {
        pages: Box<[Page]>,
        pfns: Vec<u64>,
    }

    impl HeapDmaTarget {
        fn new(pfns: Vec<u64>) -> Self {
            let pages = pfns
                .iter()
                .map(|_| Page([const { AtomicU8::new(0) }; PAGE_SIZE]))
                .collect();
            Self { pages, pfns }
        }
    }

    // SAFETY: The boxed pages are a non-null, readable and writable heap
    // allocation with a fixed address that lives as long as `self`, and they
    // are only accessed through atomics.
    unsafe impl MappedDmaTarget for HeapDmaTarget {
        fn base(&self) -> *const u8 {
            self.pages.as_ptr().cast()
        }

        fn len(&self) -> usize {
            self.pages.len() * PAGE_SIZE
        }

        fn pfns(&self) -> &[u64] {
            &self.pfns
        }

        fn pfn_bias(&self) -> u64 {
            0
        }
    }

    #[test]
    fn subblock_views_share_memory_and_pfns() {
        let block = MemoryBlock::new(HeapDmaTarget::new(vec![10, 20, 30]));
        let sub = block.subblock(0x1800, 0x1000);
        assert_eq!(sub.len(), 0x1000);
        assert_eq!(sub.base(), block.base().wrapping_add(0x1800));
        assert_eq!(sub.offset_in_page(), 0x800);
        assert_eq!(sub.pfns(), &[20, 30]);

        sub.write_obj(0xffc, &0x1234_5678u32);
        assert_eq!(block.read_obj::<u32>(0x27fc), 0x1234_5678);
        block.write_at(0x1800, &[1, 2, 3]);
        let mut buf = [0; 3];
        sub.read_at(0, &mut buf);
        assert_eq!(buf, [1, 2, 3]);

        // A view of a view accumulates offsets against the original block.
        let nested = sub.subblock(0x10, 0x20);
        assert_eq!(nested.base(), block.base().wrapping_add(0x1810));
        assert_eq!(nested.pfns(), &[20]);
        // Fill the view and one guard byte on each side, then check that only
        // the view is cleared.
        block.write_at(0x180f, &[0xff; 0x22]);
        nested.write_zeros(0, 0x20);
        let bytes: Vec<u8> = block.as_slice()[0x180f..0x1831]
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect();
        let mut expected = [0; 0x22];
        expected[0] = 0xff;
        expected[0x21] = 0xff;
        assert_eq!(bytes, expected);
        assert_eq!(block.as_slice()[0x1800].load(Ordering::Relaxed), 1);

        // Empty views at the end are allowed.
        assert_eq!(block.subblock(0x3000, 0).len(), 0);
    }

    #[test]
    #[should_panic]
    fn subblock_past_end_panics() {
        let block = MemoryBlock::new(HeapDmaTarget::new(vec![10, 20, 30]));
        block.subblock(0x2000, 0x1001);
    }

    #[test]
    #[should_panic]
    fn nested_subblock_past_end_panics() {
        let block = MemoryBlock::new(HeapDmaTarget::new(vec![10, 20, 30]));
        block.subblock(0x1000, 0x1000).subblock(0x800, 0x801);
    }
}
