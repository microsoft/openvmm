// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Local map and limited virtual address space manipulation support for the
//! bootshim.

//! Certain configurations of the bootshim need the ability to map in arbitrary
//! GPAs to process their contents in various ways. Additionally, certain VAs
//! need to be made host visible for certain periods of time. This module
//! provides the necessary support for manipulating the paging structures
//! involved.

use crate::single_threaded::SingleThreaded;
use core::arch::asm;
use core::cell::Cell;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;
use core::sync::atomic::compiler_fence;
use hvdef::HV_PAGE_SIZE;
use memory_range::MemoryRange;
use x86defs::LargePde;
use x86defs::Pte;
use x86defs::X64_LARGE_PAGE_SIZE;
use x86defs::tdx::TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

pub const X64_PTE_CONFIDENTIAL: u64 = 1 << 51;

pub const PAGE_TABLE_ENTRY_COUNT: usize = 512;

pub const X64_PAGE_SHIFT: u64 = 12;
pub const X64_PTE_BITS: u64 = 9;

/// A page table entry. Entries are accessed atomically through shared
/// references, since the processor may update them concurrently (e.g., to set
/// the accessed and dirty bits).
#[derive(Debug, IntoBytes, KnownLayout, FromBytes)]
#[repr(transparent)]
pub struct PageTableEntry {
    entry: AtomicU64,
}
#[derive(Debug, Copy, Clone)]
pub enum PageTableEntryType {
    Leaf2MbPage(u64),
}

impl PageTableEntry {
    fn write_pte(&self, val: u64) {
        self.entry.store(val, Ordering::SeqCst);
    }

    fn read_pte(&self) -> u64 {
        self.entry.load(Ordering::Relaxed)
    }

    /// Set an AMD64 PDE to either represent a leaf 2MB page or PDE.
    /// This sets the PTE to preset, accessed, dirty, read write execute.
    pub fn set_entry(&self, entry_type: PageTableEntryType, confidential: bool) {
        let mut entry = match entry_type {
            PageTableEntryType::Leaf2MbPage(address) => {
                // Leaf entry, set like UEFI does for 2MB pages. Must be 2MB aligned.
                assert!(address.is_multiple_of(X64_LARGE_PAGE_SIZE));
                LargePde::from_bits(address)
                    .with_present(true)
                    .with_accessed(true)
                    .with_read_write(true)
                    .with_large_page(true)
                    .with_dirty(true)
                    .into_bits()
            }
        };
        if confidential {
            entry |= X64_PTE_CONFIDENTIAL;
        }

        self.write_pte(entry);
    }

    pub fn is_present(&self) -> bool {
        Pte::from_bits(self.read_pte()).present()
    }

    pub fn is_large_page(&self) -> bool {
        LargePde::from_bits(self.read_pte()).large_page()
    }

    pub fn get_addr(&self) -> u64 {
        Pte::from_bits(self.read_pte()).address() & !X64_PTE_CONFIDENTIAL
    }

    pub fn clear(&self) {
        self.write_pte(0);
    }

    /// Check the TDX shared bit on a page table entry
    pub fn tdx_is_shared(&self) -> bool {
        let val = self.read_pte();
        val & TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT == TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT
    }

    /// Set the TDX shared bit on a page table entry
    pub fn tdx_set_shared(&self) {
        let mut val = self.read_pte();
        val |= TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT;
        self.write_pte(val);
    }

    /// Unset the TDX shared bit on a page table entry
    pub fn tdx_set_private(&self) {
        let mut val = self.read_pte();
        val &= !TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT;
        self.write_pte(val);
    }
}

#[repr(C)]
#[derive(Debug, IntoBytes, KnownLayout, FromBytes)]
pub struct PageTable {
    entries: [PageTableEntry; PAGE_TABLE_ENTRY_COUNT],
}

impl PageTable {
    /// Treat this page table as a page table of a given level, and locate the
    /// entry corresponding to a va.
    pub fn entry(&self, gva: u64, level: u8) -> &PageTableEntry {
        let index = get_amd64_pte_index(gva, level as u64) as usize;
        &self.entries[index]
    }
}

/// Get an AMD64 PTE index based on page table level.
fn get_amd64_pte_index(gva: u64, page_map_level: u64) -> u64 {
    let index = gva >> (X64_PAGE_SHIFT + page_map_level * X64_PTE_BITS);
    index & ((1 << X64_PTE_BITS) - 1)
}

/// Local Map. Provides a VA region where arbitrary physical addresses can be
/// mapped into the virtual address space on the current processor.
pub struct LocalMap<'a> {
    pde: &'a PageTableEntry,
    va: u64,
}

impl<'a> LocalMap<'a> {
    /// Maps in a contiguous page range into the local VA space.
    /// `range` specifies the address range to map.
    /// `confidential` indicates whether a confidential mapping is required.
    ///
    /// Establishing a mapping doesn't imply that the memory is accessible:
    /// PVALIDATE needs the address even for unaccepted pages.
    /// Panics if the range crosses a 2MB boundary.
    pub fn map_pages<'b>(
        &'b mut self,
        range: MemoryRange,
        confidential: bool,
    ) -> LocalMapMapping<'b> {
        let offset = range.start() % X64_LARGE_PAGE_SIZE;
        assert!(offset + range.len() <= X64_LARGE_PAGE_SIZE, "{range}");

        let aligned_gpa = range.start() - offset;
        assert!(!self.pde.is_present());
        self.pde
            .set_entry(PageTableEntryType::Leaf2MbPage(aligned_gpa), confidential);
        let va = self.va + offset;
        // Prevent the compiler from moving any subsequent accesses to the local mapped pages to before
        // the mapping has actually been established in the page tables.
        compiler_fence(Ordering::SeqCst);
        LocalMapMapping {
            va,
            len: range.len() as usize,
            local_map: self,
        }
    }
}

/// A live mapping created by [`LocalMap::map_pages`]. The mapping is removed
/// when this is dropped.
pub struct LocalMapMapping<'a> {
    va: u64,
    len: usize,
    local_map: &'a LocalMap<'a>,
}

impl LocalMapMapping<'_> {
    pub fn address(&self) -> u64 {
        self.va
    }

    /// # Safety
    /// The mapped range must be readable and writable, private, and not
    /// accessed through any other mapping while the borrow is live.
    pub unsafe fn data_mut(&mut self) -> &mut [u8] {
        // SAFETY: The caller guarantees exclusive access. The range fits
        // within the 2MB window, which stays mapped until `self` is dropped.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.len) }
    }

    /// # Safety
    /// The mapped range must be accessible as host-shared RAM and not
    /// otherwise in use by the boot shim.
    pub unsafe fn data_atomic(&self) -> &[AtomicU64] {
        // SAFETY: The mapping is page-aligned and page-sized, remains live
        // for this borrow and, by the caller's guarantee, is accessible.
        // Atomic loads allow the host to modify the data concurrently.
        unsafe { core::slice::from_raw_parts(self.va as *const AtomicU64, self.len / 8) }
    }
}

impl Drop for LocalMapMapping<'_> {
    fn drop(&mut self) {
        unmap_page_helper(self.local_map);
    }
}

fn unmap_page_helper(local_map: &LocalMap<'_>) {
    // All accesses to the local map must complete before clearing the PTE.
    compiler_fence(Ordering::SeqCst);
    local_map.pde.clear();
    let va = local_map.va;
    // SAFETY: `invlpg` only invalidates the TLB entries for the local map VA,
    // whose PDE was just cleared. No references to the local map VA region
    // are live.
    unsafe {
        asm!("invlpg [{0}]", in(reg) va);
    }
}

/// Returns a reference to the page table page located at the specified physical
/// address.
///
/// # Safety
/// Caller ensures that the specified address is actually that of an identity
/// mapped page table, which is only accessed through [`PageTable`] references
/// (or by the processor) for the rest of the boot loader's execution.
unsafe fn page_table_at_address(address: u64) -> &'static PageTable {
    // SAFETY: Guaranteed by caller. Page tables are page aligned, and
    // `PageTable` consists of atomics that are valid for any bit pattern and
    // allow concurrent modification through shared references.
    unsafe { &*(address as *const PageTable) }
}

/// Returns a reference to the PDE corresponding to a virtual address.
///
/// # Safety
///
/// This routine requires the caller to ensure that the VA is a valid one for which the paging
/// hierarchy was configured by the file loader (the page directory must exist). If this is not
/// true this routine will panic rather than corrupt the address space.
unsafe fn get_pde_for_va(va: u64) -> &'static PageTableEntry {
    let mut page_table_base: u64;

    // SAFETY: Reading CR3 has no side effects. CR3 points to the PML4 of the
    // loader-built, identity-mapped page tables, which are only accessed
    // through this module (or by the processor). The caller guarantees that
    // the paging hierarchy for `va` exists, and each entry is checked to be
    // present.
    unsafe {
        asm!("mov {0}, cr3", out(reg) page_table_base);
        let pml4 = page_table_at_address(page_table_base);
        let entry = pml4.entry(va, 3);
        assert!(entry.is_present());
        let pdpt = page_table_at_address(entry.get_addr());
        let entry = pdpt.entry(va, 2);
        assert!(entry.is_present());
        let pd = page_table_at_address(entry.get_addr());
        pd.entry(va, 1)
    }
}

static LOCAL_MAP_INITIALIZED: SingleThreaded<Cell<bool>> = SingleThreaded(Cell::new(false));

/// Initializes the local map. This function should only be called once.
/// It returns a LocalMap structure with a static lifetime.
/// `va` is the virtual address of the local map region. It must be 2MB aligned.
///
/// # Safety
///
/// `va` must be the 2MB local map region reserved in the loader-built page
/// tables, which must not be used by anything else.
pub unsafe fn init_local_map(va: u64) -> LocalMap<'static> {
    assert!(va.is_multiple_of(X64_LARGE_PAGE_SIZE));

    assert!(!LOCAL_MAP_INITIALIZED.replace(true));
    // SAFETY: The caller guarantees that `va` is the local map region, whose
    // paging hierarchy was built by the file loader.
    let entry = unsafe { get_pde_for_va(va) };
    assert!(entry.is_present() && entry.is_large_page());
    let local_map = LocalMap { pde: entry, va };

    unmap_page_helper(&local_map);
    local_map
}

/// A page used for TDX hypercalls
/// This wrapper assures that the page is a large page, present in the
/// paging hierarchy, aligned to 2MB, and shared with the hypervisor
pub struct TdxHypercallPage(u64);

impl TdxHypercallPage {
    /// Validate that a virtual address is present in the paging hierarchy,
    /// and that it is a large page
    ///
    /// # Safety
    /// The caller ensures that the input is the virtual address of a 2MB,
    /// identity-mapped page with a loader-built paging hierarchy, which has
    /// been shared with the hypervisor and is reserved for hypercall I/O.
    pub unsafe fn new(va: u64) -> Self {
        // SAFETY: The caller guarantees a loader-built hierarchy for `va`.
        let entry = unsafe { get_pde_for_va(va) };
        assert!(entry.is_present() && entry.is_large_page());
        assert!(va.is_multiple_of(X64_LARGE_PAGE_SIZE));
        assert!(entry.tdx_is_shared());
        TdxHypercallPage(va)
    }

    /// Returns the VA of the large page containing the I/O buffers
    pub fn base(&self) -> u64 {
        self.0
    }

    /// Returns the VA of the hypercall input buffer
    pub fn input(&self) -> u64 {
        self.0
    }

    /// Writes the hypercall header without borrowing host-visible memory
    /// exclusively.
    pub fn write_input(&self, bytes: &[u8]) {
        assert!(bytes.len() <= HV_PAGE_SIZE as usize);
        // SAFETY: `new` reserves this mapped page for hypercall I/O until it
        // is unshared. Atomic stores allow concurrent access by the host.
        let input =
            unsafe { core::slice::from_raw_parts(self.input() as *const AtomicU8, bytes.len()) };
        for (dst, &byte) in input.iter().zip(bytes) {
            dst.store(byte, Ordering::Relaxed);
        }
    }

    /// Returns the VA of the hypercall output buffer
    pub fn output(&self) -> u64 {
        self.0 + HV_PAGE_SIZE
    }
}

/// Set the shared bit in the PDE of a large page for a given VA.
///
/// # Safety
/// The va must be that of a present 2MB page with a loader-built paging
/// hierarchy, and the caller must ensure it is safe to share with the
/// hypervisor (in particular, that it does not contain memory in use by Rust
/// code).
pub unsafe fn tdx_share_large_page(va: u64) {
    // SAFETY: The caller guarantees that the paging hierarchy for `va` exists.
    let entry = unsafe { get_pde_for_va(va) };
    entry.tdx_set_shared();
}

/// Clear the shared bit in the PDE of the local map for a given VA.
pub fn tdx_unshare_large_page(va: TdxHypercallPage) {
    // SAFETY: The va passed in is guaranteed by the type to be a present large page,
    // which is shared with the hypervisor
    let entry = unsafe { get_pde_for_va(va.base()) };
    entry.tdx_set_private();
}
