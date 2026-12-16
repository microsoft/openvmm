// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use core::alloc::GlobalAlloc;
use core::cell::RefCell;

use linked_list_allocator::LockedHeap;
use spin::Mutex;
use uefi::allocator::Allocator;
use uefi::boot;
use uefi::boot::AllocateType;
use uefi::boot::MemoryType;

pub const SIZE_1MB: usize = 1024 * 1024;
const PAGE_SIZE: usize = 4096;

#[global_allocator]
pub static ALLOCATOR: MemoryAllocator = MemoryAllocator {
    use_locked_heap: Mutex::new(RefCell::new(false)),
    locked_heap: LockedHeap::empty(),
    uefi_allocator: Allocator {},
};

pub struct MemoryAllocator {
    use_locked_heap: Mutex<RefCell<bool>>,
    locked_heap: LockedHeap,
    uefi_allocator: Allocator,
}

// SAFETY: `alloc` forwards to the active allocator, and `dealloc` returns each
// block to the allocator that produced it: blocks inside the capped heap go to
// the heap, and all others came from the UEFI allocator before the switch. Both
// inner allocators implement `GlobalAlloc`, so their blocks meet its contract.
// The default `alloc_zeroed` and `realloc` use these two methods.
unsafe impl GlobalAlloc for MemoryAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // SAFETY: The caller guarantees that `layout` has a non-zero size.
        unsafe { self.get_allocator().alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: The caller guarantees that `alloc` returned `ptr` for
        // `layout`, so the allocator that owns `ptr` allocated it with
        // `layout`.
        unsafe { self.owner(ptr).dealloc(ptr, layout) };
    }
}

impl MemoryAllocator {
    /// Switches future allocations to a capped heap of `size` MiB. Returns
    /// `false` if allocating the heap fails or the heap is already in use.
    pub fn switch_to_capped_heap(&self, size: usize) -> bool {
        if *self.use_locked_heap.lock().borrow() {
            return false;
        }
        let pages = ((SIZE_1MB * size) / 4096) + 1;
        let size = pages * 4096;
        let mem: Result<core::ptr::NonNull<u8>, uefi::Error> = boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::BOOT_SERVICES_DATA,
            pages,
        );
        if mem.is_err() {
            return false;
        }
        let ptr = mem.unwrap().as_ptr();
        // SAFETY: UEFI just allocated these `size` bytes, which nothing else
        // uses and which are never freed. The heap is still empty, because
        // the check above makes this run at most once.
        unsafe { self.locked_heap.lock().init(ptr, size) };
        *self.use_locked_heap.lock().borrow_mut() = true;
        true
    }

    #[expect(dead_code)]
    pub fn get_page_aligned_memory(&self, size: usize) -> *mut u8 {
        let pages = ((SIZE_1MB * size) / PAGE_SIZE) + 1;
        let mem: Result<core::ptr::NonNull<u8>, uefi::Error> = boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::BOOT_SERVICES_DATA,
            pages,
        );
        if mem.is_err() {
            return core::ptr::null_mut();
        }
        mem.unwrap().as_ptr()
    }

    fn get_allocator(&self) -> &dyn GlobalAlloc {
        if *self.use_locked_heap.lock().borrow() {
            &self.locked_heap
        } else {
            &self.uefi_allocator
        }
    }

    /// Returns the allocator that allocated `ptr`.
    fn owner(&self, ptr: *mut u8) -> &dyn GlobalAlloc {
        let heap = self.locked_heap.lock();
        if (heap.bottom()..heap.top()).contains(&ptr) {
            &self.locked_heap
        } else {
            &self.uefi_allocator
        }
    }
}
