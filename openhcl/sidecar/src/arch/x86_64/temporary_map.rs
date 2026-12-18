// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Code to temporarily map a physical address to a virtual address, during
//! kernel start.

use super::addr_space;
use core::ops::Deref;
use core::ops::DerefMut;
use core::ptr::NonNull;
use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::compiler_fence;
use sidecar_defs::PAGE_SIZE;
use x86defs::Pte;

const PAGE_MASK: usize = PAGE_SIZE - 1;

pub struct Mapper {
    ptr: NonNull<()>,
    pte: NonNull<Pte>,
}

/// A temporary mapping holding a shared or exclusive reference, unmapped on drop.
pub struct TemporaryMap<'a, T>(T, &'a mut Mapper);

impl<T: Deref> Deref for TemporaryMap<'_, T> {
    type Target = T::Target;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: DerefMut> DerefMut for TemporaryMap<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Mapper {
    /// # Safety
    ///
    /// The caller must ensure there is only one `Mapper` for a given
    /// `index` at a time on the current processor.
    pub unsafe fn new(index: usize) -> Self {
        assert!(index < addr_space::TEMPORARY_MAP_PAGES);
        Self {
            pte: NonNull::new(addr_space::temp_ptes().wrapping_add(index)).unwrap(),
            ptr: NonNull::new((addr_space::temporary_map() + index * PAGE_SIZE) as *mut ())
                .unwrap(),
        }
    }

    /// Maps `pa` for shared access until the returned guard is dropped.
    ///
    /// Panics if `T` does not fit in the page containing `pa`, or if `pa` is
    /// not suitably aligned for `T`, or if `T` requires more than page alignment.
    ///
    /// # Safety
    /// `pa` must point to a valid `T` accessible through shared references for
    /// the mapping's lifetime. Mutation requires interior mutability.
    /// Use [`core::mem::MaybeUninit`] for uninitialized objects.
    #[track_caller]
    pub unsafe fn map<T>(&mut self, pa: u64) -> TemporaryMap<'_, &T> {
        let ptr = self.map_ptr::<T>(pa);
        // SAFETY: The caller guarantees a valid, shareable T; map_ptr checks
        // alignment and installs the mapping, which the guard keeps alive.
        TemporaryMap(unsafe { ptr.as_ref() }, self)
    }

    /// Like [`Self::map`], but provides exclusive access.
    ///
    /// # Safety
    /// `pa` must point to a valid `T`, and nothing else may access the object
    /// for the mapping's lifetime.
    #[track_caller]
    pub unsafe fn map_mut<T>(&mut self, pa: u64) -> TemporaryMap<'_, &mut T> {
        let mut ptr = self.map_ptr::<T>(pa);
        // SAFETY: As in map, with exclusive access guaranteed by the caller.
        TemporaryMap(unsafe { ptr.as_mut() }, self)
    }

    #[track_caller]
    fn map_ptr<T>(&mut self, pa: u64) -> NonNull<T> {
        let offset = pa as usize & PAGE_MASK;
        assert!(
            align_of::<T>() <= PAGE_SIZE,
            "mapped type alignment exceeds page size"
        );
        assert!(offset + size_of::<T>() <= PAGE_SIZE);
        assert!(offset.is_multiple_of(align_of::<T>()));
        let pte = Pte::new()
            .with_address(pa & !(PAGE_MASK as u64))
            .with_present(true)
            .with_read_write(true);
        // SAFETY: The mapper uniquely owns this valid PTE slot. Volatile
        // accesses account for the MMU observing and updating its A/D bits.
        unsafe {
            assert!(!self.pte.as_ptr().read_volatile().present());
            self.pte.as_ptr().write_volatile(pte);
        }
        compiler_fence(SeqCst);
        NonNull::new(self.ptr.as_ptr().wrapping_byte_add(offset).cast()).unwrap()
    }
}

impl<T> Drop for TemporaryMap<'_, T> {
    fn drop(&mut self) {
        compiler_fence(SeqCst);
        // SAFETY: The mapper uniquely owns this valid PTE slot. Clearing it
        // and invalidating the mapping cannot affect any live references,
        // since references to the mapping borrow `self`.
        unsafe {
            self.1.pte.as_ptr().write_volatile(Pte::new());
            core::arch::asm! {
                "invlpg [{0}]",
                in(reg) self.1.ptr.as_ptr(),
            }
        }
    }
}
