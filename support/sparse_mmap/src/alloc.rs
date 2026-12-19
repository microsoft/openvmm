// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Memory functionality that needs a refactor.

cfg_select! {
    unix => {
        use unix as sys;
    }
    windows => {
        use windows as sys;
    }
}

use std::ops::Deref;
use std::ops::DerefMut;
use std::slice;
use std::sync::atomic::AtomicU8;

/// An owned, committed, read-write allocation of `size` bytes.
///
/// Invariant: `ptr` is the non-null base of a live allocation of `size` bytes
/// returned by `sys::alloc`, which is only freed on drop.
#[derive(Debug)]
pub struct Allocation {
    ptr: *mut u8,
    size: usize,
    _dummy: std::marker::PhantomData<[u8]>,
}

// SAFETY: `Allocation` uniquely owns its memory, like a `Box<[u8]>`, and only
// allows mutation through `&mut self`, so it can be sent between threads.
unsafe impl Send for Allocation {}
// SAFETY: `&Allocation` only allows shared, read-only access to the bytes (or
// atomic access via `SharedMem`), like a `&[u8]`.
unsafe impl Sync for Allocation {}

impl Allocation {
    pub fn new(size: usize) -> Result<Self, std::io::Error> {
        let ptr = sys::alloc(size)?;
        Ok(Allocation {
            ptr,
            size,
            _dummy: std::marker::PhantomData,
        })
    }
}

impl DerefMut for Allocation {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: by the type invariant, `ptr` points to `size` committed,
        // initialized (zero-filled by the OS) bytes owned by `self`, and
        // `&mut self` guarantees exclusive access for the returned lifetime.
        unsafe { slice::from_raw_parts_mut(self.ptr, self.size) }
    }
}

impl Deref for Allocation {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: by the type invariant, `ptr` points to `size` committed,
        // initialized bytes owned by `self`, which can only be mutated through
        // `&mut self`, so they are not mutated for the returned lifetime.
        unsafe { slice::from_raw_parts(self.ptr, self.size) }
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: by the type invariant, `ptr` and `size` describe a live
        // allocation from `sys::alloc`, which is freed only here, and no
        // borrows of it can outlive `self`.
        unsafe {
            sys::free(self.ptr, self.size);
        }
    }
}

#[derive(Debug)]
pub struct SharedMem {
    alloc: Allocation,
}

impl SharedMem {
    pub fn new(alloc: Allocation) -> Self {
        SharedMem { alloc }
    }
}

impl Deref for SharedMem {
    type Target = [AtomicU8];

    fn deref(&self) -> &Self::Target {
        // SAFETY: by `Allocation`'s invariant, `ptr` points to `size`
        // initialized bytes owned by `self.alloc`. `SharedMem` never exposes
        // `&mut` access to them, so viewing them as `AtomicU8` (same size,
        // alignment, and validity as `u8`) for the returned lifetime is sound.
        unsafe { slice::from_raw_parts(self.alloc.ptr as *const AtomicU8, self.alloc.size) }
    }
}

#[cfg(windows)]
mod windows {
    use std::ptr;
    use windows_sys::Win32::System::Memory::MEM_COMMIT;
    use windows_sys::Win32::System::Memory::MEM_RELEASE;
    use windows_sys::Win32::System::Memory::MEM_RESERVE;
    use windows_sys::Win32::System::Memory::PAGE_READWRITE;
    use windows_sys::Win32::System::Memory::VirtualAlloc;
    use windows_sys::Win32::System::Memory::VirtualFree;

    pub fn alloc(size: usize) -> std::io::Result<*mut u8> {
        // SAFETY: allocating a new region at a system-chosen address does not
        // affect any existing memory.
        let ptr = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(ptr.cast::<u8>())
    }

    /// # Safety
    ///
    /// `ptr` must have been returned by [`alloc`] and not yet freed, and no
    /// references to the allocation may be used afterwards.
    pub unsafe fn free(ptr: *mut u8, _size: usize) {
        // SAFETY: the caller guarantees `ptr` is the base of a live allocation
        // from `VirtualAlloc` that is no longer in use.
        let ret = unsafe { VirtualFree(ptr.cast(), 0, MEM_RELEASE) };
        assert!(ret != 0);
    }
}

#[cfg(unix)]
mod unix {
    use std::ptr;

    pub fn alloc(size: usize) -> std::io::Result<*mut u8> {
        // SAFETY: mapping new anonymous memory at a kernel-chosen address does
        // not affect any existing memory.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(ptr.cast::<u8>())
    }

    /// # Safety
    ///
    /// `ptr` must have been returned by [`alloc`] with the same `size` and not
    /// yet freed, and no references to the allocation may be used afterwards.
    pub unsafe fn free(ptr: *mut u8, size: usize) {
        // SAFETY: the caller guarantees `ptr..ptr + size` is a live mapping
        // from `mmap` that is no longer in use.
        let ret = unsafe { libc::munmap(ptr.cast::<libc::c_void>(), size) };
        assert!(ret == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    #[test]
    fn test_allocation_contents_shared_through_atomic_view() {
        let mut allocation = Allocation::new(4096).unwrap();
        assert!(allocation.iter().all(|&b| b == 0));
        allocation[7..9].copy_from_slice(&[0x12, 0x34]);
        assert_eq!(&allocation[7..9], &[0x12, 0x34]);

        let shared = SharedMem::new(allocation);
        assert_eq!(shared[7].load(Ordering::Relaxed), 0x12);
        assert_eq!(shared[8].fetch_add(1, Ordering::Relaxed), 0x34);
        assert_eq!(shared[8].load(Ordering::Relaxed), 0x35);
        assert_eq!(shared[9].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_allocation_rejects_zero_size() {
        assert!(Allocation::new(0).is_err());
    }

    #[test]
    fn test_alloc_free() -> Result<(), Box<dyn std::error::Error>> {
        // SAFETY: `x` was just allocated with this size and is not used again.
        unsafe {
            let x = sys::alloc(4096)?;
            sys::free(x, 4096);
            Ok(())
        }
    }
}
