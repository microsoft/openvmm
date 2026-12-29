// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::cell::UnsafeCell;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use zerocopy::FromBytes;

/// A page of a device file, mapped shared and viewed as a `T`.
///
/// The page may be concurrently modified by the kernel or hypervisor, so its
/// contents are only exposed through an [`UnsafeCell`].
pub(crate) struct MappedPage<T> {
    ptr: NonNull<UnsafeCell<T>>,
    len: usize,
}

impl<T: FromBytes> MappedPage<T> {
    pub fn new(fd: &File, pg_off: i64) -> io::Result<Self> {
        // Make sure any T we're using fits in, and is aligned by, any size page.
        const { assert!(size_of::<T>() <= 4096 && align_of::<T>() <= 4096) };

        // SAFETY: `sysconf` has no preconditions.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        // SAFETY: passing a null address hint, so this creates a new mapping
        // without replacing any existing memory. `fd` is an open file for the
        // duration of the call, and the kernel holds its own reference to the
        // file for the lifetime of the mapping.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                pg_off * page_size,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            ptr: NonNull::new(ptr).unwrap().cast(),
            len: page_size as usize,
        })
    }
}

impl<T> MappedPage<T> {
    pub fn as_ptr(&self) -> *mut T {
        UnsafeCell::raw_get(self.ptr.as_ptr())
    }

    pub fn as_ref(&self) -> &UnsafeCell<T> {
        // SAFETY: `ptr` is page-aligned (and so aligned for `T`) and points to
        // a mapping of at least `size_of::<T>()` bytes that stays mapped until
        // `self` is dropped. Any bit pattern is a valid `T`, since `new`
        // requires `T: FromBytes`, and all mutation goes through the
        // `UnsafeCell`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> Drop for MappedPage<T> {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` describe the mapping created in `new`, which
        // is owned by `self`. References returned by `as_ref` borrow `self`, so
        // none outlive this call.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

// SAFETY: the mapping can be accessed and unmapped from any thread. The page
// contents are only reachable through `UnsafeCell` or raw pointers, so callers
// must synchronize accesses themselves.
unsafe impl<T: Send> Send for MappedPage<T> {}
// SAFETY: see above.
unsafe impl<T: Sync> Sync for MappedPage<T> {}
