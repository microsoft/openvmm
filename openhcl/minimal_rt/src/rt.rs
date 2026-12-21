// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Architecture-independent runtime support.

#[cfg(minimal_rt)]
mod instead_of_builtins {
    use core::mem::MaybeUninit;

    /// Copies `n` bytes backward, ending just below `dest` and `src`.
    ///
    /// Implementation cribbed from compiler_builtins.
    ///
    /// # Safety
    ///
    /// `src - n..src` must be valid for reads and `dest - n..dest` must be
    /// valid for writes. The ranges may overlap.
    #[inline(always)]
    unsafe fn copy_backward_bytes(dest: *mut u8, src: *const u8, n: usize) {
        let mut dest = dest.cast::<MaybeUninit<u8>>();
        let mut src = src.cast::<MaybeUninit<u8>>();
        // SAFETY: The caller guarantees that the pointers and length are correct.
        // Copying as `MaybeUninit<u8>` preserves uninitialized bytes.
        unsafe {
            let dest_start = dest.sub(n);
            while dest_start < dest {
                dest = dest.sub(1);
                src = src.sub(1);
                dest.write(src.read());
            }
        }
    }

    /// Hand rolled implementation of memcpy.
    ///
    /// # Safety
    ///
    /// `src..src + len` must be valid for reads, `dest..dest + len` must be
    /// valid for writes, and the ranges must not overlap.
    // SAFETY: The minimal_rt_build crate ensures that when this code is compiled
    // there is no libc for this to conflict with.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, len: usize) -> *mut u8 {
        let dest = dest.cast::<MaybeUninit<u8>>();
        let src = src.cast::<MaybeUninit<u8>>();
        for i in 0..len {
            // SAFETY: the caller guarantees the pointer and length are correct.
            // Copying as `MaybeUninit<u8>` preserves uninitialized bytes.
            unsafe { dest.add(i).write(src.add(i).read()) };
        }

        dest.cast()
    }

    /// Hand rolled implementation of memset.
    ///
    /// # Safety
    ///
    /// `ptr..ptr + len` must be valid for writes.
    // SAFETY: The minimal_rt_build crate ensures that when this code is compiled
    // there is no libc for this to conflict with.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(ptr: *mut u8, val: i32, len: usize) -> *mut u8 {
        for i in 0..len {
            // SAFETY: the caller guarantees the pointer and length are correct.
            unsafe { core::ptr::write(ptr.add(i), val as u8) };
        }

        ptr
    }

    /// Implementation cribbed from compiler_builtins.
    ///
    /// # Safety
    ///
    /// `src..src + n` must be valid for reads and `dest..dest + n` must be
    /// valid for writes. The ranges may overlap.
    // SAFETY: The minimal_rt_build crate ensures that when this code is compiled
    // there is no libc for this to conflict with.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        let delta = dest.addr().wrapping_sub(src.addr());
        if delta >= n {
            // SAFETY: We can copy forwards because either dest is far enough ahead of src,
            // or src is ahead of dest (and delta overflowed).
            unsafe {
                memcpy(dest, src, n);
            }
        } else {
            // SAFETY: dest is ahead of src and the ranges overlap, so copy
            // backward from the ends of the ranges, which the caller guarantees
            // are valid.
            unsafe {
                let dest = dest.add(n);
                let src = src.add(n);
                copy_backward_bytes(dest, src, n);
            }
        }
        dest
    }

    /// This implementation is cribbed from compiler_builtins. It would be nice to
    /// use those implementation for all the above functions, but those require
    /// nightly as these are not yet stabilized.
    ///
    /// # Safety
    ///
    /// `s1..s1 + n` and `s2..s2 + n` must be valid for reads and initialized.
    // SAFETY: The minimal_rt_build crate ensures that when this code is compiled
    // there is no libc for this to conflict with.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn bcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
        // SAFETY: The caller guarantees that the pointers and length are correct.
        unsafe {
            let mut i = 0;
            while i < n {
                let a = *s1.add(i);
                let b = *s2.add(i);
                if a != b {
                    return a as i32 - b as i32;
                }
                i += 1;
            }
            0
        }
    }
}
