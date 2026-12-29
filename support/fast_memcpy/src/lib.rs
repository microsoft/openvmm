// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Rust implementation of `memcpy` and `memmove`. Useful when the system
//! `memcpy` is slow (e.g., musl x86_64 on some CPUs).

// UNSAFETY: implementing low-level memory functions.
#![expect(unsafe_code)]

use std::ffi::c_void;
use std::mem::MaybeUninit;

/// Optimized memmove implementation.
///
/// # Safety
/// The source and destination must be valid for reading and writing `len`
/// bytes respectively. They may overlap and need not be aligned or initialized.
// SAFETY: when enabled, this implements the system memmove ABI and contract.
#[cfg_attr(feature = "replace_system_memcpy", unsafe(no_mangle))]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    // SAFETY: our memcpy has the same contract, including overlap.
    unsafe { memcpy(dest, src, len) }
}

/// Optimized memcpy implementation.
///
/// # Safety
/// The source and destination must be valid for reading and writing `len`
/// bytes respectively. Like [`memmove`], this implementation handles overlap.
// SAFETY: when enabled, this implements the system memcpy ABI and contract.
#[cfg_attr(feature = "replace_system_memcpy", unsafe(no_mangle))]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    // SAFETY: each small copy uses one exact chunk or two chunks no larger
    // than `len`. Above 128 bytes, aligning by at most 16 bytes leaves at
    // least one full 64-byte chunk. The direction preserves unread bytes.
    unsafe {
        // Handle small sizes with specialized code. For some values, perform a
        // single read+write of the appropriate size. For others, read+write
        // potentially overlapping head and tail values to cover the entire
        // range.
        match len {
            0 => {}
            1 => copy_one::<MaybeUninit<u8>>(dest.cast(), src.cast()),
            2 => copy_one::<MaybeUninit<u16>>(dest.cast(), src.cast()),
            3 => copy_one::<MaybeUninit<U8x3>>(dest.cast(), src.cast()),
            4 => copy_one::<MaybeUninit<u32>>(dest.cast(), src.cast()),
            n if n < 8 => copy_two::<MaybeUninit<u32>>(dest.cast(), src.cast(), len),
            n if n < 16 => copy_two::<MaybeUninit<u64>>(dest.cast(), src.cast(), len),
            n if n <= 32 => copy_two::<U128>(dest.cast(), src.cast(), len),
            n if n <= 64 => copy_two::<U128x2>(dest.cast(), src.cast(), len),
            n if n <= 128 => copy_two::<U128x4>(dest.cast(), src.cast(), len),
            _ => {
                // This is a big copy. Align `dest` so that writes, at least,
                // are aligned. Then loop using 64-byte chunks, which gives the
                // compiler some room to optimize.
                if !overlaps(dest, src, len) {
                    // Copy the first 16 bytes, then resume at the next aligned
                    // address.
                    copy_one::<U128>(dest.cast(), src.cast());
                    // If the buffer was already 16-byte aligned, don't
                    // advance--keep the original alignment (which may be better
                    // than 16). This is useful on Intel, where `rep movsq`
                    // prefers 64-byte alignment when it can get it, and the
                    // caller may have provided that.
                    let offset = dest.addr().wrapping_neg() % 16;
                    copy_loop_dest_aligned_forward::<U128x4>(
                        dest.byte_add(offset).cast(),
                        src.byte_add(offset).cast(),
                        len - offset,
                    );
                } else if dest.addr() <= src.addr() {
                    // Save the first 16 bytes, writing them after the rest is
                    // copied in the forward direction to avoid overwriting what
                    // we're reading.
                    let head = U128::read_unaligned(src.cast());
                    let offset = 16 - dest.addr() % 16;
                    copy_loop_dest_aligned_forward::<U128x4>(
                        dest.byte_add(offset).cast(),
                        src.byte_add(offset).cast(),
                        len - offset,
                    );
                    // Write the head now that the rest is copied.
                    U128::write_unaligned(dest.cast(), head);
                } else {
                    // As before, but save the _last_ 16 bytes and copy
                    // backwards to avoid overwriting what we're reading.
                    let tail = U128::read_unaligned(src.byte_add(len - 16).cast());
                    let offset = (dest.addr() + len) % 16;
                    copy_loop_dest_aligned_backward::<U128x4>(
                        dest.cast(),
                        src.cast(),
                        len - offset,
                    );
                    // Write the tail now that the rest is copied.
                    U128::write_unaligned(dest.byte_add(len - 16).cast(), tail);
                }
            }
        }
    }
    dest
}

fn overlaps(dest: *mut c_void, src: *const c_void, len: usize) -> bool {
    dest.addr().abs_diff(src.addr()) < len
}

// Define methods for reading/writing unaligned chunks of various sizes.
//
// For large chunks, this gets better codegen than using `ptr::read_unaligned`
// directly. In particular, it prevents the compiler from spilling values to the
// stack.
trait Chunk: Copy {
    /// # Safety
    /// `this` must be readable for one chunk. The source may contain padding
    /// or other uninitialized bytes, so chunks must preserve those bytes.
    unsafe fn read_unaligned(this: *const Self) -> Self;
    /// # Safety
    /// `this` must be writable for one chunk.
    unsafe fn write_unaligned(this: *mut Self, val: Self);
    /// # Safety
    /// `this` must be aligned and writable for one chunk.
    unsafe fn write_aligned(this: *mut Self, val: Self);
}

#[repr(C, packed)]
struct Packed<T>(T);

macro_rules! scalar {
    ($($ty:ty),* $(,)?) => {
        $(
        impl Chunk for $ty {
            unsafe fn read_unaligned(this: *const Self) -> Self {
                // SAFETY: `Packed` has alignment one and the same size as
                // the possibly uninitialized chunk the caller provides.
                unsafe { this.cast::<Packed<Self>>().read().0 }
            }
            unsafe fn write_unaligned(this: *mut Self, val: Self) {
                // SAFETY: `Packed` requires no alignment and fits exactly.
                unsafe { this.cast::<Packed<Self>>().write(Packed(val)) }
            }
            unsafe fn write_aligned(this: *mut Self, val: Self) {
                // SAFETY: the caller supplies an aligned, writable chunk.
                unsafe { this.write(val) }
            }
        }
        )*
    }
}

scalar!(
    MaybeUninit<u8>,
    MaybeUninit<u16>,
    MaybeUninit<u32>,
    MaybeUninit<u64>,
    U128,
    MaybeUninit<U8x3>
);

// Avoid using arrays to discourage the compiler from spilling to the stack.
#[repr(C)]
#[derive(Copy, Clone)]
struct U8x3(u8, u8, u8);
#[repr(C)]
#[derive(Copy, Clone)]
struct U128x2(U128, U128);
#[repr(C)]
#[derive(Copy, Clone)]
struct U128x4(U128, U128, U128, U128);

// Use a SIMD type when possible to encourage better register use.
cfg_select! {
    target_arch = "x86_64" => {
        type U128 = MaybeUninit<core::arch::x86_64::__m128i>;
    }
    target_arch = "aarch64" => {
        type U128 = MaybeUninit<core::arch::aarch64::uint8x16_t>;
    }
    _ => {
        type U128 = MaybeUninit<u128>;
    }
}

// Read/write in pieces to discourage the compiler from copying to the stack.
impl Chunk for U128x2 {
    unsafe fn read_unaligned(this: *const Self) -> Self {
        // SAFETY: both packed reads fit in the readable 32-byte chunk.
        unsafe {
            let this = this.cast::<Packed<U128>>();
            let a = this.read().0;
            let b = this.add(1).read().0;
            Self(a, b)
        }
    }
    unsafe fn write_unaligned(this: *mut Self, val: Self) {
        // SAFETY: both packed writes fit in the writable 32-byte chunk.
        unsafe {
            let Self(a, b) = val;
            let this = this.cast::<Packed<U128>>();
            this.write(Packed(a));
            this.add(1).write(Packed(b));
        }
    }
    unsafe fn write_aligned(this: *mut Self, val: Self) {
        // SAFETY: the aligned chunk contains two consecutive U128s.
        unsafe {
            let Self(a, b) = val;
            let this = this.cast::<U128>();
            this.write(a);
            this.add(1).write(b);
        }
    }
}

// Read/write in pieces to discourage the compiler from copying to the stack.
impl Chunk for U128x4 {
    unsafe fn read_unaligned(this: *const Self) -> Self {
        // SAFETY: all four packed reads fit in the readable 64-byte chunk.
        unsafe {
            let this = this.cast::<Packed<U128>>();
            let a = this.read().0;
            let b = this.add(1).read().0;
            let c = this.add(2).read().0;
            let d = this.add(3).read().0;
            Self(a, b, c, d)
        }
    }
    unsafe fn write_unaligned(this: *mut Self, val: Self) {
        // SAFETY: all four packed writes fit in the writable 64-byte chunk.
        unsafe {
            let Self(a, b, c, d) = val;
            let this = this.cast::<Packed<U128>>();
            this.write(Packed(a));
            this.add(1).write(Packed(b));
            this.add(2).write(Packed(c));
            this.add(3).write(Packed(d));
        }
    }
    unsafe fn write_aligned(this: *mut Self, val: Self) {
        // SAFETY: the aligned chunk contains four consecutive U128s.
        unsafe {
            let Self(a, b, c, d) = val;
            let this = this.cast::<U128>();
            this.write(a);
            this.add(1).write(b);
            this.add(2).write(c);
            this.add(3).write(d);
        }
    }
}

/// Copies one element of size `T` from `src` to `dest`.
///
/// # Safety
/// `src` and `dest` must be readable and writable for one chunk, respectively.
/// Alignment not required. Overlap is allowed.
#[inline(always)]
unsafe fn copy_one<T: Chunk>(dest: *mut T, src: *const T) {
    // SAFETY: both ranges cover one chunk, read before writing.
    unsafe { T::write_unaligned(dest, T::read_unaligned(src)) };
}

/// Copies the beginning and ending `T`s from `[src..src+len]` to
/// `[dest..dest+len]`.
///
/// # Safety
/// Both ranges must be valid for the copy and `len >= size_of::<T>()`.
/// Alignment is not required. Overlap is allowed.
///
/// The intended use of this is when `len <= 2 * size_of::<T>()`, so that the
/// two copies cover the entire range.
#[inline(always)]
unsafe fn copy_two<T: Chunk>(dest: *mut T, src: *const T, len: usize) {
    // SAFETY: each range contains at least one chunk, so subtracting a
    // chunk from the end stays within the range.
    unsafe {
        // Read both ends first in case of overlap.
        let a = T::read_unaligned(src);
        let b = T::read_unaligned(src.byte_add(len - size_of::<T>()));
        T::write_unaligned(dest, a);
        T::write_unaligned(dest.byte_add(len - size_of::<T>()), b);
    }
}

/// Copies `[src..src+len]` to `[dest..dest+len]` using copies of size `T`.
///
/// # Safety
/// Both ranges must be valid for the copy, `dest` must be aligned, and
/// `len` must be at least `size_of::<T>()`.
///
/// Overlap is allowed, but the copy is done forwards, so `dest` must be
/// before `src` or non-overlapping.
#[inline(always)]
unsafe fn copy_loop_dest_aligned_forward<T: Chunk>(dest: *mut T, src: *const T, len: usize) {
    // SAFETY: all chunk offsets are at most `len - size_of::<T>()` and
    // the loop advances by whole chunks from the aligned start.
    unsafe {
        debug_assert!(dest.is_aligned());
        debug_assert!(!overlaps(dest.cast(), src.cast(), len) || dest.addr() <= src.addr());
        debug_assert!(len >= size_of::<T>());

        // Save the tail now in case it is overlapping.
        let tail = T::read_unaligned(src.byte_add(len - size_of::<T>()));

        if len < ARCH_LARGE_COPY_THRESHOLD {
            // Copy until the last chunk.
            let mut i = 0;
            loop {
                T::write_aligned(dest.byte_add(i), T::read_unaligned(src.byte_add(i)));
                i += size_of::<T>();
                if i >= len - size_of::<T>() {
                    break;
                }
            }
        } else {
            arch_copy_forward_no_tail::<T>(dest.cast(), src.cast(), len);
        }

        // Write the tail.
        T::write_unaligned(dest.byte_add(len - size_of::<T>()), tail);
    }
}

/// Copies `[src..src+len]` to `[dest..dest+len]` using copies of size `T`,
/// backwards.
///
/// # Safety
/// Both ranges must be valid for the copy, `dest+len` must be aligned, and
/// `len` must be at least `size_of::<T>()`.
///
/// Overlap is allowed, but the copy is done backwards, so `dest` must be after
/// `src` or non-overlapping.
#[inline(always)]
unsafe fn copy_loop_dest_aligned_backward<T: Chunk>(dest: *mut T, src: *const T, len: usize) {
    // SAFETY: the loop retreats by whole chunks from the aligned end,
    // stopping before the next subtraction would precede the buffer.
    unsafe {
        debug_assert!(dest.byte_add(len).is_aligned());
        debug_assert!(!overlaps(dest.cast(), src.cast(), len) || dest.addr() >= src.addr());
        debug_assert!(len >= size_of::<T>());

        // Save the head now in case it is overlapping.
        let head = T::read_unaligned(src);
        // Copy until the last chunk.
        let mut i = len - size_of::<T>();
        loop {
            T::write_aligned(dest.byte_add(i), T::read_unaligned(src.byte_add(i)));
            if i <= size_of::<T>() {
                break;
            }
            i -= size_of::<T>();
        }
        // Write the head.
        T::write_unaligned(dest, head);
    }
}

const ARCH_LARGE_COPY_THRESHOLD: usize = cfg_select! {
    // Use rep movsq for relatively large copies.
    target_arch = "x86_64" => 1800,
    // No architecture-specific large copy implementation.
    _ => usize::MAX,
};

/// Copies bytes from `src` to `dest`, minus some tail portion no bigger than
/// `T`--the caller must handle the tail separately, but the buffers must include
/// a full tail.
///
/// # Safety
/// Both ranges must be valid for a forward copy of `len` bytes, including
/// at least one full `T`. If they overlap, `dest` must not follow `src`.
unsafe fn arch_copy_forward_no_tail<T>(dest: *mut u8, src: *const u8, len: usize) {
    // On x86_64, use `rep movsq` for large copies. This seems to be fast on
    // Intel and AMD, on aligned and unaligned data. (AMD's `rep movsb` is slow
    // on unaligned data).
    #[cfg(target_arch = "x86_64")]
    {
        // Copy the buffer minus the tail, but copy part of the tail if needed to
        // make the length a multiple of 8.
        const { assert!(size_of::<T>() >= 8) };
        let count = (len - size_of::<T>()).div_ceil(8);
        // SAFETY: rounding up consumes at most 7 bytes of the reserved
        // tail. The caller guarantees forward copying is valid.
        unsafe {
            core::arch::asm!(
                "rep movsq",
                inout("rdi") dest => _,
                inout("rsi") src => _,
                inout("rcx") count => _,
                options(nostack, preserves_flags)
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (dest, src, len, size_of::<T>());
        unreachable!();
    }
}

#[cfg(test)]
mod tests {
    // Miri cannot execute the inline assembly used for large copies on x86_64
    // (lengths of at least `ARCH_LARGE_COPY_THRESHOLD`), and it is slow, so
    // test smaller ranges under Miri.

    #[test]
    fn copy_partially_initialized_storage() {
        use std::mem::MaybeUninit;

        for len in [2, 3, 7, 15, 32, 64, 128, 193] {
            let mut src = [MaybeUninit::<u8>::uninit(); 193];
            let mut dst = [MaybeUninit::<u8>::uninit(); 193];
            src[len - 1].write(42);
            // SAFETY: both arrays cover `len` bytes and do not overlap.
            unsafe { super::memcpy(dst.as_mut_ptr().cast(), src.as_ptr().cast(), len) };
            // SAFETY: the last byte was initialized before copying.
            assert_eq!(unsafe { dst[len - 1].assume_init() }, 42);
        }
    }

    #[test]
    fn test_memcpy() {
        let max = if cfg!(miri) { 300 } else { 8000 };
        let src = (0..max).map(|x| (x % 256) as u8).collect::<Vec<u8>>();
        let mut dest = vec![0u8; max];
        for i in 0..max {
            let dest = &mut dest[max - i..];
            let src = &src[max - i..];
            dest.fill(0);
            // SAFETY: `src` and `dest` are distinct `i`-byte slices.
            unsafe {
                super::memcpy(
                    core::hint::black_box(dest.as_mut_ptr().cast()),
                    core::hint::black_box(src.as_ptr().cast()),
                    core::hint::black_box(i),
                )
            };
            assert_eq!(dest, src);
        }
    }

    #[test]
    fn test_memcpy_relative_misalignment() {
        const GUARD: u8 = 0xcc;
        const PAD: usize = 32;
        let (lens, offsets): (&[usize], &[usize]) = if cfg!(miri) {
            (&[1, 3, 7, 16, 33, 65, 129, 200], &[0, 1, 8, 15])
        } else {
            (
                &[1, 3, 7, 16, 33, 65, 129, 200, 1799, 1800, 1801, 4099],
                &[0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 31, 63],
            )
        };
        for &len in lens {
            let src_buf = (0..len + 2 * PAD + 128)
                .map(|x| (x * 13 + len) as u8 | 1)
                .collect::<Vec<u8>>();
            let mut dest_buf = vec![GUARD; len + 2 * PAD + 128];
            let src_base = src_buf.as_ptr().align_offset(64) + PAD;
            let dest_base = dest_buf.as_ptr().align_offset(64) + PAD;
            for &src_offset in offsets {
                for &dest_offset in offsets {
                    dest_buf.fill(GUARD);
                    let src = &src_buf[src_base + src_offset..][..len];
                    let dest_start = dest_base + dest_offset;
                    // SAFETY: `src` is `len` bytes, and `dest_buf` has at least
                    // `len` bytes after `dest_start`. The buffers are distinct.
                    unsafe {
                        super::memcpy(
                            core::hint::black_box(dest_buf[dest_start..].as_mut_ptr().cast()),
                            core::hint::black_box(src.as_ptr().cast()),
                            core::hint::black_box(len),
                        )
                    };
                    assert_eq!(
                        &dest_buf[dest_start..][..len],
                        src,
                        "len={len}, src_offset={src_offset}, dest_offset={dest_offset}"
                    );
                    assert!(
                        dest_buf[..dest_start]
                            .iter()
                            .chain(&dest_buf[dest_start + len..])
                            .all(|&b| b == GUARD),
                        "wrote out of bounds: len={len}, src_offset={src_offset}, dest_offset={dest_offset}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_memmove() {
        let (data_len, start, offsets, max_len) = if cfg!(miri) {
            (800, 400, -80..80, 300)
        } else {
            (16000, 8000, -1024..1024, usize::MAX)
        };
        let data = (0..data_len).map(|x| (x * 7) as u8).collect::<Vec<u8>>();
        for len in [
            0, 1, 2, 3, 4, 5, 8, 13, 21, 34, 55, 64, 89, 128, 144, 233, 256, 377, 512, 610, 987,
            1597, 1800, 4099,
        ]
        .into_iter()
        .filter(|&len| len < max_len)
        {
            for offset in offsets.clone() {
                let mut buf = data.clone();
                let src_ptr = buf.as_ptr().wrapping_add(start);
                let dest_ptr = buf.as_mut_ptr().wrapping_offset(start as isize + offset);
                let expected = {
                    let mut expected = data.clone();
                    expected.copy_within(start..start + len, (start as isize + offset) as usize);
                    expected
                };
                // SAFETY: both `len`-byte ranges are within `buf`, as checked
                // by `copy_within` above. Overlap is permitted.
                unsafe {
                    super::memmove(
                        core::hint::black_box(dest_ptr.cast()),
                        core::hint::black_box(src_ptr.cast()),
                        core::hint::black_box(len),
                    )
                };
                assert_eq!(buf, expected, "len={}, offset={}", len, offset);
            }
        }
    }
}
