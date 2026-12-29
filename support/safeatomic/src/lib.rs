// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![no_std]
// UNSAFETY: Manual pointer manipulation and transmutes to/from atomic types.
#![expect(unsafe_code)]

use core::mem;
use core::sync::atomic;
use core::sync::atomic::AtomicU8;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// A helper trait for types that can be safely transmuted to and from byte
/// slices.
pub trait AsAtomicBytes: IntoBytes + FromBytes + Immutable + KnownLayout {
    /// Casts the type to a slice of atomic bytes.
    fn as_atomic_bytes(&mut self) -> &[AtomicU8] {
        // `IntoBytes + FromBytes` lets us view (and mutate) `self` as bytes.
        // Since we have exclusive access to `self` for the returned lifetime,
        // those bytes can be shared as atomics (which can then be used by
        // multiple threads safely).
        let bytes = self.as_mut_bytes();
        zerocopy::transmute_mut!(bytes)
    }
}

impl<T> AsAtomicBytes for T where T: IntoBytes + FromBytes + ?Sized + Immutable + KnownLayout {}

/// Marker trait for atomic primitives.
///
/// # Safety
///
/// Must only be implemented for the atomic integer types under
/// [`core::sync::atomic`] (not `AtomicBool` or `AtomicPtr`): types with no
/// padding for which every bit pattern is valid, that have the same
/// in-memory representation as the corresponding integer, and that are
/// interior-mutable across all of their bytes.
pub unsafe trait Atomic {}

// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for AtomicU8 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicU16 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicU32 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicU64 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicI8 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicI16 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicI32 {}
// SAFETY: This is an atomic integer type under core::sync::atomic.
unsafe impl Atomic for atomic::AtomicI64 {}

pub trait AtomicSliceOps {
    /// # Safety
    /// The caller must ensure that `dest..dest+len` is a
    /// [valid](core::ptr#safety) target for writes that does not overlap
    /// `self`.
    unsafe fn atomic_read_ptr(&self, dest: *mut u8, len: usize);

    /// # Safety
    /// The caller must ensure that `src..src+len` is a
    /// [valid](core::ptr#safety) source for reads that does not overlap
    /// `self`.
    unsafe fn atomic_write_ptr(&self, src: *const u8, len: usize);

    /// Reads from the slice into `dest`.
    ///
    /// Panics if the slice is not the same size as `dest`.
    fn atomic_read(&self, dest: &mut [u8]) {
        // SAFETY: `dest` is valid for writes of `dest.len()` bytes, and since
        // it is a mutable reference it cannot overlap the shared `self`.
        unsafe { self.atomic_read_ptr(dest.as_mut_ptr(), dest.len()) }
    }

    /// Reads an object from the slice.
    ///
    /// Panics if the slice is not the same size as `T`.
    fn atomic_read_obj<T: FromBytes + Immutable + KnownLayout>(&self) -> T {
        let mut obj = mem::MaybeUninit::<T>::uninit();
        // SAFETY: `obj` is a local, so it is a valid target for writes that
        // does not overlap `self`, and it will be fully initialized by
        // `atomic_read_ptr` (which panics otherwise). `T: FromBytes` means any
        // initialized bytes are a valid `T`.
        unsafe {
            self.atomic_read_ptr(obj.as_mut_ptr().cast::<u8>(), size_of::<T>());
            obj.assume_init()
        }
    }

    /// Writes `src` to the slice.
    ///
    /// Panics if the slice is not the same size as `src`.
    fn atomic_write(&self, src: &[u8]) {
        // SAFETY: `src` is valid for reads of `src.len()` bytes. It cannot
        // overlap `self`: `[AtomicU8]` can only be created from exclusively
        // borrowed memory (e.g. via `as_atomic_bytes`) or from atomics, while
        // `&[u8]` requires the bytes not to be mutated.
        unsafe { self.atomic_write_ptr(src.as_ptr(), src.len()) }
    }

    /// Writes an object to the slice.
    ///
    /// Panics if the slice is not the same size as `T`.
    fn atomic_write_obj<T: IntoBytes + Immutable + KnownLayout>(&self, obj: &T) {
        self.atomic_write(obj.as_bytes());
    }

    /// Fills the slice with `value`.
    fn atomic_fill(&self, value: u8);

    fn as_atomic<T: Atomic>(&self) -> Option<&T>;
    fn as_atomic_slice<T: Atomic>(&self) -> Option<&[T]>;
}

impl AtomicSliceOps for [AtomicU8] {
    unsafe fn atomic_read_ptr(&self, dest: *mut u8, len: usize) {
        assert_eq!(
            self.len(),
            len,
            "destination and source slices have different lengths"
        );
        // BUGBUG: this is undefined behavior, because
        // copy_nonoverlapping technically relies on there being no concurrent
        // mutator of `src`, and there may be here--consider whether calling
        // memcpy directly might be safer.
        //
        // SAFETY: `self` is valid for reads of `len` bytes (checked above),
        // `AtomicU8` has the same layout as `u8`, and the caller guarantees
        // `dest` is valid for writes of `len` bytes and does not overlap
        // `self`. Apart from the concurrency caveat above, reading through a
        // pointer derived from `&[AtomicU8]` is permitted because the bytes
        // are in an `UnsafeCell`.
        unsafe { core::ptr::copy_nonoverlapping(self.as_ptr().cast::<u8>(), dest, len) }
    }

    unsafe fn atomic_write_ptr(&self, src: *const u8, len: usize) {
        assert_eq!(
            self.len(),
            len,
            "destination and source slices have different lengths"
        );
        // BUGBUG: this is undefined behavior, because
        // copy_nonoverlapping technically relies on there being no other
        // concurrent mutator of `dst`, and there may be here--consider whether
        // calling memcpy directly might be safer.
        //
        // SAFETY: `self` is valid for `len` bytes (checked above) and its
        // bytes are in an `UnsafeCell`, so writing through a pointer derived
        // from `&self` is permitted (modulo the concurrency caveat above).
        // `AtomicU8` has the same layout as `u8` and all bit patterns are
        // valid. The caller guarantees `src` is valid for reads of `len` bytes
        // and does not overlap `self`.
        unsafe { core::ptr::copy_nonoverlapping(src, self.as_ptr() as *mut u8, len) }
    }

    fn atomic_fill(&self, value: u8) {
        // BUGBUG: this is undefined behavior, because write_bytes
        // technically relies on there being no other concurrent accessor of
        // `dst`, and there may be here--consider whether calling memset might
        // be safer.
        //
        // SAFETY: `self` is valid for `self.len()` bytes, its bytes are in an
        // `UnsafeCell` (so writing through a pointer derived from `&self` is
        // permitted, modulo the concurrency caveat above), and any byte value
        // is a valid `AtomicU8`.
        unsafe { core::ptr::write_bytes(self.as_ptr() as *mut u8, value, self.len()) }
    }

    fn as_atomic<T: Atomic>(&self) -> Option<&T> {
        // SAFETY: per the `Atomic` contract, `T` is an atomic integer: it has
        // no padding, every bit pattern is valid, and all of its bytes are
        // interior mutable, just like the `AtomicU8`s being reinterpreted, so
        // `align_to` produces valid, correctly aligned references with the
        // same lifetime and permissions.
        //
        // Note that the std memory model does not permit *racing* atomic
        // accesses of different sizes to overlapping memory (see
        // https://github.com/rust-lang/unsafe-code-guidelines/issues/345),
        // though such accesses are well-defined on all supported hardware
        // when no more than 16 bytes are accessed at a time. Our largest
        // supported type is 8 bytes.
        let (a, b, c) = unsafe { self.align_to() };
        if a.is_empty() && b.len() == 1 && c.is_empty() {
            Some(&b[0])
        } else {
            None
        }
    }

    fn as_atomic_slice<T: Atomic>(&self) -> Option<&[T]> {
        // SAFETY: see `as_atomic`.
        let (a, b, c) = unsafe { self.align_to() };
        if a.is_empty() && c.is_empty() {
            Some(b)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::AsAtomicBytes;
    use super::AtomicSliceOps;
    use core::sync::atomic::AtomicI8;
    use core::sync::atomic::AtomicI16;
    use core::sync::atomic::AtomicI32;
    use core::sync::atomic::AtomicI64;
    use core::sync::atomic::AtomicU8;
    use core::sync::atomic::AtomicU16;
    use core::sync::atomic::AtomicU32;
    use core::sync::atomic::AtomicU64;
    use core::sync::atomic::Ordering::Relaxed;
    use test_with_tracing::test;

    #[test]
    fn concurrent_byte_accesses() {
        let bytes = [const { AtomicU8::new(0) }; 8];
        std::thread::scope(|scope| {
            scope.spawn(|| bytes.atomic_write(&[1; 8]));
            scope.spawn(|| bytes.atomic_fill(2));
            let mut read = [0; 8];
            bytes.atomic_read(&mut read);
            assert!(read.iter().all(|&b| b <= 2));
        });
        let result = bytes.atomic_read_obj::<[u8; 8]>();
        assert!(result.iter().all(|&b| b == 1 || b == 2));
    }

    // Test: Read, overwrite, and fill an interior atomic-byte view of native
    //       integer storage.
    // Expected: Object and byte reads preserve exact values, mutations affect
    //       only the selected bytes, and surrounding guards remain intact.
    #[test]
    fn byte_and_object_operations_preserve_subslice_guards() {
        let mut storage = [
            0xfeed_f00d_dead_beef_u64,
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
            0xcafe_babe_7654_3210,
        ];
        let bytes = storage.as_atomic_bytes();
        let region = &bytes[8..24];
        assert_eq!(
            region.atomic_read_obj::<[u64; 2]>(),
            [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00]
        );
        region.atomic_write_obj(&[0x8877_6655_4433_2211_u64, 0x00ff_eedd_ccbb_aa99]);
        let mut read = [0u8; 16];
        region.atomic_read(&mut read);
        assert_eq!(&read[..8], &0x8877_6655_4433_2211_u64.to_ne_bytes());
        assert_eq!(&read[8..], &0x00ff_eedd_ccbb_aa99_u64.to_ne_bytes());
        region.atomic_fill(0xa5);
        assert_eq!(region.atomic_read_obj::<[u8; 16]>(), [0xa5; 16]);
        let replacement = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        region.atomic_write(&replacement);
        assert_eq!(region.atomic_read_obj::<[u8; 16]>(), replacement);
        assert_eq!(storage[0], 0xfeed_f00d_dead_beef);
        assert_eq!(storage[3], 0xcafe_babe_7654_3210);

        let mut unsized_storage = [11u8, 22, 33, 44, 55, 66];
        unsized_storage[1..5].as_atomic_bytes().atomic_fill(0x7f);
        assert_eq!(unsized_storage, [11, 0x7f, 0x7f, 0x7f, 0x7f, 66]);
    }

    // Test: Interpret aligned bytes as every supported integer atomic type.
    //       Reject incomplete or misaligned views.
    // Expected: Each atomic value matches its native byte chunk and slice
    //       lengths are exact. Invalid single-value and slice views return
    //       None.
    #[test]
    fn typed_views_preserve_bits_and_require_exact_alignment() {
        let mut storage = [0x1020_3040_5060_7080_u64, 0x91a2_b3c4_d5e6_f708];
        let native_chunks = storage.map(u64::to_ne_bytes);
        let native_bytes = native_chunks.as_flattened();
        let bytes = storage.as_atomic_bytes();
        macro_rules! check {
            ($atomic:ty, $integer:ty, $width:expr) => {
                let (native_values, _) = native_bytes.as_chunks::<$width>();
                assert_eq!(
                    bytes[..$width]
                        .as_atomic::<$atomic>()
                        .unwrap()
                        .load(Relaxed),
                    <$integer>::from_ne_bytes(native_values[0])
                );
                let atomic_slice = bytes.as_atomic_slice::<$atomic>().unwrap();
                assert_eq!(atomic_slice.len(), native_values.len());
                for (atomic, chunk) in atomic_slice.iter().zip(native_values) {
                    assert_eq!(atomic.load(Relaxed), <$integer>::from_ne_bytes(*chunk));
                }
            };
        }
        check!(AtomicU8, u8, 1);
        check!(AtomicU16, u16, 2);
        check!(AtomicU32, u32, 4);
        check!(AtomicU64, u64, 8);
        check!(AtomicI8, i8, 1);
        check!(AtomicI16, i16, 2);
        check!(AtomicI32, i32, 4);
        check!(AtomicI64, i64, 8);
        assert!(bytes.as_atomic::<AtomicU64>().is_none());
        assert!(bytes[..7].as_atomic::<AtomicU64>().is_none());
        assert!(bytes[1..9].as_atomic::<AtomicU64>().is_none());
        assert!(bytes[1..9].as_atomic_slice::<AtomicU64>().is_none());
        assert!(bytes[..15].as_atomic_slice::<AtomicU64>().is_none());
        assert!(bytes[..0].as_atomic::<AtomicU64>().is_none());
        assert!(
            bytes[..0]
                .as_atomic_slice::<AtomicU64>()
                .unwrap()
                .is_empty()
        );
    }

    // Test: Pass mismatched buffers and objects to atomic-copy APIs, then
    //       operate on an empty view.
    // Expected: Length mismatches panic before mutation. Empty operations
    //       preserve backing storage and destination guards.
    #[test]
    fn invalid_lengths_and_empty_views_preserve_storage() {
        let mut storage = [11u8, 22, 33, 44];
        let bytes = storage.as_atomic_bytes();
        for length in [3, 5] {
            let mut destination = [0xa5u8; 5];
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    bytes.atomic_read(&mut destination[..length]);
                }))
                .is_err()
            );
            assert_eq!(destination, [0xa5; 5]);
            assert!(std::panic::catch_unwind(|| bytes.atomic_write(&[0x7f; 5][..length])).is_err());
            assert_eq!(bytes.atomic_read_obj::<[u8; 4]>(), [11, 22, 33, 44]);
        }
        assert!(std::panic::catch_unwind(|| bytes.atomic_read_obj::<u64>()).is_err());
        let empty = &bytes[..0];
        empty.atomic_read(&mut []);
        empty.atomic_write(&[]);
        empty.atomic_fill(0xff);
        assert_eq!(empty.atomic_read_obj::<[u8; 0]>(), []);
        assert_eq!(bytes.atomic_read_obj::<[u8; 4]>(), [11, 22, 33, 44]);
    }
}
