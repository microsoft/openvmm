// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Arch-independent functions for copying and setting memory in chunks, using
//! arch-specific low-level functions for the actual copying and setting.

use super::Fault;

/// Copy memory from `src` to `dest` in chunks in the forward direction, using
/// the provided functions for copying 1, 8, and 32 bytes at a time.
///
/// `copy1`, `copy8`, and `copy32` are only called with disjoint, consecutive
/// subranges of `[dest, dest + length)` and `[src, src + length)` whose lengths
/// are nonzero multiples of 1, 8, and 32 respectively. Callers rely on this for
/// safety.
pub(crate) fn try_copy_forward_with(
    mut dest: *mut u8,
    mut src: *const u8,
    mut length: usize,
    copy1: impl Fn(*mut u8, *const u8, usize) -> Result<(), Fault>,
    copy8: impl Fn(*mut u8, *const u8, usize) -> Result<(), Fault>,
    copy32: impl Fn(*mut u8, *const u8, usize) -> Result<(), Fault>,
) -> Result<(), Fault> {
    if length >= 32 {
        let this = length & !31;
        copy32(dest, src, this)?;
        dest = dest.wrapping_add(this);
        src = src.wrapping_add(this);
        length &= 31;
    }
    if length >= 8 {
        let this = length & !7;
        copy8(dest, src, this)?;
        dest = dest.wrapping_add(this);
        src = src.wrapping_add(this);
        length &= 7;
    }
    if length >= 1 {
        copy1(dest, src, length)?;
    }
    Ok(())
}

/// Set memory at `dest` to byte `c` in chunks, using the provided functions
/// for setting 1, 8, and 32 bytes at a time.
///
/// `set1`, `set8`, and `set32_zero` are only called with disjoint, consecutive
/// subranges of `[dest, dest + length)` whose lengths are nonzero multiples of
/// 1, 8, and 32 respectively. Callers rely on this for safety. Note that
/// `set32_zero` is used for setting 32-byte chunks to zero only.
pub(crate) fn try_memset_with(
    mut dest: *mut u8,
    c: u8,
    mut length: usize,
    set1: impl Fn(*mut u8, u8, usize) -> Result<(), Fault>,
    set8: impl Fn(*mut u8, u8, usize) -> Result<(), Fault>,
    set32_zero: impl Fn(*mut u8, usize) -> Result<(), Fault>,
) -> Result<(), Fault> {
    if c == 0 && length >= 32 {
        let this = length & !31;
        set32_zero(dest, this)?;
        dest = dest.wrapping_add(this);
        length &= 31;
    }
    if length >= 8 {
        let this = length & !7;
        set8(dest, c, this)?;
        dest = dest.wrapping_add(this);
        length &= 7;
    }
    if length >= 1 {
        set1(dest, c, length)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::try_copy_forward_with;
    use super::try_memset_with;
    use crate::Fault;
    use std::cell::RefCell;
    use test_with_tracing::test;

    const DEST: usize = 0x10000;
    const SRC: usize = 0x20000;

    /// Checks the guarantees the arch-specific chunk functions rely on for
    /// safety: each call covers the next consecutive subrange, with a nonzero
    /// length that is a multiple of the chunk size, and together they cover
    /// exactly the requested range.
    fn check_calls(calls: &[(usize, usize, usize, usize)], length: usize) {
        let mut offset = 0;
        for &(chunk, dest, src, len) in calls {
            assert_eq!(dest, DEST + offset, "length={length}, calls={calls:?}");
            if src != usize::MAX {
                assert_eq!(src, SRC + offset, "length={length}, calls={calls:?}");
            }
            assert!(
                len != 0 && len.is_multiple_of(chunk),
                "length={length}, calls={calls:?}"
            );
            offset += len;
        }
        assert_eq!(offset, length, "calls={calls:?}");
    }

    #[test]
    fn copy_chunks_cover_range() {
        for length in 0..=200 {
            let calls = RefCell::new(Vec::new());
            let record = |chunk: usize| {
                let calls = &calls;
                move |dest: *mut u8, src: *const u8, len: usize| {
                    calls
                        .borrow_mut()
                        .push((chunk, dest.addr(), src.addr(), len));
                    Ok(())
                }
            };
            try_copy_forward_with(
                std::ptr::without_provenance_mut(DEST),
                std::ptr::without_provenance(SRC),
                length,
                record(1),
                record(8),
                record(32),
            )
            .unwrap();
            check_calls(&calls.into_inner(), length);
        }
    }

    #[test]
    fn copy_stops_at_first_fault() {
        let calls = RefCell::new(Vec::new());
        let record = |chunk: usize, fail: bool| {
            let calls = &calls;
            move |_: *mut u8, _: *const u8, _: usize| {
                calls.borrow_mut().push(chunk);
                if fail { Err(Fault) } else { Ok(()) }
            }
        };
        let result = try_copy_forward_with(
            std::ptr::without_provenance_mut(DEST),
            std::ptr::without_provenance(SRC),
            32 + 8 + 1,
            record(1, false),
            record(8, true),
            record(32, false),
        );
        assert!(result.is_err());
        assert_eq!(calls.into_inner(), [32, 8]);
    }

    #[test]
    fn memset_chunks_cover_range() {
        for c in [0, 0x5f] {
            for length in 0..=200 {
                let calls = RefCell::new(Vec::new());
                let record = |chunk: usize| {
                    let calls = &calls;
                    move |dest: *mut u8, val: u8, len: usize| {
                        assert_eq!(val, c);
                        calls
                            .borrow_mut()
                            .push((chunk, dest.addr(), usize::MAX, len));
                        Ok(())
                    }
                };
                let set32 = |dest: *mut u8, len: usize| {
                    assert_eq!(c, 0, "32-byte chunks are only used for zero");
                    calls.borrow_mut().push((32, dest.addr(), usize::MAX, len));
                    Ok(())
                };
                try_memset_with(
                    std::ptr::without_provenance_mut(DEST),
                    c,
                    length,
                    record(1),
                    record(8),
                    set32,
                )
                .unwrap();
                check_calls(&calls.into_inner(), length);
            }
        }
    }

    #[test]
    fn memset_stops_at_first_fault() {
        let calls = RefCell::new(Vec::new());
        let result = try_memset_with(
            std::ptr::without_provenance_mut(DEST),
            0,
            32 + 8 + 1,
            |_, _, _| {
                calls.borrow_mut().push(1);
                Ok(())
            },
            |_, _, _| {
                calls.borrow_mut().push(8);
                Ok(())
            },
            |_, _| {
                calls.borrow_mut().push(32);
                Err(Fault)
            },
        );
        assert!(result.is_err());
        assert_eq!(calls.into_inner(), [32]);
    }
}
