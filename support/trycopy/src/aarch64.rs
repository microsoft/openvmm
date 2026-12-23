// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(target_arch = "aarch64")]

use super::Context;
use super::Fault;
use super::recovery_descriptor;

pub(super) const RESULT_REGISTER: u8 = 0; // X0

pub(super) fn get_context_register(ctx: &Context, register: u8) -> usize {
    if register == u8::MAX {
        return 0;
    }
    let index = usize::from(register);
    cfg_select! {
        target_os = "linux" => ctx.regs[index] as usize,
        target_os = "macos" => match index {
            29 => ctx.__ss.__fp as usize,
            30 => ctx.__ss.__lr as usize,
            _ => ctx.__ss.__x[index] as usize,
        },
        windows => {
            // SAFETY: both views of the union are plain `u64` registers (an
            // array of X0-X30 or the same registers as named fields), so any
            // bit pattern is valid. The index is bounds-checked.
            unsafe { ctx.Anonymous.X[index] as usize }
        }
    }
}

macro_rules! recovery_register {
    ("-") => { ".byte 255\n" };
    ($register:tt) => {
        concat!(
            ".set .Ltrycopy_register_matches, 0\n",
            ".irp register,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30\n",
            ".ifc ", $register, ",x\\register\n",
            ".byte \\register\n",
            ".set .Ltrycopy_register_matches, .Ltrycopy_register_matches + 1\n",
            ".endif\n",
            ".endr\n",
            ".if .Ltrycopy_register_matches != 1\n",
            ".error \"unsupported trycopy register\"\n",
            ".endif\n",
        )
    };
}

pub(super) use recovery_register;

pub(super) fn get_context_ip(ctx: &Context) -> usize {
    #[cfg(target_os = "linux")]
    {
        ctx.pc as _
    }
    #[cfg(target_os = "macos")]
    {
        ctx.__ss.__pc as _
    }
    #[cfg(windows)]
    {
        ctx.Pc as _
    }
}

pub(super) fn set_context_ip_and_result(ctx: &mut Context, ip: usize, result: Option<(u8, isize)>) {
    #[cfg(target_os = "linux")]
    {
        ctx.pc = ip as _;
        if let Some((register, result)) = result {
            ctx.regs[usize::from(register)] = result as _;
        }
    }
    #[cfg(target_os = "macos")]
    {
        ctx.__ss.__pc = ip as _;
        if let Some((register, result)) = result {
            match register {
                29 => ctx.__ss.__fp = result as _,
                30 => ctx.__ss.__lr = result as _,
                _ => ctx.__ss.__x[usize::from(register)] = result as _,
            }
        }
    }
    #[cfg(windows)]
    {
        ctx.Pc = ip as _;
        if let Some((register, result)) = result {
            // SAFETY: both views of the union are plain `u64` registers, so
            // writing one register through the array view is valid. The index
            // is bounds-checked.
            unsafe { ctx.Anonymous.X[usize::from(register)] = result as _ };
        }
    }
}

/// # Safety
/// `[dest, dest + length)` must be a reserved address range that can be
/// written without violating Rust's aliasing rules. `[src, src + length)` must
/// be a reserved address range.
unsafe fn try_copy_forward(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
    fn copy1(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees both ranges are reserved, and any
        // fault is recovered via the descriptors by jumping to `bail`.
        // `length` is nonzero, so the loop ends after exactly `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                ldrb {s1:w}, [{src}], #1
                3:
                subs {len}, {len}, #1
                4:
                strb {s1:w}, [{dest}], #1
                5:
                bne 1b
                2:",
                recovery_descriptor!("1b", "3b", "{bail}", "{src}", "-", 0, 1, 0, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "-", 0, 1, 1, "-"),
                dest = inout(reg) dest => _,
                src = inout(reg) src => _,
                len = inout(reg) length => _,
                s1 = out(reg) _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn copy8(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees both ranges are reserved, and any
        // fault is recovered via the descriptors by jumping to `bail`.
        // `length` is a nonzero multiple of 8, so the loop ends after exactly
        // `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                ldr {s1:x}, [{src}], #8
                3:
                subs {len}, {len}, #8
                4:
                str {s1:x}, [{dest}], #8
                5:
                bne 1b
                2:",
                recovery_descriptor!("1b", "3b", "{bail}", "{src}", "-", 0, 8, 0, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "-", 0, 8, 1, "-"),
                dest = inout(reg) dest => _,
                src = inout(reg) src => _,
                len = inout(reg) length => _,
                s1 = out(reg) _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn copy32(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees both ranges are reserved, and any
        // fault is recovered via the descriptors by jumping to `bail`.
        // `length` is a nonzero multiple of 32, so the loop ends after exactly
        // `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                ldr {s1:q}, [{src}], #16
                3:
                ldr {s2:q}, [{src}], #16
                4:
                subs {len}, {len}, #32
                5:
                str {s1:q}, [{dest}], #16
                6:
                str {s2:q}, [{dest}], #16
                7:
                bne 1b
                2:",
                recovery_descriptor!("1b", "3b", "{bail}", "{src}", "-", 0, 16, 0, "-"),
                recovery_descriptor!("3b", "4b", "{bail}", "{src}", "-", 0, 16, 0, "-"),
                recovery_descriptor!("5b", "6b", "{bail}", "{dest}", "-", 0, 16, 1, "-"),
                recovery_descriptor!("6b", "7b", "{bail}", "{dest}", "-", 0, 16, 1, "-"),
                dest = inout(reg) dest => _,
                src = inout(reg) src => _,
                len = inout(reg) length => _,
                s1 = out(vreg) _,
                s2 = out(vreg) _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    // `try_copy_forward_with` only passes subranges of the caller's ranges,
    // with lengths that are nonzero multiples of each function's chunk size.
    crate::memcpy::try_copy_forward_with(dest, src, length, copy1, copy8, copy32)
}

/// # Safety
/// Same as for `try_copy_forward`.
unsafe fn try_copy_backward(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
    // SAFETY: the caller guarantees both ranges are reserved, and any fault is
    // recovered via the descriptors by jumping to `bail`. The loop copies
    // bytes `length - 1` down to 0 (none if `length` is zero).
    unsafe {
        core::arch::asm! {
            "
            cbz {len}, 2f
            sub {dest}, {dest}, #1
            sub {src}, {src}, #1
            1:
            ldrb {s1:w}, [{src}, {len}]
            3:
            strb {s1:w}, [{dest}, {len}]
            4:
            subs {len}, {len}, #1
            bne 1b
            2:
            ",
            recovery_descriptor!("1b", "3b", "{bail}", "{src}", "{len}", 0, 1, 0, "-"),
            recovery_descriptor!("3b", "4b", "{bail}", "{dest}", "{len}", 0, 1, 1, "-"),
            dest = inout(reg) dest => _,
            src = inout(reg) src => _,
            len = inout(reg) length => _,
            s1 = out(reg) _,
            bail = label { return Err(Fault) },
            options(nostack),
        }
        Ok(())
    }
}

/// # Safety
/// `[dest, dest + length)` must be a reserved address range that can be
/// written without violating Rust's aliasing rules. `[src, src + length)` must
/// be a reserved address range.
pub(crate) unsafe fn try_memmove(
    dest: *mut u8,
    src: *const u8,
    length: usize,
) -> Result<(), Fault> {
    if dest.addr().wrapping_sub(src.addr()) >= length {
        // SAFETY: caller ensured.
        unsafe { try_copy_forward(dest, src, length) }
    } else {
        core::hint::cold_path();
        // SAFETY: caller ensured.
        unsafe { try_copy_backward(dest, src, length) }
    }
}

/// # Safety
/// `[dest, dest + length)` must be a reserved address range that can be
/// written without violating Rust's aliasing rules.
pub(crate) unsafe fn try_memset(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
    fn set1(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees the range is reserved, and any fault
        // is recovered via the descriptor by jumping to `bail`. `length` is
        // nonzero, so the loop ends after exactly `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                strb {c:w}, [{dest}], #1
                subs {len}, {len}, #1
                bne 1b
                2:",
                recovery_descriptor!("1b", "2b", "{bail}", "{dest}", "-", 0, 1, 1, "-"),
                dest = inout(reg) dest => _,
                c = in(reg) c,
                len = inout(reg) length => _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn set8(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees the range is reserved, and any fault
        // is recovered via the descriptor by jumping to `bail`. `length` is a
        // nonzero multiple of 8, so the loop ends after exactly `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                str {c:x}, [{dest}], #8
                subs {len}, {len}, #8
                bne 1b
                2:",
                recovery_descriptor!("1b", "2b", "{bail}", "{dest}", "-", 0, 8, 1, "-"),
                dest = inout(reg) dest => _,
                c = in(reg) c as u64 * 0x0101010101010101,
                len = inout(reg) length => _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn set32_zero(dest: *mut u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees the range is reserved, and any fault
        // is recovered via the descriptors by jumping to `bail`. `length` is a
        // nonzero multiple of 32, so the loop ends after exactly `length`
        // bytes.
        unsafe {
            core::arch::asm! {
                "
                1:
                str {zero:q}, [{dest}], #16
                3:
                str {zero:q}, [{dest}], #16
                4:
                subs {len}, {len}, #32
                bne 1b
                2:",
                recovery_descriptor!("1b", "3b", "{bail}", "{dest}", "-", 0, 16, 1, "-"),
                recovery_descriptor!("3b", "4b", "{bail}", "{dest}", "-", 0, 16, 1, "-"),
                dest = inout(reg) dest => _,
                zero = in(vreg) 0,
                len = inout(reg) length => _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    // `try_memset_with` only passes subranges of the caller's range, with
    // lengths that are nonzero multiples of each function's chunk size.
    crate::memcpy::try_memset_with(dest, c, length, set1, set8, set32_zero)
}

macro_rules! try_read {
    ($vis:vis $func:ident, $ty:ty, $asm:expr $(, $option:ident)*) => {
        /// # Safety
        /// `src` must be the start of a reserved address range covering the
        /// value. No alignment is required.
        #[inline]
        $vis unsafe fn $func(src: *const $ty) -> Result<$ty, Fault> {
            // SAFETY: the caller guarantees the range is reserved. A fault is
            // recovered via the descriptor by resuming at label 2 with `out`
            // (narrow loads) or X0 (`result`) set to -1. The asm only reads
            // memory and does not use the stack.
            unsafe {
                if const { size_of::<$ty>() < 8 } {
                    let out: u64;
                    core::arch::asm!(
                        "1:",
                        $asm,
                        "2:",
                        recovery_descriptor!("1b", "2b", ".", "{src}", "-", 0, "{width}", 0, "{out}"),
                        out = out(reg) out,
                        src = in(reg) src,
                        width = const size_of::<$ty>(),
                        options(nostack, preserves_flags $(, $option)*),
                    );
                    // Narrow loads zero-extend; recovery alone sets the sign bit.
                    return if (out as i64) < 0 { Err(Fault) } else { Ok(out as $ty) };
                }
                let out: u64;
                let result: i32;
                core::arch::asm!(
                    "1:",
                    $asm,
                    "mov w0, wzr",
                    "2:",
                    recovery_descriptor!("1b", "2b", ".", "{src}", "-", 0, "{width}", 0, "-"),
                    out = out(reg) out,
                    src = in(reg) src,
                    width = const size_of::<$ty>(),
                    lateout("x0") result,
                    options(nostack $(, $option)*),
                );
                if result == 0 {
                    Ok(out as $ty)
                } else {
                    Err(Fault)
                }
            }
        }
    };
}

try_read!(pub(crate) try_read8, u8, "ldrb {out:w}, [{src}]", readonly);
try_read!(pub(crate) try_read16, u16, "ldrh {out:w}, [{src}]", readonly);
try_read!(pub(crate) try_read32, u32, "ldr {out:w}, [{src}]", readonly);
try_read!(pub(crate) try_read64, u64, "ldr {out:x}, [{src}]", readonly);

// Use the RCsc load/store pair. Synchronizing loads must not use `readonly`.
try_read!(pub(crate) try_load32, u32, "ldar {out:w}, [{src}]");
try_read!(pub(crate) try_load64, u64, "ldar {out:x}, [{src}]");

macro_rules! try_write {
    ($vis:vis $func:ident, $ty:ty, $asm:expr) => {
        /// # Safety
        /// `dest` must be the start of a reserved address range covering the
        /// value, which can be written without violating Rust's aliasing
        /// rules. No alignment is required.
        #[inline]
        $vis unsafe fn $func(dest: *mut $ty, val: $ty) -> Result<(), Fault> {
            // SAFETY: the caller guarantees the range is reserved and
            // writable. A fault is recovered via the descriptor by jumping to
            // `bail`. The asm does not use the stack.
            unsafe {
                core::arch::asm!(
                    "1:",
                    $asm,
                    "2:",
                    recovery_descriptor!("1b", "2b", "{bail}", "{dest}", "-", 0, "{width}", 1, "-"),
                    dest = in(reg) dest,
                    val = in(reg) val as u64,
                    width = const size_of::<$ty>(),
                        bail = label { return Err(Fault) },
                    options(nostack),
                )
            }
            Ok(())
        }
    };
}

try_write!(pub(crate) try_write8, u8, "strb {val:w}, [{dest}]");
try_write!(pub(crate) try_write16, u16, "strh {val:w}, [{dest}]");
try_write!(pub(crate) try_write32, u32, "str {val:w}, [{dest}]");
try_write!(pub(crate) try_write64, u64, "str {val:x}, [{dest}]");
try_write!(pub(crate) try_store32, u32, "stlr {val:w}, [{dest}]");

macro_rules! try_cmpxchg {
    ($vis:vis $func:ident, $ty:ty, $asm:expr) => {
        /// # Safety
        /// `dest` must be the start of a reserved address range covering the
        /// value, which can be written without violating Rust's aliasing
        /// rules.
        $vis unsafe fn $func(
            dest: *mut $ty,
            expected: &mut $ty,
            desired: $ty,
        ) -> Result<bool, Fault> {
            let actual;
            let result: i32;
            // SAFETY: the caller guarantees the range is reserved and
            // writable. A fault is recovered via the descriptor by
            // resuming at label 2 with X0 (`result`) set to -1. The asm does
            // not use the stack.
            unsafe {
                core::arch::asm! {
                    "1:",
                    $asm,
                    "mov w0, wzr",
                    "2:",
                    recovery_descriptor!("1b", "2b", ".", "{dest}", "-", 0, "{width}", 2, "-"),
                    dest = in(reg) dest,
                    desired = in(reg) desired,
                    width = const size_of::<$ty>(),
                    expected = inout(reg) *expected => actual,
                    lateout("x0") result,
                    options(nostack),
                }
            };
            if result == 0 {
                if *expected == actual {
                    Ok(true)
                } else {
                    *expected = actual;
                    Ok(false)
                }
            } else {
                Err(Fault)
            }
        }
    }
}

try_cmpxchg!(pub(crate) try_cmpxchg8, u8, "casalb {expected:w}, {desired:w}, [{dest}]");
try_cmpxchg!(pub(crate) try_cmpxchg16, u16, "casalh {expected:w}, {desired:w}, [{dest}]");
try_cmpxchg!(pub(crate) try_cmpxchg32, u32, "casal {expected:w}, {desired:w}, [{dest}]");
try_cmpxchg!(pub(crate) try_cmpxchg64, u64, "casal {expected:x}, {desired:x}, [{dest}]");

/// # Safety
/// `[dest, dest + 16)` must be a reserved address range that can be written
/// without violating Rust's aliasing rules.
pub(crate) unsafe fn try_cmpxchg128(
    dest: *mut u128,
    expected: &mut u128,
    desired: u128,
) -> Result<bool, Fault> {
    let low: u64;
    let high: u64;
    let result: i32;
    // SAFETY: the caller guarantees the range is reserved and writable. A
    // fault is recovered via the descriptor by resuming at label 2 with X0
    // (`result`) set to -1. CASPAL requires consecutive even/odd register
    // pairs, which are allocated explicitly. The asm does not use the stack.
    unsafe {
        core::arch::asm! {
            "1:",
            "caspal x2, x3, x4, x5, [{dest}]",
            "mov w0, wzr",
            "2:",
            recovery_descriptor!("1b", "2b", ".", "{dest}", "-", 0, 16, 2, "-"),
            dest = in(reg) dest,
            inout("x2") *expected as u64 => low,
            inout("x3") (*expected >> 64) as u64 => high,
            in("x4") desired as u64,
            in("x5") (desired >> 64) as u64,
            lateout("x0") result,
            options(nostack),
        }
    }
    if result == 0 {
        let actual = (u128::from(high) << 64) | u128::from(low);
        if *expected == actual {
            Ok(true)
        } else {
            *expected = actual;
            Ok(false)
        }
    } else {
        Err(Fault)
    }
}
