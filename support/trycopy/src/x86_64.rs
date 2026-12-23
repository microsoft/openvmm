// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(target_arch = "x86_64")]

use super::Context;
use super::Fault;
use super::recovery_descriptor;

pub(super) const RESULT_REGISTER: u8 = 1; // RCX

#[cfg(target_os = "linux")]
const REGISTERS: [i32; 16] = [
    libc::REG_RAX,
    libc::REG_RCX,
    libc::REG_RDX,
    libc::REG_RBX,
    libc::REG_RSP,
    libc::REG_RBP,
    libc::REG_RSI,
    libc::REG_RDI,
    libc::REG_R8,
    libc::REG_R9,
    libc::REG_R10,
    libc::REG_R11,
    libc::REG_R12,
    libc::REG_R13,
    libc::REG_R14,
    libc::REG_R15,
];

pub(super) fn get_context_register(ctx: &Context, register: u8) -> usize {
    if register == u8::MAX {
        return 0;
    }
    let register = usize::from(register);
    #[cfg(target_os = "linux")]
    {
        ctx.gregs[REGISTERS[register] as usize] as usize
    }
    #[cfg(windows)]
    {
        [
            ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi, ctx.R8, ctx.R9,
            ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
        ][register] as usize
    }
}

// Encode the compiler-allocated GPRs only in the descriptor section.
macro_rules! recovery_register {
    ("-") => {
        ".byte 255\n"
    };
    ($register:tt) => {
        concat!(
            ".set .Ltrycopy_register_matches, 0\n",
            ".set .Ltrycopy_register, 0\n",
            ".irp register,rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13,r14,r15\n",
            ".ifc ",
            $register,
            ",\\register\n",
            ".byte .Ltrycopy_register\n",
            ".set .Ltrycopy_register_matches, .Ltrycopy_register_matches + 1\n",
            ".endif\n",
            ".set .Ltrycopy_register, .Ltrycopy_register + 1\n",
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
        ctx.gregs[libc::REG_RIP as usize] as _
    }
    #[cfg(target_os = "windows")]
    {
        ctx.Rip as _
    }
}

pub(super) fn set_context_ip_and_result(ctx: &mut Context, ip: usize, result: Option<(u8, isize)>) {
    // This function also clears the direction flag to restore the ABI expectation.
    const DIRECTION_FLAG_MASK: u32 = 0x400;
    #[cfg(target_os = "linux")]
    {
        ctx.gregs[libc::REG_RIP as usize] = ip as _;
        if let Some((register, result)) = result {
            ctx.gregs[REGISTERS[usize::from(register)] as usize] = result as _;
        }
        ctx.gregs[libc::REG_EFL as usize] &= !(DIRECTION_FLAG_MASK as libc::greg_t);
    }
    #[cfg(target_os = "windows")]
    {
        ctx.Rip = ip as _;
        if let Some((register, result)) = result {
            let registers = [
                &mut ctx.Rax,
                &mut ctx.Rcx,
                &mut ctx.Rdx,
                &mut ctx.Rbx,
                &mut ctx.Rsp,
                &mut ctx.Rbp,
                &mut ctx.Rsi,
                &mut ctx.Rdi,
                &mut ctx.R8,
                &mut ctx.R9,
                &mut ctx.R10,
                &mut ctx.R11,
                &mut ctx.R12,
                &mut ctx.R13,
                &mut ctx.R14,
                &mut ctx.R15,
            ];
            *registers[usize::from(register)] = result as _;
        }
        ctx.EFlags &= !DIRECTION_FLAG_MASK;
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
                2:
                mov {s1}, byte ptr [{src} + {i}]
                4:
                mov byte ptr [{dest} + {i}], {s1}
                5:
                inc {i}
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 1, 0, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 0, 1, 1, "-"),
                s1 = out(reg_byte) _,
                i = inout(reg) 0u64 => _,
                src = in(reg) src,
                dest = in(reg) dest,
                len = in(reg) length,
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
                2:
                mov {s1}, qword ptr [{src} + {i}]
                4:
                mov qword ptr [{dest} + {i}], {s1}
                5:
                add {i}, 8
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 8, 0, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 0, 8, 1, "-"),
                s1 = out(reg) _,
                i = inout(reg) 0u64 => _,
                src = in(reg) src,
                dest = in(reg) dest,
                len = in(reg) length,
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
                2:
                movdqu {s1}, xmmword ptr [{src} + {i}]
                4:
                movdqu {s2}, xmmword ptr [{src} + {i} + 16]
                5:
                movdqu xmmword ptr [{dest} + {i}], {s1}
                6:
                movdqu xmmword ptr [{dest} + {i} + 16], {s2}
                7:
                add {i}, 32
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 16, 0, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{src}", "{i}", 16, 16, 0, "-"),
                recovery_descriptor!("5b", "6b", "{bail}", "{dest}", "{i}", 0, 16, 1, "-"),
                recovery_descriptor!("6b", "7b", "{bail}", "{dest}", "{i}", 16, 16, 1, "-"),
                s1 = out(xmm_reg) _,
                s2 = out(xmm_reg) _,
                i = inout(reg) 0u64 => _,
                src = in(reg) src,
                dest = in(reg) dest,
                len = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn copy_movsb(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees both ranges are reserved, and any
        // fault is recovered via the descriptor by jumping to `bail`.
        // `rep movsb` copies exactly `rcx = length` bytes forward, since the
        // ABI guarantees the direction flag is clear.
        unsafe {
            core::arch::asm! {
                "2:",
                "rep movsb",
                "3:",
                recovery_descriptor!("2b", "3b", "{bail}", "rsi", "-", 0, 1, 3, "rdi"),
                inout("rdi") dest => _,
                inout("rsi") src => _,
                inout("rcx") length => _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    if length >= 1024 {
        return copy_movsb(dest, src, length);
    }
    // `try_copy_forward_with` only passes subranges of the caller's ranges,
    // with lengths that are nonzero multiples of each function's chunk size.
    crate::memcpy::try_copy_forward_with(dest, src, length, copy1, copy8, copy32)
}

/// # Safety
/// Same as for `try_copy_forward`, and `length` must be nonzero.
unsafe fn try_copy_backward(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
    // Note, `rep movsb` with the direction flag set is slow, but this path
    // should be rare.
    // SAFETY: the caller guarantees both ranges are reserved, and any fault is
    // recovered via the descriptor by jumping to `bail`. With the direction
    // flag set, `rep movsb` copies `length` bytes downward from the last byte
    // of each range. The flag is cleared again on success by `cld`, and on
    // failure by `set_context_ip_and_result`.
    unsafe {
        core::arch::asm! {
            "2:",
            "std",
            "rep movsb",
            "cld", // note: `set_context_ip_and_result` will clear this in the failure case
            "3:",
            recovery_descriptor!("2b", "3b", "{bail}", "rsi", "-", 0, 1, 3, "rdi"),
            inout("rdi") dest.wrapping_add(length - 1) => _,
            inout("rsi") src.wrapping_add(length - 1) => _,
            inout("rcx") length => _,
            bail = label { return Err(Fault) },
            options(nostack),
        }
    }
    Ok(())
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
        // SAFETY: guaranteed by the caller. `length` is nonzero, since
        // otherwise the forward path is taken.
        unsafe { try_copy_backward(dest, src, length) }
    }
}

/// # Safety
/// `[dest, dest + length)` must be a reserved address range that can be
/// written without violating Rust's aliasing rules.
pub(crate) unsafe fn try_memset(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
    fn set_stosb(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees the range is reserved, and any fault
        // is recovered via the descriptor by jumping to `bail`. `rep stosb`
        // writes exactly `rcx = length` bytes forward, since the ABI
        // guarantees the direction flag is clear.
        unsafe {
            core::arch::asm! {
                "2:",
                "rep stosb",
                "3:",
                recovery_descriptor!("2b", "3b", "{bail}", "rdi", "-", 0, 1, 1, "-"),
                inout("rdi") dest => _,
                in("al") c,
                inout("rcx") length => _,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn set1(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
        // SAFETY: the caller guarantees the range is reserved, and any fault
        // is recovered via the descriptor by jumping to `bail`. `length` is
        // nonzero, so the loop ends after exactly `length` bytes.
        unsafe {
            core::arch::asm! {
                "
                2:
                mov byte ptr [{dest} + {i}], {c}
                inc {i}
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "{i}", 0, 1, 1, "-"),
                c = in(reg_byte) c,
                i = inout(reg) 0u64 => _,
                dest = in(reg) dest,
                len = in(reg) length,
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
                2:
                mov qword ptr [{dest} + {i}], {c}
                add {i}, 8
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "{i}", 0, 8, 1, "-"),
                c = in(reg) c as u64 * 0x0101010101010101,
                i = inout(reg) 0u64 => _,
                dest = in(reg) dest,
                len = in(reg) length,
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
                2:
                movdqu xmmword ptr [{dest} + {i}], {c}
                4:
                movdqu xmmword ptr [{dest} + {i} + 16], {c}
                5:
                add {i}, 32
                cmp {i}, {len}
                jne 2b
                3:
                ",
                recovery_descriptor!("2b", "4b", "{bail}", "{dest}", "{i}", 0, 16, 1, "-"),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 16, 16, 1, "-"),
                c = in(xmm_reg) 0,
                i = inout(reg) 0u64 => _,
                dest = in(reg) dest,
                len = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    if length >= 1024 {
        return set_stosb(dest, c, length);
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
            // recovered via the descriptor by resuming at label 3 with `out`
            // (narrow loads) or RCX (`result`) set to -1. The asm only reads
            // memory and does not use the stack.
            unsafe {
                if const { size_of::<$ty>() < 8 } {
                    let out: u64;
                    core::arch::asm!(
                        "2:",
                        $asm,
                        "3:",
                        recovery_descriptor!("2b", "3b", ".", "{src}", "-", 0, "{width}", 0, "{out}"),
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
                    "2:",
                    $asm,
                    "xor ecx, ecx",
                    "3:",
                    recovery_descriptor!("2b", "3b", ".", "{src}", "-", 0, "{width}", 0, "-"),
                    out = out(reg) out,
                    src = in(reg) src,
                    width = const size_of::<$ty>(),
                    lateout("rcx") result,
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

try_read!(pub(crate) try_read8, u8, "movzx {out:e}, byte ptr [{src}]", readonly);
try_read!(pub(crate) try_read16, u16, "movzx {out:e}, word ptr [{src}]", readonly);
try_read!(pub(crate) try_read32, u32, "mov {out:e}, dword ptr [{src}]", readonly);
try_read!(pub(crate) try_read64, u64, "mov {out:r}, qword ptr [{src}]", readonly);

// Aligned MOV is an atomic load on x86-64. Unlike volatile reads, these
// synchronize with stores, so the compiler must see a full memory clobber.
try_read!(pub(crate) try_load32, u32, "mov {out:e}, dword ptr [{src}]");
try_read!(pub(crate) try_load64, u64, "mov {out:r}, qword ptr [{src}]");

macro_rules! try_write {
    ($vis:vis $func:ident, $ty:ty, $asm:expr, $operand:ident $(=> $out:tt)?) => {
        /// # Safety
        /// `dest` must be the start of a reserved address range covering the
        /// value, which can be written without violating Rust's aliasing
        /// rules. No alignment is required.
        #[inline]
        $vis unsafe fn $func(dest: *mut $ty, val: $ty) -> Result<(), Fault> {
            // SAFETY: the caller guarantees the range is reserved and
            // writable. A fault is recovered via the descriptor by jumping to
            // `bail`. The asm does not use the stack or modify flags.
            unsafe {
                core::arch::asm!(
                    "2:",
                    $asm,
                    "3:",
                    recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "-", 0, "{width}", 1, "-"),
                    dest = in(reg) dest,
                    val = $operand(reg) val as u64 $(=> $out)?,
                    width = const size_of::<$ty>(),
                    bail = label { return Err(Fault) },
                    options(nostack, preserves_flags),
                )
            }
            Ok(())
        }
    };
}

try_write!(pub(crate) try_write8, u8, "mov byte ptr [{dest}], {val:l}", in);
try_write!(pub(crate) try_write16, u16, "mov word ptr [{dest}], {val:x}", in);
try_write!(pub(crate) try_write32, u32, "mov dword ptr [{dest}], {val:e}", in);
try_write!(pub(crate) try_write64, u64, "mov qword ptr [{dest}], {val:r}", in);

// XCHG with memory is implicitly locked and orders subsequent loads.
try_write!(pub(crate) try_store32, u32, "xchg dword ptr [{dest}], {val:e}", inout => _);

macro_rules! try_cmpxchg {
    ($vis:vis $func:ident, $ty:ty, $ax:tt, $reg_kind:tt, $asm:expr) => {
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
            let result: i8;
            // SAFETY: the caller guarantees the range is reserved and
            // writable. A fault is recovered via the descriptor by resuming at
            // label 3 with RCX (`result`) set to -1. Otherwise, `setz` sets
            // `result` to 1 on success or 0 on comparison failure. The asm
            // does not use the stack.
            unsafe {
                core::arch::asm! {
                    "2:",
                    $asm,
                    "setz cl",
                    "3:",
                    recovery_descriptor!("2b", "3b", ".", "{dest}", "-", 0, "{width}", 2, "-"),
                    dest = in(reg) dest,
                    desired = in($reg_kind) desired,
                    width = const size_of::<$ty>(),
                    inout($ax) *expected => actual,
                    lateout("cl") result,
                    options(nostack),
                }
            };
            if result > 0 {
                Ok(true)
            } else if result == 0 {
                *expected = actual;
                Ok(false)
            } else {
                Err(Fault)
            }
        }
    };
}

try_cmpxchg!(pub(crate) try_cmpxchg8, u8, "al", reg_byte, "lock cmpxchg byte ptr [{dest}], {desired}");
try_cmpxchg!(pub(crate) try_cmpxchg16, u16, "ax", reg, "lock cmpxchg word ptr [{dest}], {desired:x}");
try_cmpxchg!(pub(crate) try_cmpxchg32, u32, "eax", reg, "lock cmpxchg dword ptr [{dest}], {desired:e}");
try_cmpxchg!(pub(crate) try_cmpxchg64, u64, "rax", reg, "lock cmpxchg qword ptr [{dest}], {desired:r}");

/// # Safety
/// `[dest, dest + 16)` must be a reserved address range that can be written
/// without violating Rust's aliasing rules. The CPU must support CMPXCHG16B
/// (otherwise the instruction raises #UD, which is not recovered).
pub(crate) unsafe fn try_cmpxchg128(
    dest: *mut u128,
    expected: &mut u128,
    desired: u128,
) -> Result<bool, Fault> {
    let low: u64;
    let high: u64;
    let result: u64;
    // SAFETY: the caller guarantees the range is reserved and writable and
    // that CMPXCHG16B is supported. A fault (including #GP for a misaligned
    // `dest`) is recovered via the descriptor by resuming at label 3 with RCX
    // (`result`) set to -1. LLVM's reserved RBX is preserved in RSI and
    // restored on both success and fault recovery (both reach label 3).
    unsafe {
        core::arch::asm! {
            "xchg rbx, rsi",
            "2:",
            "lock cmpxchg16b [rdi]",
            "setz cl",
            "3:",
            "xchg rbx, rsi",
            recovery_descriptor!("2b", "3b", ".", "rdi", "-", 0, 16, 2, "-"),
            in("rdi") dest,
            inout("rsi") desired as u64 => _,
            inout("rax") *expected as u64 => low,
            inout("rdx") (*expected >> 64) as u64 => high,
            inout("rcx") (desired >> 64) as u64 => result,
            options(nostack),
        }
    }
    if result as i8 > 0 {
        Ok(true)
    } else if result as i8 == 0 {
        *expected = (u128::from(high) << 64) | u128::from(low);
        Ok(false)
    } else {
        Err(Fault)
    }
}
