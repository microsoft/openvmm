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
    let register = usize::from(register & 15);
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

pub(super) fn get_context_value(ctx: &Context, register: u8) -> [u8; 16] {
    if register < 32 {
        return (get_context_register(ctx, register) as u128).to_le_bytes();
    }
    let index = usize::from(register - 32);
    #[cfg(target_os = "linux")]
    // SAFETY: Linux supplies the FP/SIMD state with the signal context.
    unsafe {
        std::ptr::read((&raw const (*ctx.fpregs)._xmm[index]).cast())
    }
    #[cfg(windows)]
    // SAFETY: CONTEXT contains the saved XMM registers in its FXSAVE layout.
    unsafe {
        std::ptr::read((&raw const ctx.Anonymous.FltSave.XmmRegisters[index]).cast())
    }
}

// Keep register selection entirely in the descriptor section. The three
// groups encode full GPRs, byte GPRs, and SIMD registers respectively.
macro_rules! recovery_register {
    ("-") => { ".byte 255\n" };
    ($register:tt) => {
        concat!(
            ".set .Ltrycopy_register_matches, 0\n",
            ".set .Ltrycopy_register, 0\n",
            ".irp register,rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13,r14,r15,al,cl,dl,bl,spl,bpl,sil,dil,r8b,r9b,r10b,r11b,r12b,r13b,r14b,r15b,xmm0,xmm1,xmm2,xmm3,xmm4,xmm5,xmm6,xmm7,xmm8,xmm9,xmm10,xmm11,xmm12,xmm13,xmm14,xmm15\n",
            ".ifc ", $register, ",\\register\n",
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
/// `dest` must be an address that's reserved and can be written to without
/// violating Rust's aliasing rules. `src` must be an address that's reserved.
unsafe fn try_copy_forward(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
    fn copy1(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 1, 0, "-", copy(1, "{src}", "{dest}", "{len}", 0, 0, 0)),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 0, 1, 1, "{s1}", copy(1, "{src}", "{dest}", "{len}", 0, 0, 0)),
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
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 8, 0, "-", copy(1, "{src}", "{dest}", "{remaining}", 0, 0, 0)),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 0, 8, 1, "{s1}", copy(1, "{src}", "{dest}", "{remaining}", 0, 0, 0)),
                s1 = out(reg) _,
                i = inout(reg) 0u64 => _,
                src = in(reg) src,
                dest = in(reg) dest,
                len = in(reg) length & !7,
                remaining = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn copy32(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "4b", "{bail}", "{src}", "{i}", 0, 16, 0, "-", copy(1, "{src}", "{dest}", "{remaining}", 0, 0, 0)),
                recovery_descriptor!("4b", "5b", "{bail}", "{src}", "{i}", 16, 16, 0, "-", copy(1, "{src}", "{dest}", "{remaining}", 0, 0, 0)),
                recovery_descriptor!("5b", "6b", "{bail}", "{dest}", "{i}", 0, 16, 1, "{s1}", copy(1, "{src}", "{dest}", "{remaining}", 0, 0, 0)),
                recovery_descriptor!("6b", "7b", "{bail}", "{dest}", "{i}", 16, 16, 1, "{s2}", copy(1, "{src}", "{dest}", "{remaining}", 16, 16, -16)),
                s1 = out(xmm_reg) _,
                s2 = out(xmm_reg) _,
                i = inout(reg) 0u64 => _,
                src = in(reg) src,
                dest = in(reg) dest,
                len = in(reg) length & !31,
                remaining = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn copy_movsb(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
        // SAFETY: caller ensured.
        unsafe {
            core::arch::asm! {
                "2:",
                "rep movsb",
                "3:",
                recovery_descriptor!("2b", "3b", "{bail}", "rsi", "-", 0, 1, 3, "rdi", copy(2, "rsi", "rdi", "rcx", 0, 0, 0)),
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
    crate::memcpy::try_copy_forward_with(dest, src, length, copy1, copy8, copy32)
}

/// # Safety
/// `dest` must be an address that's reserved and can be written to without
/// violating Rust's aliasing rules. `src` must be an address that's reserved.
unsafe fn try_copy_backward(dest: *mut u8, src: *const u8, length: usize) -> Result<(), Fault> {
    // Note, `rep movsb` with the direction flag set is slow, but this path
    // should be rare.
    // SAFETY: caller ensured.
    unsafe {
        core::arch::asm! {
            "2:",
            "std",
            "rep movsb",
            "cld", // note: `set_context_ip_and_result` will clear this in the failure case
            "3:",
            recovery_descriptor!("2b", "3b", "{bail}", "rsi", "-", 0, 1, 3, "rdi", copy(3, "rsi", "rdi", "rcx", 0, 0, 0)),
            inout("rdi") dest.add(length - 1) => _,
            inout("rsi") src.add(length - 1) => _,
            inout("rcx") length => _,
            bail = label { return Err(Fault) },
            options(nostack),
        }
    }
    Ok(())
}

/// # Safety
/// `dest` must be an address that's reserved and can be written to without
/// violating Rust's aliasing rules. `src` must be an address that's reserved.
pub(crate) unsafe fn try_memmove(
    dest: *mut u8,
    src: *const u8,
    length: usize,
) -> Result<(), Fault> {
    if (dest as usize).wrapping_sub(src as usize) >= length {
        // SAFETY: caller ensured.
        unsafe { try_copy_forward(dest, src, length) }
    } else {
        core::hint::cold_path();
        // SAFETY: caller ensured.
        unsafe { try_copy_backward(dest, src, length) }
    }
}

/// # Safety
/// `dest` must be an address that's reserved and can be written to without
/// violating Rust's aliasing rules.
pub(crate) unsafe fn try_memset(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
    fn set_stosb(dest: *mut u8, c: u8, length: usize) -> Result<(), Fault> {
        // SAFETY: caller ensured.
        unsafe {
            core::arch::asm! {
                "2:",
                "rep stosb",
                "3:",
                recovery_descriptor!("2b", "3b", "{bail}", "rdi", "-", 0, 1, 1, "al", copy(5, "-", "rdi", "rcx", 0, 0, 0)),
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
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "{i}", 0, 1, 1, "{c}", copy(4, "-", "{dest}", "{len}", 0, 0, 0)),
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
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "{i}", 0, 8, 1, "{c}", copy(4, "-", "{dest}", "{remaining}", 0, 0, 0)),
                c = in(reg) c as u64 * 0x0101010101010101,
                i = inout(reg) 0u64 => _,
                dest = in(reg) dest,
                len = in(reg) length & !7,
                remaining = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    fn set32_zero(dest: *mut u8, length: usize) -> Result<(), Fault> {
        // SAFETY: caller ensured.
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
                recovery_descriptor!("2b", "4b", "{bail}", "{dest}", "{i}", 0, 16, 1, "{c}", copy(4, "-", "{dest}", "{remaining}", 0, 0, 0)),
                recovery_descriptor!("4b", "5b", "{bail}", "{dest}", "{i}", 16, 16, 1, "{c}", copy(4, "-", "{dest}", "{remaining}", 0, 16, -16)),
                c = in(xmm_reg) 0,
                i = inout(reg) 0u64 => _,
                dest = in(reg) dest,
                len = in(reg) length & !31,
                remaining = in(reg) length,
                bail = label { return Err(Fault) },
                options(nostack),
            }
        }
        Ok(())
    }

    if length >= 1024 {
        return set_stosb(dest, c, length);
    }
    crate::memcpy::try_memset_with(dest, c, length, set1, set8, set32_zero)
}

macro_rules! try_read {
    ($vis:vis $func:ident, $ty:ty, $asm:expr) => {
        /// # Safety
        /// `src` must be an address that's reserved.
        $vis unsafe fn $func(src: *const $ty) -> Result<$ty, Fault> {
            // SAFETY: caller ensured.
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
                        options(nostack, readonly, preserves_flags),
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
                    options(nostack, readonly),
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

try_read!(pub(crate) try_read8, u8, "movzx {out:e}, byte ptr [{src}]");
try_read!(pub(crate) try_read16, u16, "movzx {out:e}, word ptr [{src}]");
try_read!(pub(crate) try_read32, u32, "mov {out:e}, dword ptr [{src}]");
try_read!(pub(crate) try_read64, u64, "mov {out:r}, qword ptr [{src}]");

macro_rules! try_write {
    ($vis:vis $func:ident, $ty:ty, $asm:expr) => {
        /// # Safety
        /// `dest` must be an address that's reserved and can be written to
        /// without violating Rust's aliasing rules.
        $vis unsafe fn $func(dest: *mut $ty, val: $ty) -> Result<(), Fault> {
            // SAFETY: caller ensured.
            unsafe {
                core::arch::asm!(
                    "2:",
                    $asm,
                    "3:",
                    recovery_descriptor!("2b", "3b", "{bail}", "{dest}", "-", 0, "{width}", 1, "{val}"),
                    dest = in(reg) dest,
                    val = in(reg) val as u64,
                    width = const size_of::<$ty>(),
                    bail = label { return Err(Fault) },
                    options(nostack, preserves_flags),
                )
            }
            Ok(())
        }
    };
}

try_write!(pub(crate) try_write8, u8, "mov byte ptr [{dest}], {val:l}");
try_write!(pub(crate) try_write16, u16, "mov word ptr [{dest}], {val:x}");
try_write!(pub(crate) try_write32, u32, "mov dword ptr [{dest}], {val:e}");
try_write!(pub(crate) try_write64, u64, "mov qword ptr [{dest}], {val:r}");

macro_rules! try_cmpxchg {
    ($vis:vis $func:ident, $ty:ty, $ax:tt, $reg_kind:tt, $data:tt, $asm:expr) => {
        /// # Safety
        /// `dest` must be an address that's reserved and can be written to
        /// without violating Rust's aliasing rules.
        $vis unsafe fn $func(
            dest: *mut $ty,
            expected: &mut $ty,
            desired: $ty,
        ) -> Result<bool, Fault> {
            let actual;
            let result: i8;
            // SAFETY: caller ensured.
            unsafe {
                core::arch::asm! {
                    "2:",
                    $asm,
                    "setz cl",
                    "3:",
                    recovery_descriptor!("2b", "3b", ".", "{dest}", "-", 0, "{width}", 2, $data, atomic("-", "rax", "-")),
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

try_cmpxchg!(pub(crate) try_cmpxchg8, u8, "al", reg_byte, "{desired}", "lock cmpxchg byte ptr [{dest}], {desired}");
try_cmpxchg!(pub(crate) try_cmpxchg16, u16, "ax", reg, "{desired:r}", "lock cmpxchg word ptr [{dest}], {desired:x}");
try_cmpxchg!(pub(crate) try_cmpxchg32, u32, "eax", reg, "{desired:r}", "lock cmpxchg dword ptr [{dest}], {desired:e}");
try_cmpxchg!(pub(crate) try_cmpxchg64, u64, "rax", reg, "{desired:r}", "lock cmpxchg qword ptr [{dest}], {desired:r}");

/// # Safety
/// `dest` must be an address that's reserved and can be written to without
/// violating Rust's aliasing rules.
/// The CPU must support CMPXCHG16B.
pub(crate) unsafe fn try_cmpxchg128(
    dest: *mut u128,
    expected: &mut u128,
    desired: u128,
) -> Result<bool, Fault> {
    let low: u64;
    let high: u64;
    let result: u64;
    // SAFETY: caller ensured. Preserve LLVM's reserved RBX in RSI and restore
    // it on both success and fault recovery (which resumes at label 3).
    unsafe {
        core::arch::asm! {
            "xchg rbx, rsi",
            "2:",
            "lock cmpxchg16b [rdi]",
            "setz cl",
            "3:",
            "xchg rbx, rsi",
            recovery_descriptor!("2b", "3b", ".", "rdi", "-", 0, 16, 2, "rbx", atomic("rcx", "rax", "rdx")),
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
