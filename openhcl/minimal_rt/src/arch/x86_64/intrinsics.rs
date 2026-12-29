// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! x86_64 intrinsics.

/// Causes a processor fault.
pub fn fault() -> ! {
    // SAFETY: `ud2` raises an invalid opcode exception. The boot environment
    // never resumes execution after it, as `noreturn` requires.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}

/// Spins forever, preserving some context in the registers.
pub fn dead_loop(code0: u64, code1: u64, code2: u64) -> ! {
    // SAFETY: The asm is an infinite loop that only reads its input registers,
    // so it never returns, as `noreturn` requires.
    unsafe {
        core::arch::asm!("1: jmp 1b", in ("rdi") code0, in ("rsi") code1, in ("rax") code2, options(att_syntax, noreturn));
    }
}
