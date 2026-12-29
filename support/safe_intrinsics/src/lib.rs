// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provides a safe wrapper around some CPU instructions.
//!
//! This is needed because Rust's intrinsics are marked unsafe (despite
//! these few being completely safe to invoke).

#![no_std]
// UNSAFETY: Calling a cpu intrinsic.
#![expect(unsafe_code)]

/// Invokes the cpuid instruction with input values `eax` and `ecx`.
#[cfg(target_arch = "x86_64")]
pub fn cpuid(eax: u32, ecx: u32) -> core::arch::x86_64::CpuidResult {
    core::arch::x86_64::__cpuid_count(eax, ecx)
}

/// Invokes the rdtsc instruction.
#[cfg(target_arch = "x86_64")]
pub fn rdtsc() -> u64 {
    // SAFETY: RDTSC is supported by every x86_64 processor and only reads the
    // timestamp counter; it does not access memory. (If the OS disables it for
    // user mode, it faults deterministically rather than causing UB.)
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Emit a store fence to flush the processor's store buffer
pub fn store_fence() {
    cfg_select! {
        target_arch = "x86_64" => {
            // SAFETY: `_mm_sfence` requires the `sse` target feature, which
            // may be disabled for soft-float targets (e.g.
            // `x86_64-unknown-none`), but SFENCE itself is supported by every
            // x86_64 processor. It only orders prior stores.
            unsafe { core::arch::x86_64::_mm_sfence() }
        }
        target_arch = "aarch64" => {
            // SAFETY: DSB ST is available at all exception levels and only
            // orders prior stores; it has no operands and does not touch the
            // stack. Memory is not marked `nomem` so that the compiler treats
            // it as a barrier.
            unsafe { core::arch::asm!("dsb st", options(nostack)) };
        }
    }

    // Make the compiler aware.
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
}

/// Read the CNTFRQ_EL0 system register, which contains the frequency of the
/// system timer in Hz. This is used to determine the frequency of the
/// system timer for the current execution level (EL0).
#[cfg(target_arch = "aarch64")]
pub fn read_cntfrq_el0() -> u64 {
    let freq: u64;
    // SAFETY: no safety requirements, just reading an EL0 sysreg
    unsafe {
        core::arch::asm!(
            "mrs {cntfrq}, cntfrq_el0",
            cntfrq = out(reg) freq,
            options(nomem, nostack, preserves_flags)
        );
    };
    freq
}
