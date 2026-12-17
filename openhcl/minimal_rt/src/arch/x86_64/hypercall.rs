// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hypercall architecture-dependent infrastructure.
//!
//! The hypercall ABI for x64 is well documented in the TLFS.

unsafe extern "C" {
    /// The hypercall page. The actual hypercall page must be mapped on top of
    /// this page before it is used.
    ///
    /// This is overlaid by the hypervisor, so Rust code should only use its
    /// address and must not create references to it.
    pub static mut HYPERCALL_PAGE: [u8; 4096];
}

core::arch::global_asm! {
    r#"
.globl HYPERCALL_PAGE
.align 4096
HYPERCALL_PAGE:
    ud2
    .skip 4094, 0xcc
"#,
}

/// Invokes a standard hypercall, or a fast hypercall with at most two input
/// words and zero output words.
///
/// # Safety
/// The caller must ensure the hypercall is safe to issue, and that the
/// input/output pages are not being concurrently used elsewhere. For fast
/// hypercalls, the caller must ensure that there are no output words so that
/// there is no register corruption.
pub unsafe fn invoke_hypercall(
    control: hvdef::hypercall::Control,
    input_gpa_or_fast1: u64,
    output_gpa_or_fast2: u64,
) -> hvdef::hypercall::HypercallOutput {
    let output: u64;
    // SAFETY: The hypercall page code (once mapped by the hypervisor) issues
    // the hypercall with the control in RCX and the inputs in RDX and R8, and
    // returns the status in RAX. RCX is declared clobbered; the caller
    // guarantees there is no register output, so other registers are
    // preserved. The `call` uses the stack, which is allowed since `nostack`
    // is not specified. The caller guarantees that the hypercall and its
    // accesses to the input/output pages are safe.
    unsafe {
        core::arch::asm! {
            "call {hypercall_page}",
            hypercall_page = sym HYPERCALL_PAGE,
            inout("rcx") u64::from(control) => _,
            in("rdx") input_gpa_or_fast1,
            in("r8") output_gpa_or_fast2,
            out("rax") output,
        }
    }
    output.into()
}
