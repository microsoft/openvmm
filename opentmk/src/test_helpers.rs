// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Helpers for authoring OpenTMK tests.

#[macro_export]
/// Generates a function that calls the given symbol saving and restoring general purpose registers around the call.
///
/// The symbol must be a function that takes no arguments and returns nothing.
/// The generated function is `unsafe`, with the same safety requirements as
/// the symbol.
macro_rules! create_function_with_restore {
    ($func_name:ident, $symbol:ident) => {
        /// Calls the wrapped function, saving and restoring the general purpose
        /// registers around the call.
        ///
        /// # Safety
        ///
        /// The caller must uphold the wrapped function's safety requirements.
        #[inline(never)]
        // avoiding inline for debuggability in release builds.
        unsafe fn $func_name() {
            // SAFETY: The symbol takes no arguments and returns nothing, and
            // the caller upholds its safety requirements. The GPRs are saved
            // and restored around the call, the stack is aligned and has shadow
            // space for the call, and the remaining volatile registers are
            // declared clobbered.
            unsafe {
                ::core::arch::asm!("
                    push rax
                    push rbx
                    push rcx
                    push rdx
                    push rsi
                    push rdi
                    push rbp
                    push r8
                    push r9
                    push r10
                    push r11
                    push r12
                    push r13
                    push r14
                    push r15
                    sub rsp, 40
                    call {}
                    add rsp, 40
                    pop r15
                    pop r14
                    pop r13
                    pop r12
                    pop r11
                    pop r10
                    pop r9
                    pop r8
                    pop rbp
                    pop rdi
                    pop rsi
                    pop rdx
                    pop rcx
                    pop rbx
                    pop rax
                ", sym $symbol, clobber_abi("C"));
            }
        }
    };
}
