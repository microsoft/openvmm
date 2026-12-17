// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The exception handlers that the shim installs before it calls the Linux
//! EFI stub.
//!
//! The EFI stub runs `CPUID`, and under SEV-SNP that raises a `#VC`
//! exception. Firmware must handle it, as OVMF does. The `#VC` handler answers
//! `CPUID` from the measured SNP CPUID page, as the Linux early `#VC` handler
//! does. Any other `#VC` reason, and every other exception, stops the guest.
//!
//! The handlers stay installed after ExitBootServices, until Linux loads its
//! own IDT. The shim image is runtime-services memory, so Linux does not reuse
//! it.

use x86defs::cpuid::CpuidFunction;
use x86defs::snp::HV_PSP_CPUID_LEAF_COUNT_MAX;
use x86defs::snp::HvPspCpuidPage;
use x86defs::snp::SevExitCode;

/// Returns `true` if the CPUID leaf has subleaves selected by ECX.
///
/// This is Linux's `cpuid_function_is_indexed()`
/// (`arch/x86/include/asm/cpuid/api.h`), plus the other leaves that the Intel
/// SDM Vol. 2A (`CPUID`) and the AMD APM Vol. 3 (Appendix E) define with
/// subleaves.
fn is_indexed_leaf(leaf: u32) -> bool {
    matches!(
        CpuidFunction(leaf),
        CpuidFunction::CacheParameters
            | CpuidFunction::ExtendedFeatures
            | CpuidFunction::ExtendedTopologyEnumeration
            | CpuidFunction::ExtendedStateEnumeration
            | CpuidFunction::RdtmEnumeration
            | CpuidFunction::RdtaEnumeration
            | CpuidFunction::SgxEnumeration
            | CpuidFunction::IptEnumeration
            | CpuidFunction::SocVendorAttributeEnumeration
            | CpuidFunction::DeterministicAddressTranslation
            | CpuidFunction::TileInformation
            | CpuidFunction::TmulInformation
            | CpuidFunction::V2ExtendedTopologyEnumeration
            | CpuidFunction::HistoryResetFeatures
            | CpuidFunction::ArchPerfmonExtended
            | CpuidFunction::Avx10ConvergedIsa
            | CpuidFunction::CacheTopologyDefinition
            | CpuidFunction::ExtendedPlatformQos
            | CpuidFunction::ExtendedCpuTopology
    )
}

/// Returns EAX, EBX, ECX, and EDX for `CPUID(leaf, subleaf)` from the SNP
/// CPUID page. A leaf that the page does not list returns zeros.
pub(crate) fn cpuid(page: &HvPspCpuidPage, leaf: u32, subleaf: u32) -> [u32; 4] {
    let count = (page.count as usize).min(HV_PSP_CPUID_LEAF_COUNT_MAX);
    page.cpuid_leaf_info[..count]
        .iter()
        .find(|entry| entry.eax_in == leaf && (!is_indexed_leaf(leaf) || entry.ecx_in == subleaf))
        .map_or([0; 4], |entry| {
            [entry.eax_out, entry.ebx_out, entry.ecx_out, entry.edx_out]
        })
}

/// The registers that `vc_entry` saves, followed by the CPU's exception
/// frame.
#[repr(C)]
#[derive(zerocopy::FromZeros)]
pub(crate) struct VcFrame {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rbp: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    rcx: u64,
    rbx: u64,
    rax: u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

/// The `CPUID` instruction.
const CPUID_OPCODE: [u8; 2] = [0x0f, 0xa2];

/// Handles a `#VC` exception, if it is for a `CPUID` instruction. Returns
/// `false`, without changing the frame, for anything else.
///
/// The host can inject a `#VC` with any error code, so this checks the
/// instruction at RIP before it trusts the CPUID error code. `instruction`
/// reads the two bytes at an address.
#[cfg_attr(not(any(minimal_rt, test)), expect(dead_code))]
fn handle_vc(
    frame: &mut VcFrame,
    page: &HvPspCpuidPage,
    instruction: impl FnOnce(u64) -> [u8; 2],
) -> bool {
    if frame.error_code != SevExitCode::CPUID.0 || instruction(frame.rip) != CPUID_OPCODE {
        return false;
    }
    let [eax, ebx, ecx, edx] = cpuid(page, frame.rax as u32, frame.rcx as u32);
    frame.rax = eax.into();
    frame.rbx = ebx.into();
    frame.rcx = ecx.into();
    frame.rdx = edx.into();
    frame.rip += CPUID_OPCODE.len() as u64;
    true
}

#[cfg(minimal_rt)]
pub(crate) use guest::install_exception_handlers;

#[cfg(minimal_rt)]
mod guest {
    use crate::Failure;
    use crate::terminate;
    use core::sync::atomic::AtomicU64;
    use core::sync::atomic::Ordering::Relaxed;
    use x86defs::DescriptorTableRegister;
    use x86defs::Exception;
    use x86defs::IdtAttributes;
    use x86defs::IdtEntry64;
    use x86defs::X64_IDT_GATE_TYPE_INTERRUPT;
    use x86defs::snp::HvPspCpuidPage;

    /// The number of vectors that x86 reserves for exceptions (Intel SDM
    /// Vol. 3A 6.2; AMD APM Vol. 2 8.2).
    const EXCEPTION_COUNT: usize = 32;

    #[repr(C, align(16))]
    struct Idt([IdtEntry64; EXCEPTION_COUNT]);

    static mut IDT: Idt = Idt([IdtEntry64 {
        offset_low: 0,
        selector: 0,
        attributes: IdtAttributes::new(),
        offset_middle: 0,
        offset_high: 0,
        reserved: 0,
    }; EXCEPTION_COUNT]);

    /// The measured CPUID page. `install_exception_handlers` sets it before
    /// any `#VC` can occur.
    static mut CPUID_PAGE: u64 = 0;

    core::arch::global_asm! {
        ".globl vc_entry",
        "vc_entry:",
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // The CPU aligns RSP to 16 bytes before it pushes the six-quadword
        // frame. The fifteen pushes above leave RSP 8 bytes below alignment.
        "mov rdi, rsp",
        "sub rsp, 8",
        "cld",
        "call {vc_handler}",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        // Drop the error code.
        "add rsp, 8",
        "iretq",
        ".globl exception_entry",
        "exception_entry:",
        "and rsp, -16",
        "cld",
        "call {exception_handler}",
        "ud2",
        vc_handler = sym vc_handler,
        exception_handler = sym exception_handler,
    }

    unsafe extern "C" {
        fn vc_entry();
        fn exception_entry();
    }

    /// # Safety
    ///
    /// Must be called only from `vc_entry`, with `frame` pointing to the
    /// registers that it saved and the CPU's exception frame, after
    /// `install_exception_handlers` has set `CPUID_PAGE`.
    unsafe extern "C" fn vc_handler(frame: &mut super::VcFrame) {
        // SAFETY: `CPUID_PAGE` is an aligned, initialized static `u64`. The
        // handler's safety contract guarantees it has been set before this
        // read, and installation is its only write.
        let page =
            unsafe { core::ptr::read_volatile(&raw const CPUID_PAGE) } as *const HvPspCpuidPage;
        if page.is_null() {
            terminate(Failure::UnhandledVc);
        }
        // SAFETY: The caller guarantees that `install_exception_handlers` set
        // `CPUID_PAGE` to the measured CPUID page from the validated platform
        // page, which is non-null (checked above), page aligned, accepted,
        // identity mapped, and never written. `HvPspCpuidPage` is plain data,
        // so any contents are valid.
        let page = unsafe { &*page };
        let handled = super::handle_vc(frame, page, |rip| {
            // SAFETY: RIP points to the code that was running, which is in
            // accepted memory. The shim's identity map covers all guest RAM,
            // so the second byte is mapped even at the end of a page.
            unsafe { (rip as *const [u8; 2]).read_unaligned() }
        });
        if !handled {
            terminate(Failure::UnhandledVc);
        }
    }

    extern "C" fn exception_handler() -> ! {
        terminate(Failure::Exception)
    }

    fn gate(handler: u64, selector: u16) -> IdtEntry64 {
        IdtEntry64 {
            offset_low: handler as u16,
            selector,
            attributes: IdtAttributes::new()
                .with_gate_type(X64_IDT_GATE_TYPE_INTERRUPT)
                .with_present(true),
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }

    /// Installs the exception handlers. `cpuid_page` is the GPA of the
    /// measured SNP CPUID page.
    pub fn install_exception_handlers(cpuid_page: u64) {
        let selector: u16;
        // SAFETY: Reading CS has no side effects.
        unsafe {
            core::arch::asm!("mov {0:x}, cs", out(reg) selector, options(nomem, nostack, preserves_flags));
        }
        let idt = &raw mut IDT;
        // SAFETY: The shim runs on one processor with interrupts disabled,
        // and nothing else uses this static until the IDT is loaded.
        unsafe {
            core::ptr::write_volatile(&raw mut CPUID_PAGE, cpuid_page);
            for (vector, entry) in (*idt).0.iter_mut().enumerate() {
                let handler = if vector == Exception::SEV_VMM_COMMUNICATION.0.into() {
                    vc_entry as *const () as usize
                } else {
                    exception_entry as *const () as usize
                };
                *entry = gate(handler as u64, selector);
            }
        }

        let descriptor = DescriptorTableRegister {
            limit: (size_of::<Idt>() - 1) as u16,
            base: idt as u64,
        };
        // SAFETY: The IDT is a static with valid gates for every exception
        // vector, and the handlers stay in memory until Linux loads its own
        // IDT.
        unsafe {
            core::arch::asm!("lidt [{0}]", in(reg) &raw const descriptor, options(readonly, nostack, preserves_flags));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use x86defs::snp::HvPspCpuidLeaf;
    use zerocopy::FromZeros;

    fn leaf(eax_in: u32, ecx_in: u32, out: u32) -> HvPspCpuidLeaf {
        HvPspCpuidLeaf {
            eax_in,
            ecx_in,
            xfem_in: 0,
            xss_in: 0,
            eax_out: out,
            ebx_out: out + 1,
            ecx_out: out + 2,
            edx_out: out + 3,
            reserved_z: 0,
        }
    }

    #[test]
    fn looks_up_leaves_and_subleaves() {
        let mut page = HvPspCpuidPage::new_zeroed();
        page.cpuid_leaf_info[0] = leaf(0, 0, 0x10);
        page.cpuid_leaf_info[1] = leaf(7, 0, 0x20);
        page.cpuid_leaf_info[2] = leaf(7, 1, 0x30);
        page.cpuid_leaf_info[3] = leaf(0x8000_001f, 0, 0x40);
        page.count = 4;

        // ECX does not select subleaves of leaf 0.
        assert_eq!(cpuid(&page, 0, 5), [0x10, 0x11, 0x12, 0x13]);
        assert_eq!(cpuid(&page, 7, 1), [0x30, 0x31, 0x32, 0x33]);
        assert_eq!(cpuid(&page, 0x8000_001f, 0), [0x40, 0x41, 0x42, 0x43]);
        // Unlisted leaves and subleaves return zeros.
        assert_eq!(cpuid(&page, 7, 2), [0; 4]);
        assert_eq!(cpuid(&page, 0x21, 0), [0; 4]);
    }

    fn frame(error_code: u64, rax: u64) -> VcFrame {
        VcFrame {
            error_code,
            rax,
            rip: 0x1000,
            ..FromZeros::new_zeroed()
        }
    }

    #[test]
    fn handles_only_real_cpuid_exceptions() {
        let mut page = HvPspCpuidPage::new_zeroed();
        page.cpuid_leaf_info[0] = leaf(1, 0, 0x10);
        page.count = 1;

        let mut vc = frame(SevExitCode::CPUID.0, 1);
        assert!(handle_vc(&mut vc, &page, |rip| {
            assert_eq!(rip, 0x1000);
            CPUID_OPCODE
        }));
        assert_eq!([vc.rax, vc.rbx, vc.rcx, vc.rdx], [0x10, 0x11, 0x12, 0x13]);
        assert_eq!(vc.rip, 0x1002);

        // A CPUID error code for another instruction changes nothing.
        let mut vc = frame(SevExitCode::CPUID.0, 1);
        assert!(!handle_vc(&mut vc, &page, |_| [0x90, 0x90]));
        assert_eq!((vc.rax, vc.rip), (1, 0x1000));

        // Other exit codes do not read the instruction.
        let mut vc = frame(SevExitCode::IOIO.0, 1);
        assert!(!handle_vc(&mut vc, &page, |_| panic!(
            "read the instruction"
        )));
        assert_eq!((vc.rax, vc.rip), (1, 0x1000));
    }

    #[test]
    fn ignores_entries_past_the_count() {
        let mut page = HvPspCpuidPage::new_zeroed();
        page.cpuid_leaf_info[1] = leaf(1, 0, 0x10);
        page.count = 1;
        assert_eq!(cpuid(&page, 1, 0), [0; 4]);
        page.count = u32::MAX;
        assert_eq!(cpuid(&page, 1, 0), [0x10, 0x11, 0x12, 0x13]);
    }
}
