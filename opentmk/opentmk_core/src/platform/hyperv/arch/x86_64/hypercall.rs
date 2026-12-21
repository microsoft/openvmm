// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use core::arch::asm;

use hvdef::Vtl;
use hvdef::hypercall::InitialVpContextX64;
use zerocopy::IntoBytes;

use crate::platform::hyperv::arch::hypercall::HvCall;

// avoiding inline for debuggability in release builds.
#[inline(never)]
/// Invokes a hypercall specifically for switching to a VTL context.
///
/// # Safety
///
/// `control` must be a VTL call or VTL return, and the caller must be prepared
/// for the other VTL to run and change the registers that the VTLs share
/// before this returns.
unsafe fn invoke_hypercall_vtl(control: hvdef::hypercall::Control) {
    // SAFETY: The caller guarantees that switching VTLs here is safe. The
    // hypercall takes its input in registers and does not access memory.
    // Until the hypervisor overlays the hypercall page, it holds `ud2`, so a
    // call before initialization faults instead of running arbitrary code.
    unsafe {
        core::arch::asm! {
            "call {hypercall_page}",
            hypercall_page = sym minimal_rt::arch::hypercall::HYPERCALL_PAGE,
            inout("rcx") u64::from(control) => _,
            inout("rdx") 0u64 => _,
            inout("rax") 0u64 => _,
        }
    }
}

impl HvCall {
    /// Starts a virtual processor (VP) with the specified VTL and context on x86_64.
    pub fn start_virtual_processor(
        &mut self,
        vp_index: u32,
        target_vtl: Vtl,
        vp_context: Option<InitialVpContextX64>,
    ) -> Result<(), hvdef::HvError> {
        let header = hvdef::hypercall::StartVirtualProcessorX64 {
            partition_id: hvdef::HV_PARTITION_ID_SELF,
            vp_index,
            target_vtl: target_vtl.into(),
            vp_context: vp_context.unwrap_or(zerocopy::FromZeros::new_zeroed()),
            rsvd0: 0u8,
            rsvd1: 0u16,
        };

        header
            .write_to_prefix(self.input_page().buffer.as_mut())
            .expect("size of start_virtual_processor header is not correct");

        let output = self.dispatch_hvcall(hvdef::HypercallCode::HvCallStartVirtualProcessor, None);
        output.result()
    }

    /// Enables a VTL for a specific virtual processor (VP) on x86_64.
    pub fn enable_vp_vtl(
        &mut self,
        vp_index: u32,
        target_vtl: Vtl,
        vp_context: Option<InitialVpContextX64>,
    ) -> Result<(), hvdef::HvError> {
        let header = hvdef::hypercall::EnableVpVtlX64 {
            partition_id: hvdef::HV_PARTITION_ID_SELF,
            vp_index,
            target_vtl: target_vtl.into(),
            reserved: [0; 3],
            vp_vtl_context: vp_context.unwrap_or(zerocopy::FromZeros::new_zeroed()),
        };

        header
            .write_to_prefix(self.input_page().buffer.as_mut_slice())
            .expect("size of enable_vp_vtl header is not correct");

        let output = self.dispatch_hvcall(hvdef::HypercallCode::HvCallEnableVpVtl, None);
        output.result()
    }

    /// Retrieves the current VTL context by reading the necessary registers.
    pub fn get_current_vtl_vp_context(&mut self) -> Result<InitialVpContextX64, hvdef::HvError> {
        use x86_64::registers::control::Cr0;
        use x86_64::registers::control::Cr3;
        use x86_64::registers::control::Cr4;
        use x86_64::registers::model_specific::Efer;
        use x86_64::registers::rflags;
        use x86_64::registers::segmentation::CS;
        use x86_64::registers::segmentation::DS;
        use x86_64::registers::segmentation::ES;
        use x86_64::registers::segmentation::FS;
        use x86_64::registers::segmentation::GS;
        use x86_64::registers::segmentation::SS;
        use x86_64::registers::segmentation::Segment;
        use zerocopy::FromZeros;
        let mut context: InitialVpContextX64 = FromZeros::new_zeroed();

        let rsp: u64;
        // SAFETY: we are reading the stack pointer register.
        unsafe { asm!("mov {0:r}, rsp", out(reg) rsp, options(nomem, nostack)) };

        let (cr3_frame, cr3_low_bits) = Cr3::read_raw();
        context.cr0 = Cr0::read_raw();
        context.cr3 = cr3_frame.start_address().as_u64() | u64::from(cr3_low_bits);
        context.cr4 = Cr4::read_raw();

        context.rsp = rsp;
        context.rip = 0;

        context.rflags = rflags::read_raw();

        // load segment registers

        let cs = CS::get_reg().0;
        let ss = SS::get_reg().0;
        let ds = DS::get_reg().0;
        let es = ES::get_reg().0;
        let fs = FS::get_reg().0;
        let gs = GS::get_reg().0;

        context.cs.selector = cs;
        context.cs.attributes = 0xA09B;
        context.cs.limit = 0xFFFFFFFF;

        context.ss.selector = ss;
        context.ss.attributes = 0xC093;
        context.ss.limit = 0xFFFFFFFF;

        context.ds.selector = ds;
        context.ds.attributes = 0xC093;
        context.ds.limit = 0xFFFFFFFF;

        context.es.selector = es;
        context.es.attributes = 0xC093;
        context.es.limit = 0xFFFFFFFF;

        context.fs.selector = fs;
        context.fs.attributes = 0xC093;
        context.fs.limit = 0xFFFFFFFF;

        context.gs.selector = gs;
        context.gs.attributes = 0xC093;
        context.gs.limit = 0xFFFFFFFF;

        context.tr.selector = 0;
        context.tr.attributes = 0x8B;
        context.tr.limit = 0xFFFF;

        let idt = x86_64::instructions::tables::sidt();
        context.idtr.base = idt.base.as_u64();
        context.idtr.limit = idt.limit;

        let gdtr = x86_64::instructions::tables::sgdt();
        context.gdtr.base = gdtr.base.as_u64();
        context.gdtr.limit = gdtr.limit;

        context.efer = Efer::read_raw();

        Ok(context)
    }

    // avoiding inline for debuggability in release builds.
    #[inline(never)]
    /// Invokes the VtlCall hypercall.
    ///
    /// # Safety
    ///
    /// Must be called only from assembly that saves and restores the
    /// registers that the other VTL may change, as `switch_to_high_vtl` does.
    pub(crate) unsafe fn vtl_call() {
        let control: hvdef::hypercall::Control = hvdef::hypercall::Control::new()
            .with_code(hvdef::HypercallCode::HvCallVtlCall.0)
            .with_rep_count(0);
        // SAFETY: This is a VTL call, and the caller guarantees that the
        // registers the other VTL may change are saved around it.
        unsafe { invoke_hypercall_vtl(control) };
    }

    // avoiding inline for debuggability in release builds.
    #[inline(never)]
    /// Invokes the VtlReturn hypercall.
    ///
    /// # Safety
    ///
    /// Must be called only from assembly that saves and restores the
    /// registers that the other VTL may change, as `switch_to_low_vtl` does.
    pub(crate) unsafe fn vtl_return() {
        let control: hvdef::hypercall::Control = hvdef::hypercall::Control::new()
            .with_code(hvdef::HypercallCode::HvCallVtlReturn.0)
            .with_rep_count(0);
        // SAFETY: This is a VTL return, and the caller guarantees that the
        // registers the other VTL may change are saved around it.
        unsafe { invoke_hypercall_vtl(control) };
    }
}
