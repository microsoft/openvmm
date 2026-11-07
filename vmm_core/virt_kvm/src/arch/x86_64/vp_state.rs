// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::KvmProcessor;
use super::regs::register_to_msr;
use super::shadow;
use super::xsave;
use crate::KvmError;
use crate::KvmPartitionInner;
use hvdef::HvRegisterValue;
use hvdef::HvX64RegisterName;
use virt::CpuidLeafSet;
use virt::VpIndex;
use virt::state::HvRegisterState;
use virt::x86::SegmentRegister;
use virt::x86::TableRegister;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use x86defs::SegmentAttributes;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::ExtendedVersionAndFeaturesEcx;
use x86defs::xsave::XSAVE_LEGACY_LEN;
use x86defs::xsave::XsaveFeatures;
use x86defs::xsave::XsaveHeader;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

/// Per-VP state access for a bound [`KvmProcessor`].
///
/// This borrows the processor mutably so that synic save/restore can read and
/// re-establish the SIMP/SIEFP overlay pages (and the processor's tracked synic
/// register state) through the very same `OverlayPage` instances the run loop
/// maintains.
pub struct KvmVpStateAccess<'a, 'b> {
    vp: &'a mut KvmProcessor<'b>,
}

impl<'a, 'b> KvmVpStateAccess<'a, 'b> {
    pub(crate) fn new(vp: &'a mut KvmProcessor<'b>) -> Self {
        Self { vp }
    }
}

impl KvmPartitionInner {
    /// Returns a KVM vcpu handle for the given VP, for partition-level register
    /// access that does not require a bound [`KvmProcessor`].
    pub(crate) fn vp_kvm(&self, vp_index: VpIndex) -> kvm::Processor<'_> {
        self.kvm.vp(self.vp(vp_index).unwrap().vp_info.apic_id)
    }
}

/// Reads MSR-backed register state from a KVM vcpu.
pub(crate) fn get_msrs_state<T, const N: usize>(kvm: &kvm::Processor<'_>) -> Result<T, KvmError>
where
    T: HvRegisterState<HvX64RegisterName, N>,
{
    let mut msrs = T::default();
    let names = msrs.names().map(|name| register_to_msr(name).unwrap());
    let mut values = [0; N];
    kvm.get_msrs(&names, &mut values)?;
    msrs.set_values(values.into_iter().map(|v| v.into()));
    Ok(msrs)
}

/// Writes MSR-backed register state to a KVM vcpu.
pub(crate) fn set_msrs_state<T, const N: usize>(
    kvm: &kvm::Processor<'_>,
    value: &T,
) -> Result<(), KvmError>
where
    T: HvRegisterState<HvX64RegisterName, N>,
{
    let mut values = [HvRegisterValue::new_zeroed(); N];
    value.get_values(values.iter_mut());

    let msrs: Vec<_> = value
        .names()
        .map(|name| register_to_msr(name).unwrap())
        .into_iter()
        .zip(values.map(|v| v.as_u64()))
        .collect();

    kvm.set_msrs(&msrs)?;
    Ok(())
}

impl KvmVpStateAccess<'_, '_> {
    pub(crate) fn kvm(&self) -> kvm::Processor<'_> {
        self.vp.partition.kvm.vp(self.vp.inner.vp_info.apic_id)
    }

    fn set_register_state<T, const N: usize>(&self, value: &T) -> Result<(), KvmError>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        set_msrs_state(&self.kvm(), value)
    }

    fn get_register_state<T, const N: usize>(&self) -> Result<T, KvmError>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        get_msrs_state(&self.kvm())
    }
}

pub(crate) fn seg_reg(reg: SegmentRegister) -> kvm::kvm_segment {
    let attributes = SegmentAttributes::from(reg.attributes);
    kvm::kvm_segment {
        base: reg.base,
        limit: reg.limit,
        selector: reg.selector,

        type_: attributes.segment_type(),
        present: attributes.present() as u8,
        dpl: attributes.descriptor_privilege_level(),
        db: attributes.default() as u8,
        s: attributes.non_system_segment() as u8,
        l: attributes.long() as u8,
        g: attributes.granularity() as u8,
        avl: attributes.available() as u8,

        unusable: 0,
        padding: 0,
    }
}

pub(crate) fn seg_reg_from_kvm(reg: kvm::kvm_segment) -> SegmentRegister {
    // KVM forces the "accessed" bit (bit 0 of the segment type) on every
    // non-LDTR segment when unrestricted guest mode is active. For unusable
    // segments (`present == 0`) this bit is architecturally meaningless, but it
    // makes a save/restore round trip non-idempotent: a null segment saved as
    // `0xc000` is read back as `0xc001`. Mask the accessed bit back off for
    // non-present segments so that the value read here is canonical and stable
    // across a round trip.
    let present = reg.present == 1;
    let segment_type = if present { reg.type_ } else { reg.type_ & !1 };
    SegmentRegister {
        base: reg.base,
        limit: reg.limit,
        selector: reg.selector,
        attributes: SegmentAttributes::new()
            .with_segment_type(segment_type)
            .with_non_system_segment(reg.s == 1)
            .with_descriptor_privilege_level(reg.dpl)
            .with_present(present)
            .with_available(reg.avl == 1)
            .with_long(reg.l == 1)
            .with_default(reg.db == 1)
            .with_granularity(reg.g == 1)
            .into(),
    }
}

pub(crate) fn table_reg(reg: TableRegister) -> kvm::kvm_dtable {
    kvm::kvm_dtable {
        base: reg.base,
        limit: reg.limit,
        padding: [0; 3],
    }
}

pub(crate) fn table_reg_from_kvm(reg: kvm::kvm_dtable) -> TableRegister {
    TableRegister {
        base: reg.base,
        limit: reg.limit,
    }
}

pub(super) fn check_xstate_bv(value: &vp::Xsave, user_features: u64) -> Result<(), KvmError> {
    // Check any bitmap that's present, even if the rest of the header is missing.
    let bytes = value.compact().get(XSAVE_LEGACY_LEN..).unwrap_or_default();
    let mut header = XsaveHeader::new_zeroed();
    let len = bytes.len().min(size_of::<XsaveHeader>());
    header.as_mut_bytes()[..len].copy_from_slice(&bytes[..len]);

    // x87 and SSE are available even without CPUID leaf 0xD.
    if header.xstate_bv & !(user_features | XsaveFeatures::LEGACY.into_bits()) != 0 {
        return Err(KvmError::InvalidState(
            "XSTATE_BV selects an XSAVE component that the partition does not have",
        ));
    }
    Ok(())
}

/// Refuses a restored EFER that has SVME set when the guest's CPUID has no
/// SVM, which would give the guest SVM.
///
/// KVM checks EFER.SVME against the guest's CPUID only when the guest writes
/// it, and before Linux 7.3, 6.18.52, and 6.12.112, `KVM_SET_SREGS` takes any
/// EFER. On an AMD host, the guest could then run SVM instructions, such as
/// VMRUN, which reach KVM's nested virtualization code, in a partition that
/// means to keep it closed. A guest never holds the bit without SVM, since KVM
/// refuses its write, so only a crafted saved state carries it. Refusing it
/// here, as newer kernels do, does not depend on the host's kernel or vendor.
fn check_restored_efer(efer: u64, cpuid: &CpuidLeafSet) -> Result<(), KvmError> {
    // The lookup that KVM does for the guest CPUID's SVM: the first entry for
    // the function whose index is not significant or is 0.
    let ecx = cpuid.result(CpuidFunction::ExtendedVersionAndFeatures.0, 0, &[0; 4])[2];
    if x86defs::Efer::from(efer).svme() && !ExtendedVersionAndFeaturesEcx::from(ecx).svm() {
        return Err(KvmError::InvalidState(
            "EFER.SVME is set, but the guest CPUID has no SVM",
        ));
    }
    Ok(())
}

impl AccessVpState for KvmVpStateAccess<'_, '_> {
    type Error = KvmError;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.vp.partition.caps
    }

    fn commit(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn check_saveable(&mut self) -> Result<(), Self::Error> {
        let vp_index = self.vp.vpindex.index();
        super::gif::check(&self.vp.partition.caps.vendor, vp_index, || {
            self.kvm().nested_state_header()
        })?;
        super::smm::check(vp_index, &self.kvm().get_vcpu_events()?.smi)
    }

    fn registers(&mut self) -> Result<vp::Registers, Self::Error> {
        let regs = self.kvm().get_regs()?;

        let sregs = self.kvm().get_sregs()?;

        Ok(vp::Registers {
            rax: regs.rax,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rbx: regs.rbx,
            rbp: regs.rbp,
            rsp: regs.rsp,
            rsi: regs.rsi,
            rdi: regs.rdi,
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
            rip: regs.rip,
            rflags: regs.rflags,
            cs: seg_reg_from_kvm(sregs.cs),
            ds: seg_reg_from_kvm(sregs.ds),
            es: seg_reg_from_kvm(sregs.es),
            fs: seg_reg_from_kvm(sregs.fs),
            gs: seg_reg_from_kvm(sregs.gs),
            ss: seg_reg_from_kvm(sregs.ss),
            tr: seg_reg_from_kvm(sregs.tr),
            ldtr: seg_reg_from_kvm(sregs.ldt),
            gdtr: table_reg_from_kvm(sregs.gdt),
            idtr: table_reg_from_kvm(sregs.idt),
            cr0: sregs.cr0,
            cr2: sregs.cr2,
            cr3: sregs.cr3,
            cr4: sregs.cr4,
            cr8: sregs.cr8,
            efer: sregs.efer,
        })
    }

    fn set_registers(&mut self, value: &vp::Registers) -> Result<(), Self::Error> {
        // Refuse the EFER before KVM_SET_REGS changes any register.
        check_restored_efer(value.efer, &self.vp.partition.cpuid)?;

        let regs = kvm::kvm_regs {
            rax: value.rax,
            rbx: value.rbx,
            rcx: value.rcx,
            rdx: value.rdx,
            rsi: value.rsi,
            rdi: value.rdi,
            rsp: value.rsp,
            rbp: value.rbp,
            r8: value.r8,
            r9: value.r9,
            r10: value.r10,
            r11: value.r11,
            r12: value.r12,
            r13: value.r13,
            r14: value.r14,
            r15: value.r15,
            rip: value.rip,
            rflags: value.rflags,
        };

        let sregs = self.kvm().get_sregs()?;

        let sregs = kvm::kvm_sregs {
            cs: seg_reg(value.cs),
            ds: seg_reg(value.ds),
            es: seg_reg(value.es),
            fs: seg_reg(value.fs),
            gs: seg_reg(value.gs),
            ss: seg_reg(value.ss),
            tr: seg_reg(value.tr),
            ldt: seg_reg(value.ldtr),
            gdt: table_reg(value.gdtr),
            idt: table_reg(value.idtr),
            cr0: value.cr0,
            cr2: value.cr2,
            cr3: value.cr3,
            cr4: value.cr4,
            cr8: value.cr8,
            efer: value.efer,
            interrupt_bitmap: [0; 4],
            ..sregs
        };

        self.kvm().set_regs(&regs)?;
        self.kvm().set_sregs(&sregs)?;
        Ok(())
    }

    fn activity(&mut self) -> Result<vp::Activity, Self::Error> {
        let mp_state = mp_state_from_kvm(self.vp.vpindex.index(), self.kvm().get_mp_state()?)?;
        let events = self.kvm().get_vcpu_events()?;
        let (interrupt_shadow, interrupt_shadow_kind) = shadow::from_kvm(events.interrupt.shadow);

        // N.B. KVM has no way to get back an extint queued with KVM_INTERRUPT.
        //      PIC interrupts are normally placed in the injected-interrupt
        //      slot instead, which is reported below as a pending
        //      interruption.
        //
        // N.B. There is no pending event: an exception, whether KVM has
        //      injected it or only queued it, is the pending interruption (see
        //      `pending_interruption`).
        Ok(vp::Activity {
            mp_state,
            nmi_pending: events.nmi.pending != 0,
            nmi_masked: events.nmi.masked != 0,
            interrupt_shadow,
            pending_event: None,
            pending_interruption: pending_interruption(&events),
            // Linux before 6.4 reports only whether an NMI is pending, 0 or 1,
            // even when KVM holds two, so a save on such a host holds no count.
            nmi_pending_count: (events.nmi.pending > 1).then_some(events.nmi.pending),
            interrupt_shadow_kind,
        })
    }

    fn set_activity(&mut self, value: &vp::Activity) -> Result<(), Self::Error> {
        let vp::Activity {
            mp_state,
            nmi_pending,
            nmi_masked,
            interrupt_shadow,
            pending_event,
            pending_interruption,
            nmi_pending_count,
            interrupt_shadow_kind,
        } = *value;

        // Reject what KVM cannot restore before changing any activity state:
        // a pending event that it cannot hold, and an injected soft exception.
        // Like any other restore error, this does not undo what restore_all
        // restored before the activity, such as the registers.
        check_restorable_pending_event(pending_event, pending_interruption)?;
        check_restorable_interruption(pending_interruption)?;

        // And a count of pending NMIs that KVM would not hold.
        check_restorable_nmi_count(value)?;

        // And a kind without a shadow.
        check_restorable_shadow_kind(value)?;

        let state = match mp_state {
            vp::MpState::Running => kvm::KVM_MP_STATE_RUNNABLE,
            vp::MpState::WaitForSipi => kvm::KVM_MP_STATE_INIT_RECEIVED,
            vp::MpState::Halted => kvm::KVM_MP_STATE_HALTED,
            vp::MpState::Idle => {
                return Err(KvmError::InvalidState("Hyper-V idle state not supported"));
            }
        };
        // The state that is set describes a vCPU outside SMM, with no SMI
        // pending and no INIT latched, as a saved state always does, but
        // setting the events leaves the SMM state of a vCPU that has already
        // run as it is. Take the vCPU out of SMM before setting the MP state,
        // which KVM can refuse for a vCPU in SMM.
        super::smm::leave(&self.kvm())?;

        // It holds no paravirtual kick either: a wake-up that a guest sends a
        // vCPU with KVM_HC_KICK_CPU, or with an IPI in the remote-read delivery
        // mode, and that KVM holds until it wakes the vCPU from a halt. KVM
        // reads a halted vCPU that holds one as runnable, and the next HLT of a
        // runnable one returns at once. KVM_SET_MP_STATE keeps the kick for any
        // other state, but clears it for runnable from Linux 6.15 on, so set
        // the vCPU runnable first.
        if state != kvm::KVM_MP_STATE_RUNNABLE {
            self.kvm().set_mp_state(kvm::KVM_MP_STATE_RUNNABLE)?;
        }
        self.kvm().set_mp_state(state)?;
        // Before Linux 6.15, no ioctl clears the kick. A vCPU that is set
        // halted would then run at once, as KVM reads it, so refuse that:
        // reading the MP state accepts no INIT, which leaving SMM dropped, and
        // only drops a SIPI, which a halted vCPU does not take. A vCPU that is
        // set runnable, or to wait for a SIPI, as a reset sets it, keeps the
        // kick unseen there, and its next HLT returns at once.
        if state == kvm::KVM_MP_STATE_HALTED
            && self.kvm().get_mp_state()? != kvm::KVM_MP_STATE_HALTED
        {
            return Err(KvmError::PvKick {
                vp_index: self.vp.vpindex.index(),
            });
        }

        // KVM changes the pending NMI and the interrupt shadow only when these
        // flags are set, so set them for false values too: a reset or a
        // restore must clear them. Both happen while the VPs are stopped, so
        // no other VP can send an NMI that this would discard. (KVM cannot
        // withdraw an NMI that it has handed to AMD's virtual NMI, though.)
        let event_flags = kvm::KVM_VCPUEVENT_VALID_NMI_PENDING | kvm::KVM_VCPUEVENT_VALID_SHADOW;

        let mut events = kvm::kvm_vcpu_events {
            exception: kvm::kvm_vcpu_events__bindgen_ty_1 {
                injected: 0,
                nr: 0,
                has_error_code: 0,
                pending: 0,
                error_code: 0,
            },
            interrupt: kvm::kvm_vcpu_events__bindgen_ty_2 {
                injected: 0,
                nr: 0,
                soft: 0,
                shadow: shadow::to_kvm(interrupt_shadow, interrupt_shadow_kind),
            },
            nmi: kvm::kvm_vcpu_events__bindgen_ty_3 {
                injected: 0,
                pending: nmi_pending_count.unwrap_or(nmi_pending.into()),
                masked: nmi_masked.into(),
                pad: 0,
            },
            sipi_vector: 0,
            flags: event_flags,
            exception_has_payload: 0,
            exception_payload: 0,
            ..Default::default()
        };

        // The pending event is none, or the exception that the pending
        // interruption holds too, which restores as that injected exception.
        match pending_interruption {
            Some(vp::PendingInterruption::Exception { vector, error_code }) => {
                events.exception.injected = true.into();
                events.exception.nr = vector;
                events.exception.has_error_code = error_code.is_some().into();
                events.exception.error_code = error_code.unwrap_or(0);
            }
            Some(vp::PendingInterruption::Interrupt { vector }) => {
                events.interrupt.injected = true.into();
                events.interrupt.nr = vector;
            }
            Some(vp::PendingInterruption::Nmi) => {
                events.nmi.injected = true.into();
            }
            None => {}
        }

        self.kvm().set_vcpu_events(&events)?;
        Ok(())
    }

    fn xsave(&mut self) -> Result<vp::Xsave, Self::Error> {
        let mut data = [0; 4096];
        self.kvm().get_xsave(&mut data)?;
        Ok(vp::Xsave::from_standard(&data, &self.vp.partition.caps))
    }

    fn set_xsave(&mut self, value: &vp::Xsave) -> Result<(), Self::Error> {
        xsave::restore(&self.kvm(), &self.vp.partition.caps, value)
    }

    fn apic(&mut self) -> Result<vp::Apic, Self::Error> {
        let mut apic_base = 0;
        self.kvm().get_msrs(
            &[x86defs::X86X_MSR_APIC_BASE],
            std::slice::from_mut(&mut apic_base),
        )?;

        let mut state = FromZeros::new_zeroed();
        self.kvm().get_lapic(&mut state)?;

        let mut registers = vp::ApicRegisters::from_page(&state);
        if let Some(timer) = self.vp.timer_at_stop {
            timer.settle(apic_base, &mut registers);
        }
        Ok(vp::Apic::new(apic_base.into(), registers, [0; 8]))
    }

    fn set_apic(&mut self, value: &vp::Apic) -> Result<(), Self::Error> {
        // Refuse the page before any state changes, so that a refusal leaves
        // the VP's APIC, and the timer that it stopped with, as they were.
        check_restorable_apic_timer(value.registers().lvt_timer)?;

        // The VP's timer is no longer the one that it stopped with.
        self.vp.timer_at_stop = None;

        // Set this first to set the APIC mode before updating the APIC register
        // state.
        self.kvm()
            .set_msrs(&[(x86defs::X86X_MSR_APIC_BASE, value.apic_base)])?;

        self.kvm().set_lapic(&kvm_lapic_page(value.registers()))?;
        Ok(())
    }

    fn xcr(&mut self) -> Result<vp::Xcr0, Self::Error> {
        Ok(vp::Xcr0 {
            value: self.kvm().get_xcr0()?,
        })
    }

    fn set_xcr(&mut self, value: &vp::Xcr0) -> Result<(), Self::Error> {
        let vp::Xcr0 { value } = value;
        self.kvm().set_xcr0(*value)?;
        Ok(())
    }

    fn xss(&mut self) -> Result<vp::Xss, Self::Error> {
        self.get_register_state()
    }

    fn set_xss(&mut self, value: &vp::Xss) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn mtrrs(&mut self) -> Result<vp::Mtrrs, Self::Error> {
        self.get_register_state()
    }

    fn set_mtrrs(&mut self, value: &vp::Mtrrs) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn pat(&mut self) -> Result<vp::Pat, Self::Error> {
        self.get_register_state()
    }

    fn set_pat(&mut self, value: &vp::Pat) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn virtual_msrs(&mut self) -> Result<vp::VirtualMsrs, Self::Error> {
        self.get_register_state()
    }

    fn set_virtual_msrs(&mut self, value: &vp::VirtualMsrs) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn debug_regs(&mut self) -> Result<vp::DebugRegisters, Self::Error> {
        let regs = self.kvm().get_debug_regs()?;
        Ok(vp::DebugRegisters {
            dr0: regs.db[0],
            dr1: regs.db[1],
            dr2: regs.db[2],
            dr3: regs.db[3],
            dr6: regs.dr6,
            dr7: regs.dr7,
        })
    }

    fn set_debug_regs(&mut self, value: &vp::DebugRegisters) -> Result<(), Self::Error> {
        self.kvm().set_debug_regs(&kvm::DebugRegisters {
            db: [value.dr0, value.dr1, value.dr2, value.dr3],
            dr6: value.dr6,
            dr7: value.dr7,
        })?;
        Ok(())
    }

    fn tsc(&mut self) -> Result<vp::Tsc, Self::Error> {
        self.get_register_state()
    }

    fn set_tsc(&mut self, tsc: &vp::Tsc) -> Result<(), Self::Error> {
        self.set_register_state(tsc)
    }

    fn tsc_deadline(&mut self) -> Result<vp::TscDeadline, Self::Error> {
        self.get_register_state()
    }

    fn set_tsc_deadline(&mut self, value: &vp::TscDeadline) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn cet(&mut self) -> Result<vp::Cet, Self::Error> {
        self.get_register_state()
    }

    fn set_cet(&mut self, value: &vp::Cet) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn cet_ss(&mut self) -> Result<vp::CetSs, Self::Error> {
        // TODO: KVM does not appear to support CET_SS and in particular does not have
        // an API to get the SSP register yet.
        Ok(Default::default())
    }

    fn set_cet_ss(&mut self, _value: &vp::CetSs) -> Result<(), Self::Error> {
        // TODO: KVM does not appear to support CET_SS and in particular does not have
        // an API to get the SSP register yet.
        Ok(())
    }

    fn tsc_aux(&mut self) -> Result<vp::TscAux, Self::Error> {
        self.get_register_state()
    }

    fn set_tsc_aux(&mut self, value: &vp::TscAux) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn spec_ctrl(&mut self) -> Result<vp::SpecCtrl, Self::Error> {
        self.get_register_state()
    }

    fn set_spec_ctrl(&mut self, value: &vp::SpecCtrl) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn umwait_control(&mut self) -> Result<vp::UmwaitControl, Self::Error> {
        self.get_register_state()
    }

    fn set_umwait_control(&mut self, value: &vp::UmwaitControl) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn debug_ctl(&mut self) -> Result<vp::DebugCtl, Self::Error> {
        self.get_register_state()
    }

    fn set_debug_ctl(&mut self, value: &vp::DebugCtl) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn misc_msrs(&mut self) -> Result<vp::MiscMsrs, Self::Error> {
        super::msr_state::misc_msrs(&self.kvm())
    }

    fn set_misc_msrs(&mut self, value: &vp::MiscMsrs) -> Result<(), Self::Error> {
        super::msr_state::set_misc_msrs(&self.kvm(), value)
    }

    fn machine_check(&mut self) -> Result<vp::MachineCheck, Self::Error> {
        super::machine_check::save(&self.kvm())
    }

    fn set_machine_check(&mut self, value: &vp::MachineCheck) -> Result<(), Self::Error> {
        super::machine_check::restore(&self.kvm(), value, self.vp.partition.mce_cmci_supported)
    }

    fn bndcfgs(&mut self) -> Result<vp::Bndcfgs, Self::Error> {
        self.get_register_state()
    }

    fn set_bndcfgs(&mut self, value: &vp::Bndcfgs) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn svm_msrs(&mut self) -> Result<vp::SvmMsrs, Self::Error> {
        super::msr_state::svm_msrs(&self.kvm())
    }

    fn set_svm_msrs(&mut self, value: &vp::SvmMsrs) -> Result<(), Self::Error> {
        super::msr_state::set_svm_msrs(
            &self.kvm(),
            value,
            self.vp.partition.caps.physical_address_width,
        )
    }

    fn osvw(&mut self) -> Result<vp::Osvw, Self::Error> {
        super::msr_state::osvw(&self.kvm())
    }

    fn set_osvw(&mut self, value: &vp::Osvw) -> Result<(), Self::Error> {
        super::msr_state::set_osvw(&self.kvm(), value)
    }

    fn synic_msrs(&mut self) -> Result<vp::SyntheticMsrs, Self::Error> {
        self.get_register_state()
    }

    fn set_synic_msrs(&mut self, value: &vp::SyntheticMsrs) -> Result<(), Self::Error> {
        self.set_register_state(value)?;

        // Mirror the restored synic MSRs into the processor's tracked state and
        // overlay pages. Runs before set_synic_{message,event_flags}_page (per
        // the state_trait! ordering) so those writes land in the right backing.
        let scontrol = hvdef::HvSynicScontrol::from(value.scontrol);
        let simp = hvdef::HvSynicSimpSiefp::from(value.simp);
        let siefp = hvdef::HvSynicSimpSiefp::from(value.siefp);
        let partition = self.vp.partition;
        super::sync_synic_overlay(&mut self.vp.simp_overlay, simp, &partition.gm);
        super::sync_synic_overlay(&mut self.vp.siefp_overlay, siefp, &partition.gm);
        self.vp.scontrol = scontrol;
        self.vp.simp = simp;
        self.vp.siefp = siefp;
        *self.vp.inner.siefp.write() = if scontrol.enabled() { siefp } else { 0.into() };
        Ok(())
    }

    fn synic_message_page(&mut self) -> Result<vp::SynicMessagePage, Self::Error> {
        let data = self.vp.simp_overlay.save_page();
        Ok(vp::SynicMessagePage { data })
    }

    fn set_synic_message_page(&mut self, value: &vp::SynicMessagePage) -> Result<(), Self::Error> {
        // set_synic_msrs has already synced the overlay to the restored SIMP
        // MSR, so this lands the contents in the right backing.
        self.vp.simp_overlay.restore_page(&value.data);
        Ok(())
    }

    fn synic_event_flags_page(&mut self) -> Result<vp::SynicEventFlagsPage, Self::Error> {
        let data = self.vp.siefp_overlay.save_page();
        Ok(vp::SynicEventFlagsPage { data })
    }

    fn set_synic_event_flags_page(
        &mut self,
        value: &vp::SynicEventFlagsPage,
    ) -> Result<(), Self::Error> {
        // See set_synic_message_page.
        self.vp.siefp_overlay.restore_page(&value.data);
        Ok(())
    }

    fn synic_message_queues(&mut self) -> Result<vp::SynicMessageQueues, Self::Error> {
        Ok(self.vp.inner.synic_message_queue.save())
    }

    fn set_synic_message_queues(
        &mut self,
        value: &vp::SynicMessageQueues,
    ) -> Result<(), Self::Error> {
        self.vp.inner.synic_message_queue.restore(value);
        Ok(())
    }

    fn synic_timers(&mut self) -> Result<vp::SynicTimers, Self::Error> {
        let mut msrs = [0; 8];
        self.kvm().get_msrs(
            &[
                hvdef::HV_X64_MSR_STIMER0_CONFIG,
                hvdef::HV_X64_MSR_STIMER0_COUNT,
                hvdef::HV_X64_MSR_STIMER1_CONFIG,
                hvdef::HV_X64_MSR_STIMER1_COUNT,
                hvdef::HV_X64_MSR_STIMER2_CONFIG,
                hvdef::HV_X64_MSR_STIMER2_COUNT,
                hvdef::HV_X64_MSR_STIMER3_CONFIG,
                hvdef::HV_X64_MSR_STIMER3_COUNT,
            ],
            &mut msrs,
        )?;

        // KVM does not currently provide a way to get the adjustment or the
        // underlivered message expiration time.
        let timers = [
            vp::SynicTimer {
                config: msrs[0],
                count: msrs[1],
                adjustment: 0,
                undelivered_message_expiration_time: None,
            },
            vp::SynicTimer {
                config: msrs[2],
                count: msrs[3],
                adjustment: 0,
                undelivered_message_expiration_time: None,
            },
            vp::SynicTimer {
                config: msrs[4],
                count: msrs[5],
                adjustment: 0,
                undelivered_message_expiration_time: None,
            },
            vp::SynicTimer {
                config: msrs[6],
                count: msrs[7],
                adjustment: 0,
                undelivered_message_expiration_time: None,
            },
        ];

        Ok(vp::SynicTimers { timers })
    }

    fn set_synic_timers(&mut self, value: &vp::SynicTimers) -> Result<(), Self::Error> {
        // KVM does not yet provide a way to set the expiration time or pending
        // message state.
        self.kvm().set_msrs(&[
            (hvdef::HV_X64_MSR_STIMER0_CONFIG, value.timers[0].config),
            (hvdef::HV_X64_MSR_STIMER0_COUNT, value.timers[0].count),
            (hvdef::HV_X64_MSR_STIMER1_CONFIG, value.timers[1].config),
            (hvdef::HV_X64_MSR_STIMER1_COUNT, value.timers[1].count),
            (hvdef::HV_X64_MSR_STIMER2_CONFIG, value.timers[2].config),
            (hvdef::HV_X64_MSR_STIMER2_COUNT, value.timers[2].count),
            (hvdef::HV_X64_MSR_STIMER3_CONFIG, value.timers[3].config),
            (hvdef::HV_X64_MSR_STIMER3_COUNT, value.timers[3].count),
        ])?;
        Ok(())
    }

    fn nested_state(&mut self) -> Result<vp::NestedState, Self::Error> {
        Err(KvmError::NotSupported)
    }

    fn set_nested_state(&mut self, value: &vp::NestedState) -> Result<(), Self::Error> {
        if !value.data.is_empty() {
            return Err(KvmError::NestedStateRestoreUnsupported);
        }
        // Empty is NestedState::at_reset's sentinel. There is no saved payload
        // to restore; synthesize the vendor's architectural reset state.
        self.kvm()
            .reset_nested_state(self.vp.partition.caps.vendor.is_intel_compatible())?;
        Ok(())
    }
}

/// Returns the MP state of the activity of the VP `vp_index` for `mp_state`,
/// the MP state that KVM reports for it.
///
/// An SEV-ES or SEV-SNP guest can have an AP wait in its AP reset hold, which
/// it asks for through the GHCB, and which KVM reports as
/// `KVM_MP_STATE_AP_RESET_HOLD`. KVM wakes such an AP as it wakes a halted one,
/// but it keeps the guest's request, which an INIT and a SIPI complete instead
/// of starting the AP at the SIPI's vector, so no state of the activity
/// describes the hold. Since the guest chooses it, this refuses it, and any
/// other state that the activity does not describe: a save of such a VP fails,
/// and an inspection shows no activity for it. KVM reports no other such state
/// for an x86 vCPU: `KVM_SET_MP_STATE` takes `KVM_MP_STATE_SIPI_RECEIVED` only
/// for compatibility, as waiting for a SIPI with one pending.
fn mp_state_from_kvm(vp_index: u32, mp_state: u32) -> Result<vp::MpState, KvmError> {
    match mp_state {
        kvm::KVM_MP_STATE_RUNNABLE => Ok(vp::MpState::Running),
        kvm::KVM_MP_STATE_UNINITIALIZED => Ok(vp::MpState::WaitForSipi), // TODO: add a state for this
        kvm::KVM_MP_STATE_INIT_RECEIVED => Ok(vp::MpState::WaitForSipi),
        kvm::KVM_MP_STATE_HALTED => Ok(vp::MpState::Halted),
        mp_state => Err(KvmError::UnsupportedMpState { vp_index, mp_state }),
    }
}

/// Returns the pending interruption that `events` holds.
///
/// OpenVMM does not enable `KVM_CAP_EXCEPTION_PAYLOAD`, so
/// `KVM_GET_VCPU_EVENTS` reports an exception that KVM has queued but not
/// injected yet as pending and injected both, and `KVM_SET_VCPU_EVENTS`
/// restores an exception only as injected, and drops one that it is given as
/// pending. A queued exception is delivered when the VP next runs, as an
/// injected one is, so an exception is the pending interruption alone, whether
/// KVM has queued it or injected it, and the activity has no pending event for
/// it.
fn pending_interruption(events: &kvm::kvm_vcpu_events) -> Option<vp::PendingInterruption> {
    if events.exception.injected != 0 || events.exception.pending != 0 {
        Some(vp::PendingInterruption::Exception {
            vector: events.exception.nr,
            error_code: (events.exception.has_error_code != 0)
                .then_some(events.exception.error_code),
        })
    } else if events.nmi.injected != 0 {
        Some(vp::PendingInterruption::Nmi)
    } else if events.interrupt.injected != 0 {
        Some(vp::PendingInterruption::Interrupt {
            vector: events.interrupt.nr,
        })
    } else {
        None
    }
}

/// Refuses a pending event that KVM cannot restore.
///
/// KVM can neither report nor withdraw an extint queued with `KVM_INTERRUPT`,
/// so a restored one would be missing from the next save, and a reset could not
/// discard it. KVM's own saved state never has one: injected PIC interrupts are
/// saved as pending interruptions, and queued ones are not saved.
///
/// Without `KVM_CAP_EXCEPTION_PAYLOAD`, `KVM_SET_VCPU_EVENTS` restores an
/// exception only as injected: it silently drops one that it is given as
/// pending, and has no payload to take. So the one pending exception that a
/// restore can give KVM is the injected exception itself, which an earlier save
/// recorded for an exception that KVM had queued but not injected yet, as
/// pending and injected both (see `pending_interruption`), and which restores
/// once, as injected. Any other pending exception, whose vector or error code
/// differs from the injected exception's, or that has a payload, comes only
/// from a damaged or crafted saved state, and KVM would lose it.
fn check_restorable_pending_event(
    pending_event: Option<vp::PendingEvent>,
    pending_interruption: Option<vp::PendingInterruption>,
) -> Result<(), KvmError> {
    match (pending_event, pending_interruption) {
        (None, _) => Ok(()),
        (Some(vp::PendingEvent::ExtInt { .. }), _) => Err(KvmError::InvalidState(
            "restoring a pending ExtINT is not supported",
        )),
        (
            Some(vp::PendingEvent::Exception {
                vector,
                error_code,
                parameter: 0,
            }),
            Some(vp::PendingInterruption::Exception {
                vector: injected_vector,
                error_code: injected_error_code,
            }),
        ) if (vector, error_code) == (injected_vector, injected_error_code) => Ok(()),
        (Some(vp::PendingEvent::Exception { .. }), _) => Err(KvmError::InvalidState(
            "a pending exception other than the injected one, which KVM cannot restore",
        )),
    }
}

/// Refuses an injected soft exception, #BP or #OF, which KVM cannot restore.
///
/// A soft exception needs the length of the instruction that raised it to be
/// delivered, which `KVM_SET_VCPU_EVENTS` does not carry. So
/// `KVM_GET_VCPU_EVENTS` never reports one as injected, and leaves the guest to
/// raise it again when it runs that instruction again, and a save never holds
/// one. `KVM_SET_VCPU_EVENTS` still accepts one, but the VP would deliver it
/// with a length that the saved state does not give, and its next save would
/// not show it, so only a damaged or crafted saved state holds one, and the
/// restore refuses it.
fn check_restorable_interruption(
    pending_interruption: Option<vp::PendingInterruption>,
) -> Result<(), KvmError> {
    match pending_interruption {
        Some(vp::PendingInterruption::Exception { vector, .. })
            if matches!(
                x86defs::Exception(vector),
                x86defs::Exception::BREAKPOINT | x86defs::Exception::OVERFLOW
            ) =>
        {
            Err(KvmError::InvalidState(
                "an injected #BP or #OF, which KVM cannot restore",
            ))
        }
        _ => Ok(()),
    }
}

/// The most NMIs that KVM holds pending: two, while no NMI is blocked and none
/// is being injected.
const MAX_PENDING_NMIS: u8 = 2;

/// Refuses a count of pending NMIs that KVM would not hold.
///
/// KVM holds two pending NMIs only while no NMI is blocked and none is being
/// injected, when it injects one at once and the other once the guest's handler
/// for the first returns; otherwise it holds one pending NMI, behind the one
/// that is blocking NMIs. `KVM_SET_VCPU_EVENTS` accepts any count, but it cuts
/// the count down to what KVM holds, so the VP would lose an NMI that the
/// saved state holds, and its next save would not show it. A save holds a count
/// only for two pending NMIs, with `nmi_pending` set, and only a damaged or
/// crafted saved state holds any other, so the restore refuses it.
fn check_restorable_nmi_count(activity: &vp::Activity) -> Result<(), KvmError> {
    let Some(count) = activity.nmi_pending_count else {
        return Ok(());
    };
    let injecting_nmi = matches!(
        activity.pending_interruption,
        Some(vp::PendingInterruption::Nmi)
    );
    if count == MAX_PENDING_NMIS && activity.nmi_pending && !activity.nmi_masked && !injecting_nmi {
        Ok(())
    } else {
        Err(KvmError::InvalidState(
            "a count of pending NMIs that KVM would not hold: only 2, with an NMI pending \
             and none blocked or being injected",
        ))
    }
}

/// Refuses an interrupt shadow kind without an interrupt shadow.
///
/// A kind describes a shadow, so a save never holds one without the other, and
/// only a damaged or crafted saved state does. KVM would not keep the kind, so
/// the VP's next save would not show it, and the restore refuses the state.
fn check_restorable_shadow_kind(activity: &vp::Activity) -> Result<(), KvmError> {
    if !activity.interrupt_shadow && activity.interrupt_shadow_kind.is_some() {
        return Err(KvmError::InvalidState(
            "an interrupt shadow kind without an interrupt shadow",
        ));
    }
    Ok(())
}

/// Returns the page that `KVM_SET_LAPIC` takes for `registers`.
///
/// KVM starts a counting timer from the page's current count, so it fires an
/// expired one-shot timer, whose current count is 0 and initial count is not,
/// once more: at once from Linux 6.3, a full period later before. That
/// interrupt is owed when KVM had not injected the expiry before it saved the
/// page, which the page cannot show, but it duplicates an expiry whose vector
/// is pending in IRR, as after a time ABI restore that expires the timer. Such
/// a timer gets an initial count of 0, which KVM does not start, so the guest
/// reads 0 from the initial count register.
pub(super) fn kvm_lapic_page(registers: &vp::ApicRegisters) -> [u8; 1024] {
    let mut registers = *registers;
    let lvt = x86defs::apic::Lvt::from(registers.lvt_timer);
    let vector = lvt.vector();
    if registers.timer_icr != 0
        && registers.timer_ccr == 0
        && !lvt.masked()
        && lvt.timer_mode() == x86defs::apic::TimerMode::ONE_SHOT.0
        && lvt.delivery_mode() == x86defs::apic::DeliveryMode::FIXED.0
        && vector >= 16
        && registers.irr[usize::from(vector / 32)] & (1 << (vector % 32)) != 0
    {
        registers.timer_icr = 0;
    }
    registers.as_page()
}

/// Refuses an APIC page whose LVT timer entry is unmasked and has a delivery
/// mode other than Fixed.
///
/// `KVM_SET_LAPIC` starts the timer again from the page's counts, and KVM
/// delivers its expiries through the entry's delivery mode. A timer that has
/// expired, as a one-shot timer whose current count is 0 has, fires at once:
/// inside the ioctl when APICv is active, and at the next `KVM_RUN` otherwise.
/// Most modes other than Fixed would give the restored VP an INIT, a startup
/// IPI, an NMI, or an SMI, or wake it from halt (remote read), none of which
/// the saved state holds. A guest cannot write the timer's delivery mode, since
/// KVM masks its writes to the entry, so a save never holds one, and only a
/// damaged or crafted saved state does. Lowest priority and ExtINT, which KVM
/// delivers as a fixed interrupt or ignores, are refused too. A masked entry
/// delivers nothing until the guest writes it, which clears its delivery mode,
/// so it is accepted.
fn check_restorable_apic_timer(lvt_timer: u32) -> Result<(), KvmError> {
    let lvt = x86defs::apic::Lvt::from(lvt_timer);
    if !lvt.masked() && lvt.delivery_mode() != x86defs::apic::DeliveryMode::FIXED.0 {
        return Err(KvmError::InvalidState(
            "an unmasked APIC timer whose delivery mode is not Fixed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_restorable_apic_timer;
    use super::check_restorable_interruption;
    use super::check_restorable_nmi_count;
    use super::check_restorable_pending_event;
    use super::check_restorable_shadow_kind;
    use super::check_restored_efer;
    use super::kvm_lapic_page;
    use super::mp_state_from_kvm;
    use super::pending_interruption;
    use crate::KvmError;
    use test_with_tracing::test;
    use virt::CpuidLeaf;
    use virt::CpuidLeafSet;
    use virt::x86::vp::Activity;
    use virt::x86::vp::ApicRegisters;
    use virt::x86::vp::InterruptShadowKind;
    use virt::x86::vp::MpState;
    use virt::x86::vp::PendingEvent;
    use virt::x86::vp::PendingInterruption;
    use x86defs::Efer;
    use x86defs::apic::DeliveryMode;
    use x86defs::apic::Lvt;
    use x86defs::apic::TimerMode;
    use zerocopy::FromZeros;

    const VECTOR: u32 = 0x40;
    const MASKED: u32 = 1 << 16;
    /// CPUID 0x8000_0001 ECX bit 2.
    const SVM: u32 = 1 << 2;
    /// EFER.SVME.
    const X64_EFER_SVME: u64 = Efer::new().with_svme(true).into_bits();

    /// Returns CPUID function 0x8000_0001 with `ecx`, which holds SVM.
    fn extended_features(ecx: u32) -> CpuidLeaf {
        CpuidLeaf::new(0x8000_0001, [0, 0, ecx, 0])
    }

    #[test]
    fn efer_svme_needs_svm_in_the_guest_cpuid() {
        const LONG_MODE: u64 = Efer::new()
            .with_sce(true)
            .with_lme(true)
            .with_lma(true)
            .with_nxe(true)
            .into_bits();

        // KVM finds SVM in the first entry for the function whose index is not
        // significant or is 0.
        for leaf in [extended_features(SVM), extended_features(SVM).indexed(0)] {
            let cpuid = CpuidLeafSet::new(vec![leaf]);
            assert!(check_restored_efer(LONG_MODE | X64_EFER_SVME, &cpuid).is_ok());
        }
        for (what, leaves) in [
            ("SVM clear", vec![extended_features(!SVM)]),
            ("no leaf", vec![]),
            ("another function", vec![CpuidLeaf::new(1, [0, 0, SVM, 0])]),
            ("another index", vec![extended_features(SVM).indexed(1)]),
            (
                "another register",
                vec![CpuidLeaf::new(0x8000_0001, [SVM, SVM, 0, SVM])],
            ),
        ] {
            let cpuid = CpuidLeafSet::new(leaves);
            assert!(
                matches!(
                    check_restored_efer(LONG_MODE | X64_EFER_SVME, &cpuid),
                    Err(KvmError::InvalidState(_))
                ),
                "{what}"
            );
            // Only SVME is refused.
            assert!(check_restored_efer(LONG_MODE, &cpuid).is_ok(), "{what}");
            assert!(
                check_restored_efer(!X64_EFER_SVME, &cpuid).is_ok(),
                "{what}"
            );
        }
    }

    /// Returns the initial count of the page that KVM gets for a timer with
    /// the LVT entry `lvt_timer` and the counts `(initial, current)`, whose
    /// vector is pending in IRR if `pending`.
    fn kvm_initial_count(lvt_timer: u32, (initial, current): (u32, u32), pending: bool) -> u32 {
        let mut registers = ApicRegisters {
            lvt_timer,
            timer_icr: initial,
            timer_ccr: current,
            ..FromZeros::new_zeroed()
        };
        if pending {
            let vector = lvt_timer & 0xff;
            registers.irr[vector as usize / 32] |= 1 << (vector % 32);
        }
        let page = ApicRegisters::from_page(&kvm_lapic_page(&registers));
        // Nothing else changes.
        assert_eq!(
            ApicRegisters {
                timer_icr: initial,
                ..page
            }
            .as_page(),
            registers.as_page()
        );
        page.timer_icr
    }

    #[test]
    fn an_expired_timer_whose_interrupt_is_pending_is_not_started_again() {
        assert_eq!(kvm_initial_count(VECTOR, (1_000, 0), true), 0);
        // Otherwise the saved counts reach KVM unchanged: a counting timer, an
        // expired timer whose interrupt KVM may not have injected when it
        // saved the page, and timers whose expiry delivers nothing to IRR.
        for (lvt, counts, pending) in [
            (VECTOR, (1_000, 1), true),
            (VECTOR, (1_000, 0), false),
            (VECTOR | MASKED, (1_000, 0), true),
            (VECTOR | 1 << 17, (1_000, 0), true),
            (VECTOR | 4 << 8, (1_000, 0), true),
            (0x0f, (1_000, 0), true),
        ] {
            assert_eq!(
                kvm_initial_count(lvt, counts, pending),
                counts.0,
                "LVT {lvt:#x}, counts {counts:?}, pending {pending}"
            );
        }
        assert_eq!(kvm_initial_count(VECTOR, (0, 0), true), 0);
    }

    #[test]
    fn an_unmasked_timer_that_is_not_fixed_is_refused() {
        // KVM masks a guest's writes to the entry, so the guest never sets a
        // delivery mode, whatever the timer's mode.
        for timer_mode in [
            TimerMode::ONE_SHOT,
            TimerMode::PERIODIC,
            TimerMode::TSC_DEADLINE,
        ] {
            let fixed = Lvt::new()
                .with_vector(VECTOR as u8)
                .with_timer_mode(timer_mode.0);
            assert_eq!(fixed.delivery_mode(), DeliveryMode::FIXED.0);
            check_restorable_apic_timer(fixed.into()).unwrap();
            check_restorable_apic_timer(fixed.with_masked(true).into()).unwrap();

            for mode in 1..=7 {
                let lvt = fixed.with_delivery_mode(mode);
                assert!(
                    matches!(
                        check_restorable_apic_timer(lvt.into()),
                        Err(KvmError::InvalidState(_))
                    ),
                    "timer mode {}, delivery mode {mode}",
                    timer_mode.0
                );
                // A masked entry delivers nothing.
                check_restorable_apic_timer(lvt.with_masked(true).into()).unwrap();
            }
        }
        // The reset value is masked.
        check_restorable_apic_timer(MASKED).unwrap();
    }

    #[test]
    fn restore_of_an_injected_soft_exception_is_refused() {
        // KVM never reports an injected #BP or #OF, with an error code or
        // without one.
        for vector in 0..=u8::MAX {
            for error_code in [None, Some(0)] {
                let result = check_restorable_interruption(Some(PendingInterruption::Exception {
                    vector,
                    error_code,
                }));
                if matches!(vector, 3 | 4) {
                    assert!(
                        matches!(result, Err(KvmError::InvalidState(_))),
                        "vector {vector}, error code {error_code:?}"
                    );
                } else {
                    assert!(result.is_ok(), "vector {vector}, error code {error_code:?}");
                }
            }
        }

        // Only an exception can be soft, whatever the vector.
        for pending_interruption in [
            None,
            Some(PendingInterruption::Interrupt { vector: 3 }),
            Some(PendingInterruption::Interrupt { vector: 4 }),
            Some(PendingInterruption::Nmi),
        ] {
            check_restorable_interruption(pending_interruption).unwrap();
        }
    }

    /// Returns the activity of a VP that holds two pending NMIs, as a save
    /// reads it from KVM.
    fn two_pending_nmis() -> Activity {
        Activity {
            nmi_pending: true,
            nmi_pending_count: Some(2),
            ..Default::default()
        }
    }

    #[test]
    fn two_pending_nmis_are_restored_only_where_kvm_holds_two() {
        check_restorable_nmi_count(&two_pending_nmis()).unwrap();

        // Neither an exception or an interrupt that is being injected, nor an
        // interrupt shadow, blocks NMIs, so KVM holds two behind them.
        for pending_interruption in [
            PendingInterruption::Exception {
                vector: 13,
                error_code: Some(0),
            },
            PendingInterruption::Interrupt { vector: 0x30 },
        ] {
            check_restorable_nmi_count(&Activity {
                pending_interruption: Some(pending_interruption),
                interrupt_shadow: true,
                ..two_pending_nmis()
            })
            .unwrap();
        }

        // KVM holds one pending NMI behind an NMI that is blocked or being
        // injected, and none if none is pending, so the count that a restore
        // would cut down is refused, as is any other.
        let refused = |activity: Activity, what: &str| {
            assert!(
                matches!(
                    check_restorable_nmi_count(&activity),
                    Err(KvmError::InvalidState(_))
                ),
                "{what}: {activity:?}"
            );
        };
        refused(
            Activity {
                nmi_masked: true,
                ..two_pending_nmis()
            },
            "two pending NMIs with NMIs blocked",
        );
        refused(
            Activity {
                pending_interruption: Some(PendingInterruption::Nmi),
                ..two_pending_nmis()
            },
            "two pending NMIs with an NMI being injected",
        );
        refused(
            Activity {
                nmi_pending: false,
                ..two_pending_nmis()
            },
            "two pending NMIs with none pending",
        );
        for count in [0, 1, 3, u8::MAX] {
            for nmi_pending in [false, true] {
                refused(
                    Activity {
                        nmi_pending,
                        nmi_pending_count: Some(count),
                        ..Default::default()
                    },
                    "a count other than 2",
                );
            }
        }

        // Without a count, the Boolean says whether one NMI is pending, however
        // NMIs are blocked.
        for nmi_pending in [false, true] {
            for nmi_masked in [false, true] {
                check_restorable_nmi_count(&Activity {
                    nmi_pending,
                    nmi_masked,
                    pending_interruption: Some(PendingInterruption::Nmi),
                    ..Default::default()
                })
                .unwrap();
            }
        }
    }

    fn exception_events(
        injected: bool,
        pending: bool,
        error_code: Option<u32>,
    ) -> kvm::kvm_vcpu_events {
        let mut events = kvm::kvm_vcpu_events::default();
        events.exception.injected = injected.into();
        events.exception.pending = pending.into();
        events.exception.nr = 13;
        events.exception.has_error_code = error_code.is_some().into();
        events.exception.error_code = error_code.unwrap_or(0);
        events
    }

    #[test]
    fn a_queued_exception_is_saved_once() {
        let gp = |error_code| {
            Some(PendingInterruption::Exception {
                vector: 13,
                error_code,
            })
        };
        for error_code in [None, Some(0), Some(0x10)] {
            // Without KVM_CAP_EXCEPTION_PAYLOAD, KVM reports an exception that
            // it has queued as pending and injected, and one that it has
            // injected as injected. With it, KVM reports a queued exception as
            // pending alone.
            for (injected, pending) in [(true, false), (true, true), (false, true)] {
                assert_eq!(
                    pending_interruption(&exception_events(injected, pending, error_code)),
                    gp(error_code),
                    "injected {injected}, pending {pending}, error code {error_code:?}"
                );
            }
        }
        assert_eq!(
            pending_interruption(&exception_events(false, false, Some(0))),
            None,
            "the vector and error code of an exception that KVM has not queued mean nothing"
        );
    }

    #[test]
    fn the_other_pending_interruptions_are_saved_as_before() {
        assert_eq!(pending_interruption(&kvm::kvm_vcpu_events::default()), None);

        let mut nmi = kvm::kvm_vcpu_events::default();
        nmi.nmi.injected = 1;
        assert_eq!(pending_interruption(&nmi), Some(PendingInterruption::Nmi));

        let mut interrupt = kvm::kvm_vcpu_events::default();
        interrupt.interrupt.injected = 1;
        interrupt.interrupt.nr = 0x30;
        assert_eq!(
            pending_interruption(&interrupt),
            Some(PendingInterruption::Interrupt { vector: 0x30 })
        );

        // An exception comes first, as before, then an NMI.
        interrupt.nmi.injected = 1;
        assert_eq!(
            pending_interruption(&interrupt),
            Some(PendingInterruption::Nmi)
        );
        interrupt.exception = exception_events(true, true, None).exception;
        assert_eq!(
            pending_interruption(&interrupt),
            Some(PendingInterruption::Exception {
                vector: 13,
                error_code: None
            })
        );
    }

    #[test]
    fn restore_of_a_pending_event_that_kvm_would_drop_is_refused() {
        let pending = |vector, error_code, parameter| {
            Some(PendingEvent::Exception {
                vector,
                error_code,
                parameter,
            })
        };
        let injected =
            |vector, error_code| Some(PendingInterruption::Exception { vector, error_code });
        let refused = |pending_event, pending_interruption| {
            matches!(
                check_restorable_pending_event(pending_event, pending_interruption),
                Err(KvmError::InvalidState(_))
            )
        };

        // No pending event restores, whatever the interruption.
        for pending_interruption in [
            None,
            injected(13, Some(0)),
            Some(PendingInterruption::Interrupt { vector: 13 }),
            Some(PendingInterruption::Nmi),
        ] {
            check_restorable_pending_event(None, pending_interruption).unwrap();
        }

        // An exception that an earlier save recorded as pending and injected
        // both, with or without an error code, restores as the injected one.
        for error_code in [None, Some(0), Some(0x10)] {
            check_restorable_pending_event(pending(13, error_code, 0), injected(13, error_code))
                .unwrap();
        }

        // Any other pending exception would be lost: one that is alone, one
        // beside another interruption or another exception, and one with a
        // payload.
        for (pending_event, pending_interruption) in [
            (pending(13, Some(0), 0), None),
            (pending(13, Some(0), 0), injected(14, Some(0))),
            (pending(13, Some(0), 0), injected(13, Some(1))),
            (pending(13, Some(0), 0), injected(13, None)),
            (pending(13, None, 0), injected(13, Some(0))),
            (pending(13, Some(0), 1), injected(13, Some(0))),
            (
                pending(13, Some(0), 0),
                Some(PendingInterruption::Interrupt { vector: 13 }),
            ),
            (pending(13, Some(0), 0), Some(PendingInterruption::Nmi)),
            // A soft exception is never reported, in either form.
            (pending(3, None, 0), None),
            (pending(4, None, 0), None),
        ] {
            assert!(
                refused(pending_event, pending_interruption),
                "{pending_event:?}, {pending_interruption:?}"
            );
        }

        // An extint is refused, whatever the interruption.
        for pending_interruption in [None, injected(13, Some(0))] {
            assert!(refused(
                Some(PendingEvent::ExtInt { vector: 0x30 }),
                pending_interruption
            ));
        }
    }

    #[test]
    fn restore_of_an_interrupt_shadow_kind_without_a_shadow_is_refused() {
        for interrupt_shadow in [false, true] {
            for interrupt_shadow_kind in [None, Some(InterruptShadowKind::Sti)] {
                let result = check_restorable_shadow_kind(&Activity {
                    interrupt_shadow,
                    interrupt_shadow_kind,
                    ..Default::default()
                });
                if interrupt_shadow_kind.is_some() && !interrupt_shadow {
                    assert!(matches!(result, Err(KvmError::InvalidState(_))));
                } else {
                    result.unwrap();
                }
            }
        }
    }

    #[test]
    fn the_activity_refuses_the_mp_states_that_it_does_not_describe() {
        // A new AP is uninitialized, and an AP that took an INIT waits for its
        // SIPI, which the activity holds alike.
        for (mp_state, expected) in [
            (kvm::KVM_MP_STATE_RUNNABLE, MpState::Running),
            (kvm::KVM_MP_STATE_UNINITIALIZED, MpState::WaitForSipi),
            (kvm::KVM_MP_STATE_INIT_RECEIVED, MpState::WaitForSipi),
            (kvm::KVM_MP_STATE_HALTED, MpState::Halted),
        ] {
            assert_eq!(mp_state_from_kvm(3, mp_state).unwrap(), expected);
        }
        // The AP reset hold that an SEV-ES or SEV-SNP guest asks for, the
        // state that KVM takes but never reports, one of another architecture,
        // and one that KVM does not define.
        for mp_state in [
            kvm::KVM_MP_STATE_AP_RESET_HOLD,
            kvm::KVM_MP_STATE_SIPI_RECEIVED,
            kvm::KVM_MP_STATE_SUSPENDED,
            u32::MAX,
        ] {
            let err = mp_state_from_kvm(3, mp_state).unwrap_err();
            assert!(
                matches!(
                    err,
                    KvmError::UnsupportedMpState { vp_index: 3, mp_state: refused }
                        if refused == mp_state
                ),
                "{mp_state}: {err:?}"
            );
        }
    }
}

/// Restores of one-shot LAPIC timers through `KVM_SET_LAPIC`, with a real-mode
/// guest that counts its timer interrupts.
#[cfg(test)]
mod kvm_tests {
    use super::kvm_lapic_page;
    use crate::arch::x86_64::test_guest::GuestRam;
    use kvm::Exit;
    use kvm::Kvm;
    use kvm::Partition;
    use kvm::Processor;
    use kvm::VmType;
    use kvm::VpRunner;
    use kvm::kvm_cpuid_entry2;
    use kvm::kvm_regs;
    use std::sync::mpsc;
    use std::time::Duration;
    use test_with_tracing::test;
    use virt::x86::vp::Apic;
    use virt::x86::vp::ApicRegisters;
    use virt::x86::vp::LapicAnchorClock;
    use virt::x86::vp::LapicRestoreClock;

    const TIMER_VECTOR: u8 = 0x40;
    const CODE_GPA: u64 = 0x1000;
    const HANDLER_GPA: u64 = 0x2000;
    const COUNT_GPA: u64 = 0x3000;
    const ARM_TSC_GPA: u64 = 0x3008;
    const FIRE_TSC_GPA: u64 = 0x3010;
    const ARMED_PORT: u8 = 0x80;
    const TIMER_PORT: u8 = 0x81;
    const RFLAGS_IF: u64 = 1 << 9;
    /// KVM's LAPIC timer rate.
    const APIC_HZ: u64 = 1_000_000_000;
    const MS: u64 = 1_000_000;

    fn partition() -> Partition {
        kvm::init();
        let kvm = Kvm::new().unwrap();
        let mut partition = kvm.new_vm(VmType::Default).unwrap();
        partition.enable_split_irqchip(24).unwrap();
        partition.add_vp(0).unwrap();
        partition
    }

    /// Loads a real-mode guest into `ram` that reads its TSC to `ARM_TSC_GPA`,
    /// arms its one-shot x2APIC timer for `count` ticks, writes to
    /// `ARMED_PORT`, and then spins with interrupts enabled. Its timer
    /// interrupt handler reads its TSC to `FIRE_TSC_GPA`, writes to
    /// `TIMER_PORT`, and ends the interrupt.
    fn load_guest(partition: &Partition, ram: &GuestRam<'_>, count: u32) {
        ram.write(
            u64::from(TIMER_VECTOR) * 4,
            &[HANDLER_GPA as u8, (HANDLER_GPA >> 8) as u8, 0, 0],
        );
        ram.write(
            CODE_GPA,
            &[
                0x0f, 0x31, // rdtsc
                0x66, 0xa3, 0x08, 0x30, // mov [ARM_TSC_GPA], eax
                0x66, 0x89, 0x16, 0x0c, 0x30, // mov [ARM_TSC_GPA + 4], edx
                0x66, 0xb9, 0x38, 0x08, 0x00, 0x00, // mov ecx, TMICT
                0x66, 0xa1, 0x00, 0x30, // mov eax, [COUNT_GPA]
                0x66, 0x31, 0xd2, // xor edx, edx
                0x0f, 0x30, // wrmsr
                0xe6, ARMED_PORT, // out ARMED_PORT, al
                0xeb, 0xfe, // jmp $
            ],
        );
        ram.write(
            HANDLER_GPA,
            &[
                0x0f, 0x31, // rdtsc
                0x66, 0xa3, 0x10, 0x30, // mov [FIRE_TSC_GPA], eax
                0x66, 0x89, 0x16, 0x14, 0x30, // mov [FIRE_TSC_GPA + 4], edx
                0xe6, TIMER_PORT, // out TIMER_PORT, al
                0x66, 0xb9, 0x0b, 0x08, 0x00, 0x00, // mov ecx, EOI
                0x66, 0x31, 0xc0, // xor eax, eax
                0x66, 0x31, 0xd2, // xor edx, edx
                0x0f, 0x30, // wrmsr
                0xcf, // iret
            ],
        );
        ram.write(COUNT_GPA, &count.to_le_bytes());

        let vp = partition.vp(0);
        vp.set_cpuid(&[kvm_cpuid_entry2 {
            function: 1,
            ecx: 1 << 21, // x2APIC
            ..Default::default()
        }])
        .unwrap();
        let mut sregs = vp.get_sregs().unwrap();
        sregs.cs.selector = 0;
        sregs.cs.base = 0;
        vp.set_sregs(&sregs).unwrap();
        vp.set_regs(&kvm_regs {
            rip: CODE_GPA,
            rsp: 0x8000,
            rflags: RFLAGS_IF | 2,
            ..Default::default()
        })
        .unwrap();
        // Enabled, in x2APIC mode, of the BSP.
        vp.set_msrs(&[(x86defs::X86X_MSR_APIC_BASE, 0xfee0_0d00)])
            .unwrap();
        let mut page = [0; 1024];
        vp.get_lapic(&mut page).unwrap();
        let mut registers = ApicRegisters::from_page(&page);
        registers.svr = 0x1ff;
        registers.lvt_timer = TIMER_VECTOR.into();
        registers.timer_dcr = 0xb;
        vp.set_lapic(&registers.as_page()).unwrap();
    }

    /// Runs the VP until it writes to `until`, or for `limit`, and returns the
    /// timer interrupts that the guest took and whether it wrote to `until`.
    /// Completes the last exit, so that the VP's state can be read.
    fn run(
        partition: &Partition,
        runner: &mut VpRunner<'_>,
        until: Option<u8>,
        limit: Duration,
    ) -> (u32, bool) {
        std::thread::scope(|s| {
            let (done, wait_done) = mpsc::channel::<()>();
            s.spawn(move || {
                if let Err(mpsc::RecvTimeoutError::Timeout) = wait_done.recv_timeout(limit) {
                    partition.vp(0).force_exit();
                }
            });
            let mut interrupts = 0;
            let reached = loop {
                match runner.run().unwrap() {
                    Exit::IoOut { port, .. } => {
                        if port == u16::from(TIMER_PORT) {
                            interrupts += 1;
                        }
                        if until.is_some_and(|until| port == u16::from(until)) {
                            assert!(matches!(runner.complete_exit().unwrap(), Exit::Interrupted));
                            break true;
                        }
                    }
                    Exit::Interrupted => break false,
                    exit => panic!("unexpected exit: {exit:?}"),
                }
            };
            drop(done);
            (interrupts, reached)
        })
    }

    fn guest_tsc(vp: &Processor<'_>) -> u64 {
        let mut tsc = [0];
        vp.get_msrs(&[x86defs::X86X_MSR_TSC], &mut tsc).unwrap();
        tsc[0]
    }

    fn get_apic(vp: &Processor<'_>) -> Apic {
        let mut apic_base = [0];
        vp.get_msrs(&[x86defs::X86X_MSR_APIC_BASE], &mut apic_base)
            .unwrap();
        let mut page = [0; 1024];
        vp.get_lapic(&mut page).unwrap();
        Apic::new(apic_base[0].into(), ApicRegisters::from_page(&page), [0; 8])
    }

    fn timer_pending(apic: &Apic) -> bool {
        let vector = usize::from(TIMER_VECTOR);
        apic.registers().irr[vector / 32] & (1 << (vector % 32)) != 0
    }

    /// A reference-time capture: the VP's saved APIC state, counted down to
    /// the capture anchor, and the guest TSC at that anchor.
    struct Capture {
        anchor_tsc: u64,
        apic: Apic,
    }

    impl Capture {
        /// Saves the VP's APIC state and then, as a save does, its TSC, and
        /// takes the capture anchor `save_to_anchor` later, as KVM's capture
        /// does once every processor's state is saved.
        fn take(vp: &Processor<'_>, save_to_anchor: Duration) -> Self {
            let tsc_hz = vp.tsc_frequency().unwrap().unwrap();
            let mut apic = get_apic(vp);
            let saved_tsc = guest_tsc(vp);
            std::thread::sleep(save_to_anchor);
            let anchor_tsc = guest_tsc(vp);
            apic.count_down_to_anchor(
                saved_tsc,
                &LapicAnchorClock {
                    anchor_tsc,
                    tsc_hz,
                    apic_hz: APIC_HZ,
                },
            )
            .unwrap();
            Self { anchor_tsc, apic }
        }
    }

    /// Restores `capture` into the VP as a reference-time restore does, after
    /// a downtime of `downtime`, with `before_anchor` between the processor
    /// restore and the restore anchor, where the VP's TSC resumes from the
    /// capture anchor's.
    fn restore(vp: &Processor<'_>, capture: &Capture, downtime: Duration, before_anchor: Duration) {
        let tsc_hz = vp.tsc_frequency().unwrap().unwrap();
        std::thread::sleep(downtime);
        // The processor restore, which takes the timer out of the saved state.
        let mut restored = capture.apic.clone();
        let timer = restored.take_one_shot_timer();
        vp.set_lapic(&kvm_lapic_page(restored.registers())).unwrap();
        std::thread::sleep(before_anchor);
        // The restore anchor.
        vp.set_tsc_offset(capture.anchor_tsc.wrapping_sub(safe_intrinsics::rdtsc()))
            .unwrap();
        let restore_tsc = guest_tsc(vp);
        // The LAPIC timer's restore.
        let mut apic = get_apic(vp);
        let now = guest_tsc(vp);
        apic.restore_one_shot_timer(
            timer,
            &LapicRestoreClock {
                restore_tsc,
                tsc_hz,
                apic_hz: APIC_HZ,
            },
            now,
        )
        .unwrap();
        vp.set_lapic(&kvm_lapic_page(apic.registers())).unwrap();
    }

    /// A guest, with its VP stopped just after it armed its timer.
    struct ArmedGuest<'a> {
        partition: &'a Partition,
        runner: VpRunner<'a>,
    }

    impl<'a> ArmedGuest<'a> {
        fn new(partition: &'a Partition, ram: &GuestRam<'_>, count: u32) -> Self {
            load_guest(partition, ram, count);
            let mut runner = partition.vp(0).runner();
            assert_eq!(
                run(
                    partition,
                    &mut runner,
                    Some(ARMED_PORT),
                    Duration::from_secs(5)
                ),
                (0, true)
            );
            Self { partition, runner }
        }

        fn run(&mut self, until: Option<u8>, limit: Duration) -> (u32, bool) {
            run(self.partition, &mut self.runner, until, limit)
        }
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_timer_that_expires_before_the_capture_anchor_fires_once() {
        let partition = partition();
        let ram = GuestRam::new(&partition, 0x10000);
        let mut guest = ArmedGuest::new(&partition, &ram, 10 * MS as u32);
        let vp = partition.vp(0);
        // The count-down to a capture anchor 50 ms after the save expires the
        // timer, which queues its interrupt, and KVM must not fire the timer
        // again for a VP that runs with interrupts enabled.
        let capture = Capture::take(&vp, Duration::from_millis(50));
        assert_eq!(capture.apic.registers().timer_ccr, 0);
        assert!(timer_pending(&capture.apic));
        restore(&vp, &capture, Duration::ZERO, Duration::ZERO);
        assert!(timer_pending(&get_apic(&vp)));
        assert_eq!(guest.run(None, Duration::from_millis(100)), (1, false));
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_timer_whose_expiry_kvm_had_not_delivered_fires_once() {
        let partition = partition();
        let ram = GuestRam::new(&partition, 0x10000);
        let mut guest = ArmedGuest::new(&partition, &ram, 2 * MS as u32);
        let vp = partition.vp(0);
        // The timer expires while the VP is stopped, so KVM saves it as one
        // whose interrupt the guest took: expired, its vector neither pending
        // nor in service. Its interrupt must not be lost.
        std::thread::sleep(Duration::from_millis(20));
        let capture = Capture::take(&vp, Duration::ZERO);
        let saved = capture.apic.registers();
        let vector = usize::from(TIMER_VECTOR);
        assert_eq!((saved.timer_icr, saved.timer_ccr), (2 * MS as u32, 0));
        assert!(!timer_pending(&capture.apic));
        assert_eq!(saved.isr[vector / 32] & (1 << (vector % 32)), 0);
        restore(&vp, &capture, Duration::ZERO, Duration::ZERO);
        assert_eq!(guest.run(None, Duration::from_millis(100)), (1, false));
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_restored_timer_fires_on_the_guest_tsc() {
        let partition = partition();
        let ram = GuestRam::new(&partition, 0x10000);
        let tsc_hz = partition.vp(0).tsc_frequency().unwrap().unwrap();
        // Armed for 200 ms, saved 20 ms later with 50 ms from the save to the
        // capture anchor, and restored after a downtime of 50 ms with 20 ms
        // from the processor restore to the restore anchor: the timer must
        // fire 200 ms after it was armed in guest TSC time, which does not run
        // from the capture anchor to the restore anchor.
        let mut guest = ArmedGuest::new(&partition, &ram, 200 * MS as u32);
        let vp = partition.vp(0);
        std::thread::sleep(Duration::from_millis(20));
        let capture = Capture::take(&vp, Duration::from_millis(50));
        restore(
            &vp,
            &capture,
            Duration::from_millis(50),
            Duration::from_millis(20),
        );
        assert_eq!(
            guest.run(Some(TIMER_PORT), Duration::from_secs(5)),
            (1, true)
        );
        let cycles = ram.read_u64(FIRE_TSC_GPA) - ram.read_u64(ARM_TSC_GPA);
        let elapsed_ns = (u128::from(cycles) * 1_000_000_000 / u128::from(tsc_hz)) as i64;
        let late_ns = elapsed_ns - (200 * MS) as i64;
        tracing::info!(late_ns, "restored timer");
        // KVM's timer runs on host monotonic time, which the host may slew
        // against its TSC by up to 500 ppm, 75 us over the 150 ms that KVM
        // times: the 20 ms before the save and the 130 ms that the restored
        // timer runs. A timer that counted the downtime would fire 50 ms
        // early, and one that the capture did not count down to its anchor,
        // 50 ms late.
        assert!(
            (-100_000..20 * MS as i64).contains(&late_ns),
            "{late_ns} ns late"
        );
    }
}

#[cfg(test)]
mod xstate_tests {
    use super::*;
    use test_with_tracing::test;
    use x86defs::xsave::XSAVE_VARIABLE_OFFSET;

    #[test]
    fn xstate_bv_checks_guest_features_even_in_a_partial_header() {
        let mut area = vp::Xsave {
            data: vec![0; XSAVE_LEGACY_LEN / size_of::<u64>()],
        };
        check_xstate_bv(&area, 0).unwrap();

        let features = XsaveFeatures::LEGACY.with_ymm(true);
        area.data.push(features.into_bits());
        assert!(matches!(
            check_xstate_bv(&area, 0),
            Err(KvmError::InvalidState(_))
        ));

        area.data.push(features.with_compacted(true).into_bits());
        area.data
            .resize(XSAVE_VARIABLE_OFFSET / size_of::<u64>(), 0);
        let avx = XsaveFeatures::new().with_ymm(true).into_bits();
        check_xstate_bv(&area, avx).unwrap();
        assert!(matches!(
            check_xstate_bv(&area, 0),
            Err(KvmError::InvalidState(_))
        ));
    }
}

/// Tests against the host's KVM of what it reports and restores of an
/// exception, which a VP's activity relies on.
#[cfg(test)]
mod exception_kvm_tests {
    use super::pending_interruption;
    use kvm::Kvm;
    use kvm::VmType;
    use kvm::kvm_vcpu_events;
    use test_with_tracing::test;
    use virt::x86::vp::PendingInterruption;

    fn partition() -> kvm::Partition {
        kvm::init();
        let mut partition = Kvm::new().unwrap().new_vm(VmType::Default).unwrap();
        partition.enable_split_irqchip(24).unwrap();
        partition.add_vp(0).unwrap();
        partition
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn kvm_reports_a_queued_exception_as_pending_and_injected() {
        let partition = partition();
        let vp = partition.vp(0);
        // Queues a #DB, which KVM injects when the VP next runs.
        vp.set_guest_debug(kvm::KVM_GUESTDBG_INJECT_DB, [0; 4], 0)
            .unwrap();

        let events = vp.get_vcpu_events().unwrap();
        assert_eq!(
            (
                events.exception.injected,
                events.exception.pending,
                events.exception.nr
            ),
            (1, 1, 1)
        );
        assert_eq!(
            pending_interruption(&events),
            Some(PendingInterruption::Exception {
                vector: 1,
                error_code: None
            })
        );
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn kvm_restores_an_exception_only_as_injected() {
        // (injected, pending): an exception that KVM injected, one that it
        // queued, as an earlier save recorded it, and a pending one alone.
        for (injected, pending) in [(true, false), (true, true), (false, true)] {
            let partition = partition();
            let vp = partition.vp(0);
            let mut events = kvm_vcpu_events::default();
            events.exception.injected = injected.into();
            events.exception.pending = pending.into();
            events.exception.nr = 13;
            events.exception.has_error_code = 1;
            vp.set_vcpu_events(&events).unwrap();

            let events = vp.get_vcpu_events().unwrap();
            // KVM drops an exception that is only pending.
            assert_eq!(
                (events.exception.injected, events.exception.pending),
                (u8::from(injected), 0),
                "set injected {injected}, pending {pending}"
            );
            assert_eq!(
                pending_interruption(&events).is_some(),
                injected,
                "set injected {injected}, pending {pending}"
            );
        }
    }
}

/// Tests against the host's KVM, with a partition built as a VMM builds one, of
/// a VP in an MP state that the activity does not describe.
#[cfg(test)]
mod mp_state_kvm_tests {
    use crate::Kvm;
    use crate::KvmError;
    use guestmem::GuestMemory;
    use hvdef::Vtl;
    use pal_async::DefaultPool;
    use test_with_tracing::test;
    use virt::BindProcessor;
    use virt::Hypervisor;
    use virt::PartitionConfig;
    use virt::Processor;
    use virt::ProtoPartition;
    use virt::ProtoPartitionConfig;
    use virt::state::StateError;
    use virt::x86::vp::AccessVpState;
    use vm_topology::memory::MemoryLayout;
    use vm_topology::processor::TopologyBuilder;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;

    const RAM_LEN: u64 = 0x10_0000;

    /// An SEV-ES or SEV-SNP guest puts an AP in its AP reset hold through the
    /// GHCB. `KVM_SET_MP_STATE` puts any vCPU with an in-kernel LAPIC there, so
    /// this puts an AP of a partition without isolation there, with no guest.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_save_refuses_an_ap_in_its_reset_hold() {
        DefaultPool::run_with(async |driver| {
            let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
            let vmtime = keeper.builder().build(&driver).await.unwrap();
            let topology = TopologyBuilder::new_x86().build(2).unwrap();
            let mem_layout = MemoryLayout::new(RAM_LEN, &[], &[], &[], None).unwrap();
            let guest_memory = GuestMemory::allocate(RAM_LEN as usize);
            let (_partition, mut binders) = Kvm::new()
                .unwrap()
                .new_partition(ProtoPartitionConfig {
                    processor_topology: &topology,
                    hv_config: None,
                    vmtime: &vmtime,
                    isolation: virt::ProtoPartitionIsolation::None,
                    nested_virt: false,
                    user_mode_memory_faults: false,
                    lazy_memory_registration: false,
                    time_abi: None,
                    cpu_profile: None,
                })
                .unwrap()
                .build(PartitionConfig {
                    mem_layout: &mem_layout,
                    guest_memory: &guest_memory,
                    cpuid: &[],
                    vtl0_alias_map: None,
                    fault_resolver: None,
                })
                .unwrap();
            let mut ap = binders[1].bind().unwrap();
            ap.kvm
                .set_mp_state(kvm::KVM_MP_STATE_AP_RESET_HOLD)
                .unwrap();

            // Reading the activity, as a save and an inspection do, fails.
            let mut state = ap.access_state(Vtl::Vtl0);
            let err = state.activity().unwrap_err();
            assert!(
                matches!(
                    err,
                    KvmError::UnsupportedMpState {
                        vp_index: 1,
                        mp_state: kvm::KVM_MP_STATE_AP_RESET_HOLD,
                    }
                ),
                "{err:?}"
            );
            let err = state.save_all().unwrap_err();
            assert!(
                matches!(
                    err,
                    StateError::Access {
                        err: KvmError::UnsupportedMpState { vp_index: 1, .. },
                        ..
                    }
                ),
                "{err:?}"
            );
            // The AP stays in its hold, where a capture that rolls back
            // leaves the guest.
            assert_eq!(
                ap.kvm.get_mp_state().unwrap(),
                kvm::KVM_MP_STATE_AP_RESET_HOLD
            );
        })
    }
}

/// Tests against the host's KVM of how a reset and a restore treat a pending
/// NMI and the interrupt shadow.
#[cfg(test)]
mod nmi_shadow_kvm_tests {
    use crate::Kvm;
    use crate::KvmPartition;
    use crate::KvmProcessorBinder;
    use guestmem::GuestMemory;
    use hvdef::Vtl;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;
    use virt::BindProcessor;
    use virt::Hypervisor;
    use virt::Partition;
    use virt::PartitionConfig;
    use virt::Processor;
    use virt::ProtoPartition;
    use virt::ProtoPartitionConfig;
    use virt::X86Partition;
    use virt::irqcon::ApicInterrupt;
    use virt::irqcon::DeliveryMode;
    use virt::state::StateElement;
    use virt::x86::vp;
    use virt::x86::vp::AccessVpState;
    use vm_topology::memory::MemoryLayout;
    use vm_topology::processor::ProcessorTopology;
    use vm_topology::processor::TopologyBuilder;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;

    /// Returns whether KVM hands pending NMIs to AMD's virtual NMI (the VMCB's
    /// V_NMI_PENDING), from which `KVM_SET_VCPU_EVENTS` cannot withdraw them.
    fn kvm_uses_vnmi() -> bool {
        std::fs::read_to_string("/sys/module/kvm_amd/parameters/vnmi")
            .is_ok_and(|value| value.trim() == "Y")
    }

    /// A partition on the host's KVM whose VPs never run, so that it maps no
    /// RAM.
    struct Fixture {
        topology: ProcessorTopology,
        partition: KvmPartition,
        binders: Vec<KvmProcessorBinder>,
        _keeper: VmTimeKeeper,
    }

    impl Fixture {
        async fn new(driver: &DefaultDriver, vp_count: u32) -> Self {
            let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
            let vmtime = keeper.builder().build(driver).await.unwrap();
            let topology = TopologyBuilder::new_x86().build(vp_count).unwrap();
            let mem_layout = MemoryLayout::new(4096, &[], &[], &[], None).unwrap();
            let guest_memory = GuestMemory::allocate(4096);
            let (partition, binders) = Kvm::new()
                .unwrap()
                .new_partition(ProtoPartitionConfig {
                    processor_topology: &topology,
                    hv_config: None,
                    vmtime: &vmtime,
                    isolation: virt::ProtoPartitionIsolation::None,
                    nested_virt: false,
                    user_mode_memory_faults: false,
                    lazy_memory_registration: false,
                    time_abi: None,
                    cpu_profile: None,
                })
                .unwrap()
                .build(PartitionConfig {
                    mem_layout: &mem_layout,
                    guest_memory: &guest_memory,
                    cpuid: &[],
                    vtl0_alias_map: None,
                    fault_resolver: None,
                })
                .unwrap();
            Self {
                topology,
                partition,
                binders,
                _keeper: keeper,
            }
        }
    }

    /// Checks that the reset of a VP, the VP part of a VM reset, discards an
    /// NMI that the VP has not taken and an interrupt shadow (after STI or MOV
    /// SS), on the BSP and on an AP.
    #[async_test]
    #[ignore = "requires access to /dev/kvm"]
    async fn reset_clears_a_pending_nmi_and_the_interrupt_shadow(driver: DefaultDriver) {
        // A pending NMI that KVM has handed to AMD's virtual NMI survives a
        // reset, so only check the interrupt shadow there.
        let nmi = !kvm_uses_vnmi();
        if !nmi {
            tracing::info!("KVM uses AMD's virtual NMI: not checking a pending NMI");
        }
        let mut fixture = Fixture::new(&driver, 2).await;
        let Fixture {
            topology,
            partition,
            binders,
            ..
        } = &mut fixture;
        let mut vps = binders
            .iter_mut()
            .map(|binder| binder.bind().unwrap())
            .collect::<Vec<_>>();

        for (vp, vp_info) in vps.iter_mut().zip(topology.vps_arch()) {
            if nmi {
                partition.request_apic_interrupt(
                    Vtl::Vtl0,
                    ApicInterrupt::new(DeliveryMode::NMI, vp_info.apic_id, 0),
                );
            }
            let mut access = vp.access_state(Vtl::Vtl0);
            let mut activity = access.activity().unwrap();
            assert_eq!(activity.nmi_pending, nmi);
            activity.interrupt_shadow = true;
            access.set_activity(&activity).unwrap();
            let activity = access.activity().unwrap();
            assert_eq!(
                (activity.nmi_pending, activity.interrupt_shadow),
                (nmi, true)
            );
        }

        partition.supports_reset().unwrap().reset().unwrap();
        for (vp, vp_info) in vps.iter_mut().zip(topology.vps_arch()) {
            vp.reset().unwrap();
            assert_eq!(
                vp.access_state(Vtl::Vtl0).activity().unwrap(),
                vp::Activity::at_reset(partition.caps(), &vp_info)
            );
        }
    }

    /// Checks that setting the activity, as a restore does, replaces the
    /// pending NMI, NMI masking, and the interrupt shadow, including clearing
    /// them.
    #[async_test]
    #[ignore = "requires access to /dev/kvm"]
    async fn set_activity_replaces_the_pending_nmi_and_the_interrupt_shadow(driver: DefaultDriver) {
        // KVM cannot withdraw a pending NMI that it has handed to AMD's virtual
        // NMI, so only check the other state there.
        let nmi_values: &[bool] = if kvm_uses_vnmi() {
            tracing::info!("KVM uses AMD's virtual NMI: not checking a pending NMI");
            &[false]
        } else {
            &[false, true]
        };
        let mut values = Vec::new();
        for &nmi_pending in nmi_values {
            for nmi_masked in [false, true] {
                for interrupt_shadow in [false, true] {
                    values.push((nmi_pending, nmi_masked, interrupt_shadow));
                }
            }
        }

        let mut fixture = Fixture::new(&driver, 1).await;
        let mut vp = fixture.binders[0].bind().unwrap();
        let mut access = vp.access_state(Vtl::Vtl0);
        for &from in &values {
            for &to in &values {
                for (nmi_pending, nmi_masked, interrupt_shadow) in [from, to] {
                    let activity = vp::Activity {
                        mp_state: vp::MpState::Running,
                        nmi_pending,
                        nmi_masked,
                        interrupt_shadow,
                        ..Default::default()
                    };
                    access.set_activity(&activity).unwrap();
                    assert_eq!(access.activity().unwrap(), activity, "{from:?} -> {to:?}");
                }
            }
        }
    }
}
