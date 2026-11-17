// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::Error;
use crate::ErrorInner;
use crate::MshvProcessor;
use crate::VcpuFdExt;
use hvdef::HvRegisterValue;
use hvdef::HvX64RegisterName;
use hvdef::hypercall::HvRegisterAssoc;
use mshv_bindings::MSHV_VP_STATE_SIEFP;
use mshv_bindings::MSHV_VP_STATE_SIMP;
use mshv_bindings::MSHV_VP_STATE_SYNTHETIC_TIMERS;
use mshv_bindings::mshv_get_set_vp_state;
use mshv_ioctls::InterruptRequest;
use std::ptr::NonNull;
use std::sync::OnceLock;
use virt::state::HvRegisterState;
use virt::vp::ApicRegisters;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

impl MshvProcessor<'_> {
    pub(crate) fn set_register_state<T, const N: usize>(&self, regs: &T) -> Result<(), Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        self.partition.isolation.check_vp_state_supported()?;
        let mut assoc = regs.names().map(|name| HvRegisterAssoc {
            name: name.into(),
            pad: [0; 3],
            value: FromZeros::new_zeroed(),
        });

        regs.get_values(assoc.iter_mut().map(|assoc| &mut assoc.value));

        self.runner
            .vcpufd
            .set_hvdef_regs(&assoc[..])
            .map_err(ErrorInner::Register)?;

        Ok(())
    }

    pub(crate) fn get_register_state<T, const N: usize>(&self) -> Result<T, Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        self.partition.isolation.check_vp_state_supported()?;
        let mut regs = T::default();
        let values = self.get_register_values(regs.names())?;
        regs.set_values(values.into_iter());
        Ok(regs)
    }

    /// Returns the values of the registers that `names` lists, in its order.
    pub(crate) fn get_register_values<const N: usize>(
        &self,
        names: &[HvX64RegisterName; N],
    ) -> Result<[HvRegisterValue; N], Error> {
        let mut assoc = names.map(|name| HvRegisterAssoc {
            name: name.into(),
            pad: [0; 3],
            value: FromZeros::new_zeroed(),
        });

        self.runner
            .vcpufd
            .get_hvdef_regs(&mut assoc[..])
            .map_err(ErrorInner::Register)?;

        Ok(assoc.map(|assoc| assoc.value))
    }

    fn set_state(&self, ty: u32, data: &[u8]) -> Result<(), Error> {
        // The kernel requires a page-aligned buffer for VP state operations.
        let mut buf = PageAlignedBuffer::new(data.len());
        buf.as_mut_bytes().copy_from_slice(data);

        let vp_state = mshv_get_set_vp_state {
            type_: ty as u8,
            buf_sz: buf.aligned_len() as u32,
            buf_ptr: buf.as_ptr() as u64,
            ..Default::default()
        };
        self.runner
            .vcpufd
            .set_vp_state_ioctl(&vp_state)
            .map_err(|e| ErrorInner::SetVpState {
                error: e.into(),
                ty: ty as u8,
            })?;
        Ok(())
    }

    fn get_fixed_state<T: zerocopy::FromBytes>(&self, ty: u32) -> Result<T, Error> {
        let state = self.get_state(ty, size_of::<T>())?;
        Ok(T::read_from_prefix(state.as_bytes()).unwrap().0)
    }

    fn get_state(&self, ty: u32, size: usize) -> Result<PageAlignedBuffer, Error> {
        // The kernel requires a page-aligned buffer for VP state operations.
        let mut buf = PageAlignedBuffer::new(size);
        let mut vp_state = mshv_get_set_vp_state {
            type_: ty as u8,
            buf_sz: buf.aligned_len() as u32,
            buf_ptr: buf.as_mut_ptr() as u64,
            ..Default::default()
        };
        self.runner
            .vcpufd
            .get_vp_state_ioctl(&mut vp_state)
            .map_err(|e| ErrorInner::GetVpState {
                error: e.into(),
                ty: ty as u8,
            })?;
        Ok(buf)
    }

    fn get_lapic(&self) -> Result<ApicRegisters, Error> {
        let hv_state: hvdef::HvX64InterruptControllerState =
            self.get_fixed_state(mshv_bindings::MSHV_VP_STATE_LAPIC)?;

        Ok(ApicRegisters::from(hv_state))
    }

    fn set_lapic(&self, lapic: &ApicRegisters) -> Result<(), Error> {
        let hv_state: hvdef::HvX64InterruptControllerState = (*lapic).into();
        self.set_state(mshv_bindings::MSHV_VP_STATE_LAPIC, hv_state.as_bytes())
    }

    /// Re-asserts the highest pending edge-triggered vector of the VP's
    /// current LAPIC state; see [`Self::assert_pending_interrupt`].
    pub(crate) fn reassert_pending_interrupt(&self) -> Result<(), Error> {
        if self.partition.isolation.snp().is_some() {
            return Ok(());
        }
        let lapic = self.get_lapic()?;
        self.assert_pending_interrupt(&lapic)
    }

    /// Re-asserts the highest-priority pending edge-triggered vector of a
    /// LAPIC state just written through the state page.
    ///
    /// The hypervisor doesn't re-evaluate a halted VP's interrupts when the
    /// VMM writes its IRR through the LAPIC state page, as a snapshot restore
    /// does, or the restore clock when it queues the vector of an expired
    /// one-shot timer. Such a VP stays halted until some other interrupt
    /// arrives, and so do the timers it owns: on a bare-metal host, 2 s after a
    /// restore, VPs were still halted with the timer vector pending. Asserting
    /// a vector that is already pending through the interrupt path is
    /// idempotent, and wakes the VP when the vector is deliverable: the
    /// hypervisor still applies the PPR and IF rules.
    fn assert_pending_interrupt(&self, lapic: &ApicRegisters) -> Result<(), Error> {
        let Some(vector) = highest_pending_edge_vector(lapic) else {
            return Ok(());
        };
        self.partition
            .vmfd
            .request_virtual_interrupt(&InterruptRequest {
                interrupt_type: hvdef::HvInterruptType::HvX64InterruptTypeFixed.0,
                apic_id: self.inner.vp_info.apic_id.into(),
                vector: vector.into(),
                level_triggered: false,
                logical_destination_mode: false,
                long_mode: false,
            })
            .map_err(|error| ErrorInner::AssertPendingInterrupt {
                error: error.into(),
                vector,
            })?;
        Ok(())
    }
}

/// Returns the highest-priority vector pending in `lapic`'s IRR that is
/// edge-triggered (TMR clear). Vectors 0 to 15 are skipped: they aren't valid
/// fixed interrupts, and the Hyper-V state page reuses their IRR bits (for
/// example for the NMI pending bit). Level-triggered vectors are left to
/// their IOAPIC, whose EOI handling an edge assertion would bypass.
fn highest_pending_edge_vector(lapic: &ApicRegisters) -> Option<u8> {
    (16..=255u8).rev().find(|&vector| {
        let (word, bit) = (usize::from(vector / 32), vector % 32);
        lapic.irr[word] >> bit & 1 == 1 && lapic.tmr[word] >> bit & 1 == 0
    })
}

struct PageAlignedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    layout: std::alloc::Layout,
}

impl PageAlignedBuffer {
    fn page_size() -> usize {
        static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
        // SAFETY: sysconf(_SC_PAGESIZE) is always safe to call.
        *PAGE_SIZE.get_or_init(|| unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize)
    }

    fn new(len: usize) -> Self {
        let page_size = Self::page_size();
        let layout = std::alloc::Layout::from_size_align(len, page_size)
            .unwrap()
            .pad_to_align();
        // SAFETY: layout has non-zero size and page alignment.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(ptr) else {
            std::alloc::handle_alloc_error(layout);
        };
        Self { ptr, len, layout }
    }

    fn aligned_len(&self) -> usize {
        self.layout.size()
    }

    fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: ptr is valid for layout.size() >= self.len bytes and is
        // uniquely owned.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        // SAFETY: ptr is valid for layout.size() >= self.len bytes, and &mut
        // self guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), self.len) }
    }
}

impl Drop for PageAlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: ptr was allocated with this layout via alloc_zeroed.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

impl AccessVpState for &'_ mut MshvProcessor<'_> {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        self.partition.caps()
    }

    fn commit(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn registers(&mut self) -> Result<vp::Registers, Self::Error> {
        self.get_register_state()
    }

    fn set_registers(&mut self, value: &vp::Registers) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn activity(&mut self) -> Result<vp::Activity, Self::Error> {
        // The hypervisor can hold a pending interruption that the activity
        // cannot, such as a software interrupt that it is delivering, so the
        // save refuses it rather than drop it.
        let values = self.get_register_values(vp::Activity::default().names())?;
        let mut activity =
            vp::Activity::from_hv_values(values).map_err(ErrorInner::UnsupportedState)?;
        // The NMI pending bit is not part of the register state; it lives
        // in the APIC page.
        activity.nmi_pending = self.get_lapic()?.hv_apic_nmi_pending();
        Ok(activity)
    }

    fn set_activity(&mut self, value: &vp::Activity) -> Result<(), Self::Error> {
        // MSHV holds one pending NMI, in the APIC page, so it cannot restore a
        // count of them. Refuse it before changing any state.
        if value.nmi_pending_count.is_some() {
            return Err(ErrorInner::UnsupportedState("nmi_pending_count").into());
        }
        // MSHV's interrupt state has one bit for both kinds of interrupt
        // shadow, so it cannot restore a kind. Refuse it before changing any
        // state.
        if value.interrupt_shadow_kind.is_some() {
            return Err(ErrorInner::UnsupportedState("interrupt_shadow_kind").into());
        }
        self.set_register_state(value)?;
        // The NMI pending bit is not part of the register state; it must
        // be set via the APIC page.
        let mut lapic = self.get_lapic()?;
        if lapic.hv_apic_nmi_pending() != value.nmi_pending {
            lapic.set_hv_apic_nmi_pending(value.nmi_pending);
            self.set_lapic(&lapic)?;
        }
        Ok(())
    }

    fn xsave(&mut self) -> Result<vp::Xsave, Self::Error> {
        self.partition.isolation.check_vp_state_supported()?;
        let xsave = self.get_state(
            mshv_bindings::MSHV_VP_STATE_XSAVE,
            self.partition.caps().xsave.compact_len as usize,
        )?;
        Ok(vp::Xsave::from_compact(
            xsave.as_bytes(),
            self.partition.caps(),
        ))
    }

    fn set_xsave(&mut self, value: &vp::Xsave) -> Result<(), Self::Error> {
        self.partition.isolation.check_vp_state_supported()?;
        self.set_state(mshv_bindings::MSHV_VP_STATE_XSAVE, value.compact())?;
        Ok(())
    }

    fn apic(&mut self) -> Result<vp::Apic, Self::Error> {
        self.partition.isolation.check_vp_state_supported()?;
        // Get the APIC base register.
        let mut assoc = [HvRegisterAssoc {
            name: HvX64RegisterName::ApicBase.into(),
            pad: [0; 3],
            value: FromZeros::new_zeroed(),
        }];
        self.runner
            .vcpufd
            .get_hvdef_regs(&mut assoc)
            .map_err(ErrorInner::Register)?;
        let apic_base = assoc[0].value.as_u64();

        // Get the LAPIC state page.
        let mut lapic = self.get_lapic()?;
        // Clear the non-architectural NMI pending bit.
        lapic.set_hv_apic_nmi_pending(false);
        Ok(vp::Apic::new(apic_base.into(), lapic, [0; 8]))
    }

    fn set_apic(&mut self, value: &vp::Apic) -> Result<(), Self::Error> {
        self.partition.isolation.check_vp_state_supported()?;
        // Set the APIC base register first to set the APIC mode before
        // updating the APIC register state.
        self.runner
            .vcpufd
            .set_hvdef_regs(&[HvRegisterAssoc::from((
                HvX64RegisterName::ApicBase,
                value.apic_base,
            ))])
            .map_err(ErrorInner::Register)?;

        // Preserve the current NMI pending state across the restore.
        let nmi_pending = self.get_lapic()?.hv_apic_nmi_pending();

        // Set the LAPIC state page, restoring the NMI pending bit.
        let mut lapic = *value.registers();
        lapic.set_hv_apic_nmi_pending(nmi_pending);
        self.set_lapic(&lapic)?;
        if self.partition.isolation.snp().is_none() {
            self.assert_pending_interrupt(&lapic)?;
            self.inner
                .lapic_written
                .store(true, std::sync::atomic::Ordering::Release);
        }

        Ok(())
    }

    fn xcr(&mut self) -> Result<vp::Xcr0, Self::Error> {
        self.get_register_state()
    }

    fn set_xcr(&mut self, value: &vp::Xcr0) -> Result<(), Self::Error> {
        self.set_register_state(value)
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
        self.get_register_state()
    }

    fn set_debug_regs(&mut self, value: &vp::DebugRegisters) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn tsc(&mut self) -> Result<vp::Tsc, Self::Error> {
        self.get_register_state()
    }

    fn set_tsc(&mut self, value: &vp::Tsc) -> Result<(), Self::Error> {
        self.set_register_state(value)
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
        self.get_register_state()
    }

    fn set_cet_ss(&mut self, value: &vp::CetSs) -> Result<(), Self::Error> {
        self.set_register_state(value)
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
        Err(ErrorInner::UnsupportedState("debug_ctl").into())
    }

    fn set_debug_ctl(&mut self, _value: &vp::DebugCtl) -> Result<(), Self::Error> {
        Err(ErrorInner::UnsupportedState("debug_ctl").into())
    }

    fn misc_msrs(&mut self) -> Result<vp::MiscMsrs, Self::Error> {
        Err(ErrorInner::UnsupportedState("misc_msrs").into())
    }

    fn set_misc_msrs(&mut self, _value: &vp::MiscMsrs) -> Result<(), Self::Error> {
        Err(ErrorInner::UnsupportedState("misc_msrs").into())
    }

    fn machine_check(&mut self) -> Result<vp::MachineCheck, Self::Error> {
        Err(ErrorInner::UnsupportedState("machine_check").into())
    }

    fn set_machine_check(&mut self, _value: &vp::MachineCheck) -> Result<(), Self::Error> {
        Err(ErrorInner::UnsupportedState("machine_check").into())
    }

    fn bndcfgs(&mut self) -> Result<vp::Bndcfgs, Self::Error> {
        self.get_register_state()
    }

    fn set_bndcfgs(&mut self, value: &vp::Bndcfgs) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn svm_msrs(&mut self) -> Result<vp::SvmMsrs, Self::Error> {
        Err(ErrorInner::UnsupportedState("svm_msrs").into())
    }

    fn set_svm_msrs(&mut self, _value: &vp::SvmMsrs) -> Result<(), Self::Error> {
        Err(ErrorInner::UnsupportedState("svm_msrs").into())
    }

    fn osvw(&mut self) -> Result<vp::Osvw, Self::Error> {
        Err(ErrorInner::UnsupportedState("osvw").into())
    }

    fn set_osvw(&mut self, _value: &vp::Osvw) -> Result<(), Self::Error> {
        Err(ErrorInner::UnsupportedState("osvw").into())
    }

    fn synic_msrs(&mut self) -> Result<vp::SyntheticMsrs, Self::Error> {
        self.get_register_state()
    }

    fn set_synic_msrs(&mut self, value: &vp::SyntheticMsrs) -> Result<(), Self::Error> {
        self.set_register_state(value)
    }

    fn synic_timers(&mut self) -> Result<vp::SynicTimers, Self::Error> {
        Ok(vp::SynicTimers::from_hv(
            self.get_fixed_state(MSHV_VP_STATE_SYNTHETIC_TIMERS)?,
        ))
    }

    fn set_synic_timers(&mut self, value: &vp::SynicTimers) -> Result<(), Self::Error> {
        self.set_state(MSHV_VP_STATE_SYNTHETIC_TIMERS, value.as_hv().as_bytes())?;
        Ok(())
    }

    fn synic_message_queues(&mut self) -> Result<vp::SynicMessageQueues, Self::Error> {
        Ok(self.inner.message_queues.save())
    }

    fn set_synic_message_queues(
        &mut self,
        value: &vp::SynicMessageQueues,
    ) -> Result<(), Self::Error> {
        self.inner.message_queues.restore(value);
        Ok(())
    }

    fn synic_message_page(&mut self) -> Result<vp::SynicMessagePage, Self::Error> {
        let data = self.get_fixed_state(MSHV_VP_STATE_SIMP)?;
        Ok(vp::SynicMessagePage { data })
    }

    fn set_synic_message_page(&mut self, value: &vp::SynicMessagePage) -> Result<(), Self::Error> {
        self.set_state(MSHV_VP_STATE_SIMP, &value.data)
    }

    fn synic_event_flags_page(&mut self) -> Result<vp::SynicEventFlagsPage, Self::Error> {
        let data = self.get_fixed_state(MSHV_VP_STATE_SIEFP)?;
        Ok(vp::SynicEventFlagsPage { data })
    }

    fn set_synic_event_flags_page(
        &mut self,
        value: &vp::SynicEventFlagsPage,
    ) -> Result<(), Self::Error> {
        self.set_state(MSHV_VP_STATE_SIEFP, &value.data)
    }

    fn nested_state(&mut self) -> Result<vp::NestedState, Self::Error> {
        Err(ErrorInner::NestedStateSaveUnsupported.into())
    }

    fn set_nested_state(&mut self, _value: &vp::NestedState) -> Result<(), Self::Error> {
        Err(ErrorInner::NestedStateRestoreUnsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use super::ErrorInner;
    use super::PageAlignedBuffer;
    use super::highest_pending_edge_vector;
    use crate::MshvIsolationState;
    use crate::x86_64::snp::SnpPartitionState;
    use test_with_tracing::test;
    use virt::vp::ApicRegisters;
    use zerocopy::FromZeros;

    #[test]
    fn test_check_vp_state_supported_rejects_isolated() {
        assert!(MshvIsolationState::None.check_vp_state_supported().is_ok());
        assert!(matches!(
            MshvIsolationState::Snp(SnpPartitionState::new(false)).check_vp_state_supported(),
            Err(Error(ErrorInner::IsolatedVpStateUnsupported))
        ));
    }

    #[test]
    fn test_page_aligned_buffer() {
        let page_size = PageAlignedBuffer::page_size();
        for (len, aligned_len) in [
            (1, page_size),
            (page_size - 1, page_size),
            (page_size, page_size),
            (page_size + 1, 2 * page_size),
            (2 * page_size, 2 * page_size),
            (2 * page_size + 1, 3 * page_size),
        ] {
            let mut buffer = PageAlignedBuffer::new(len);
            assert_eq!(buffer.aligned_len(), aligned_len);
            assert_eq!(buffer.layout.align(), page_size);
            assert!(buffer.as_ptr().addr().is_multiple_of(page_size));
            assert_eq!(buffer.as_bytes().len(), len);
            assert!(buffer.as_bytes().iter().all(|&byte| byte == 0));
            buffer.as_mut_bytes().fill(0xa5);
            assert!(buffer.as_bytes().iter().all(|&byte| byte == 0xa5));
        }
    }

    #[test]
    #[should_panic(expected = "LayoutError")]
    fn test_page_aligned_buffer_size_overflow() {
        let _ = PageAlignedBuffer::new(usize::MAX);
    }

    #[test]
    #[should_panic(expected = "LayoutError")]
    fn test_page_aligned_buffer_padding_overflow() {
        let _ = PageAlignedBuffer::new(isize::MAX as usize);
    }

    fn pending(irr: &[u8], level: &[u8]) -> ApicRegisters {
        let mut lapic = ApicRegisters::new_zeroed();
        for &vector in irr {
            lapic.irr[usize::from(vector / 32)] |= 1 << (vector % 32);
        }
        for &vector in level {
            lapic.tmr[usize::from(vector / 32)] |= 1 << (vector % 32);
        }
        lapic
    }

    #[test]
    fn nothing_pending_asserts_nothing() {
        assert_eq!(highest_pending_edge_vector(&pending(&[], &[])), None);
    }

    #[test]
    fn the_expired_timer_vector_is_asserted() {
        // Linux's LOCAL_TIMER_VECTOR, as queued by the restore clock.
        assert_eq!(
            highest_pending_edge_vector(&pending(&[0xec], &[])),
            Some(0xec)
        );
    }

    #[test]
    fn the_highest_edge_vector_wins() {
        assert_eq!(
            highest_pending_edge_vector(&pending(&[0x30, 0xec, 0x41], &[])),
            Some(0xec)
        );
        assert_eq!(
            highest_pending_edge_vector(&pending(&[0xff, 0x10], &[])),
            Some(0xff)
        );
    }

    #[test]
    fn level_triggered_vectors_are_left_to_their_ioapic() {
        assert_eq!(
            highest_pending_edge_vector(&pending(&[0x41], &[0x41])),
            None
        );
        assert_eq!(
            highest_pending_edge_vector(&pending(&[0x41, 0x30], &[0x41])),
            Some(0x30)
        );
    }

    #[test]
    fn reserved_vectors_and_the_nmi_pending_bit_are_ignored() {
        let mut lapic = pending(&[], &[]);
        lapic.set_hv_apic_nmi_pending(true);
        lapic.irr[0] |= 0xffff;
        assert_eq!(highest_pending_edge_vector(&lapic), None);
    }
}
