// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hypercall exit handling.

use crate::HvfProcessor;
use crate::abi;
use hv1_emulator::pages::OverlayPage;
use hv1_hypercall::Arm64RegisterState;
use hv1_hypercall::GetVpRegisters;
use hv1_hypercall::HvRepResult;
use hv1_hypercall::NotifyLongSpinWait;
use hv1_hypercall::PostMessage;
use hv1_hypercall::SetVpRegisters;
use hv1_hypercall::SignalEvent;
use hv1_hypercall::SyncContext;
use hv1_structs::ProcessorSet;
use hvdef::HvArm64RegisterName;
use hvdef::HvError;
use hvdef::HvRegisterVpAssistPage;
use hvdef::HvSynicSint;
use hvdef::HvSynicStimerConfig;
use hvdef::Vtl;
use hvdef::hypercall::HvRegisterAssoc;
use hvdef::hypercall::HvSyncContextFlags;
use inspect::Inspect;
use std::sync::atomic::Ordering;

pub(crate) struct HvfHypercallHandler<'a, 'b> {
    vp: &'a mut HvfProcessor<'b>,
}

impl<'a, 'b> HvfHypercallHandler<'a, 'b> {
    pub const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [
            hv1_hypercall::HvGetVpRegisters,
            hv1_hypercall::HvSetVpRegisters,
            hv1_hypercall::HvNotifyLongSpinWait,
            hv1_hypercall::HvSyncContext,
            hv1_hypercall::HvPostMessage,
            hv1_hypercall::HvSignalEvent,
        ]
    );

    pub fn new(vp: &'a mut HvfProcessor<'b>) -> Self {
        Self { vp }
    }
}

impl Arm64RegisterState for HvfHypercallHandler<'_, '_> {
    fn pc(&mut self) -> u64 {
        self.vp.vcpu.pc()
    }

    fn set_pc(&mut self, pc: u64) {
        tracing::trace!(pc, "set pc");
        self.vp.vcpu.set_pc(pc)
    }

    fn x(&mut self, n: u8) -> u64 {
        self.vp.vcpu.gp(n)
    }

    fn set_x(&mut self, n: u8, v: u64) {
        tracing::trace!(n, v, "set x");
        self.vp.vcpu.set_gp(n, v)
    }
}

/// The partition privileges and hypervisor features advertised to the guest.
const ADVERTISED_FEATURES: hvdef::HvFeatures = hv1_emulator::SUPPORTED_FEATURES
    .with_privileges(
        hv1_emulator::SUPPORTED_PRIVILEGES
            .with_access_vp_runtime_msr(true)
            // There is no APIC on ARM64, but Windows resets during boot
            // without this privilege.
            .with_access_apic_msrs(true)
            .with_post_messages(true)
            .with_signal_events(true)
            .with_access_vp_registers(true),
    )
    .with_guest_crash_regs_available(true);

fn validate_target(
    partition_id: u64,
    vp_index: u32,
    vtl: Option<Vtl>,
    self_vp: u32,
) -> Result<(), HvError> {
    if partition_id != hvdef::HV_PARTITION_ID_SELF
        || (vp_index != hvdef::HV_VP_INDEX_SELF && vp_index != self_vp)
    {
        return Err(HvError::InvalidParameter);
    }
    if vtl.is_some_and(|vtl| vtl != Vtl::Vtl0) {
        return Err(HvError::AccessDenied);
    }
    Ok(())
}

/// A synthetic register that maps a hypervisor overlay page, such as the VP
/// assist page, into guest memory.
#[derive(Default, Inspect)]
pub(crate) struct OverlayPageRegister {
    #[inspect(hex)]
    value: u64,
    page: OverlayPage,
}

impl OverlayPageRegister {
    pub fn value(&self) -> u64 {
        self.value
    }

    fn enabled(&self) -> bool {
        HvRegisterVpAssistPage::from(self.value).enabled()
    }

    fn write(&mut self, value: u64, guest_memory: &guestmem::GuestMemory) -> Result<(), HvError> {
        let reg = HvRegisterVpAssistPage::from(value);
        let canonical = HvRegisterVpAssistPage::new()
            .with_enabled(reg.enabled())
            .with_gpa_page_number(reg.gpa_page_number());
        if value != u64::from(canonical) {
            return Err(HvError::InvalidParameter);
        }
        self.page.sync(
            reg.enabled(),
            reg.gpa_page_number(),
            &mut HvfNoVtlProtections(guest_memory),
        )?;
        self.value = value;
        Ok(())
    }
}

/// Returns the time the calling VP has run, in 100 ns units.
///
/// This is the CPU time that the VP's thread has used: the time the guest ran
/// and the time spent serving its exits, but not the time the host ran
/// something else on the VP's core. A guest subtracts it from the time that
/// has passed to find the time stolen from it.
fn vp_runtime() -> u64 {
    // SAFETY: no requirements.
    let nanoseconds = unsafe { abi::clock_gettime_nsec_np(abi::CLOCK_THREAD_CPUTIME_ID) };
    nanoseconds / 100
}

/// Writes `contents` to the reference TSC page.
///
/// A VP may be reading the page. It trusts the scale and offset when it reads
/// the same valid sequence before and after them, so write them under the
/// invalid sequence and publish the valid one last.
fn publish_reference_tsc_page(page: &OverlayPage, contents: hvdef::HvReferenceTscPage) {
    let sequence = contents.tsc_sequence.to_le_bytes();
    let unpublished = hvdef::HvReferenceTscPage {
        tsc_sequence: hvdef::HV_REFERENCE_TSC_SEQUENCE_INVALID,
        ..contents
    };
    page.restore_page(zerocopy::transmute_ref!(&unpublished));
    // Storing one byte publishes the sequence atomically.
    assert_eq!(sequence[1..], [0; 3]);
    page[0].store(sequence[0], Ordering::Release);
}

/// Returns whether `reg` is a SynIC or synthetic timer register, which
/// [`hv1_emulator::synic::ProcessorSynic`] implements.
fn is_synic_reg(reg: HvArm64RegisterName) -> bool {
    (HvArm64RegisterName::Sint0..=HvArm64RegisterName::Eom).contains(&reg)
        || (HvArm64RegisterName::Stimer0Config..=HvArm64RegisterName::Stimer3Count).contains(&reg)
}

/// Rejects SINT and synthetic timer configurations whose interrupt vector is
/// not an SGI or PPI: on ARM64 the upper three vector bits are reserved.
fn validate_synic_vector(reg: HvArm64RegisterName, value: u64) -> Result<(), HvError> {
    let vector = match reg {
        r if (HvArm64RegisterName::Sint0..=HvArm64RegisterName::Sint15).contains(&r) => {
            HvSynicSint::from(value).vector()
        }
        HvArm64RegisterName::Stimer0Config
        | HvArm64RegisterName::Stimer1Config
        | HvArm64RegisterName::Stimer2Config
        | HvArm64RegisterName::Stimer3Config => HvSynicStimerConfig::from(value).apic_vector(),
        _ => return Ok(()),
    };
    if vector >= 32 {
        return Err(HvError::InvalidParameter);
    }
    Ok(())
}

/// Returns the index of a `GuestCrashP0..=GuestCrashP4` register.
fn guest_crash_param_index(reg: HvArm64RegisterName) -> Option<usize> {
    (HvArm64RegisterName::GuestCrashP0..=HvArm64RegisterName::GuestCrashP4)
        .contains(&reg)
        .then(|| (reg.0 - HvArm64RegisterName::GuestCrashP0.0) as usize)
}

impl GetVpRegisters for HvfHypercallHandler<'_, '_> {
    fn get_vp_registers(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        vtl: Option<Vtl>,
        registers: &[hvdef::HvRegisterName],
        output: &mut [hvdef::HvRegisterValue],
    ) -> HvRepResult {
        self.vp.exits.get_vp_registers.increment();
        validate_target(
            partition_id,
            vp_index,
            vtl,
            self.vp.inner.vp_info.base.vp_index.index(),
        )
        .map_err(|e| (e, 0))?;

        for (i, (&name, output)) in registers.iter().zip(output).enumerate() {
            *output = match name.into() {
                r if is_synic_reg(r) => self.vp.hv1.read_reg(name).map_err(|e| (e, i))?,
                HvArm64RegisterName::VpRuntime => vp_runtime().into(),
                HvArm64RegisterName::TimeRefCount => {
                    self.vp.exits.get_time_ref_count.increment();
                    self.vp.partition.reference_clock.now().into()
                }
                HvArm64RegisterName::ReferenceTsc => self
                    .vp
                    .partition
                    .hv1
                    .reference_tsc_page
                    .lock()
                    .value()
                    .into(),
                HvArm64RegisterName::VpIndex => self.vp.inner.vp_info.base.vp_index.index().into(),
                HvArm64RegisterName::GuestOsId => self
                    .vp
                    .partition
                    .hv1
                    .guest_os_id
                    .load(Ordering::Relaxed)
                    .into(),
                HvArm64RegisterName::VpAssistPage => self.vp.vp_assist_page.value().into(),
                HvArm64RegisterName::PartitionInfoPage => self
                    .vp
                    .partition
                    .hv1
                    .partition_info_page
                    .lock()
                    .value()
                    .into(),
                HvArm64RegisterName::SyncContext => self.vp.sync_context.into(),
                HvArm64RegisterName::SyntheticException => {
                    self.vp.synthetic_exception_vector.into()
                }
                HvArm64RegisterName::InterfaceVersion => u32::from_le_bytes(*b"Hv#1").into(),
                HvArm64RegisterName::HypervisorVersion => 0u128.into(),
                HvArm64RegisterName::PrivilegesAndFeaturesInfo => {
                    u128::from(ADVERTISED_FEATURES).into()
                }
                HvArm64RegisterName::FeaturesInfo => u128::from(
                    hvdef::HvEnlightenmentInformation::new()
                        .with_deprecate_auto_eoi(true)
                        .with_use_relaxed_timing(true)
                        .with_long_spin_wait_count(LONG_SPIN_WAIT_COUNT),
                )
                .into(),
                HvArm64RegisterName::ImplementationLimitsInfo
                | HvArm64RegisterName::HardwareFeaturesInfo
                | HvArm64RegisterName::CpuManagementFeaturesInfo
                | HvArm64RegisterName::PasidFeaturesInfo
                | HvArm64RegisterName::SkipLevelFeaturesInfo
                | HvArm64RegisterName::NestedVirtFeaturesInfo
                | HvArm64RegisterName::IptFeaturesInfo
                | HvArm64RegisterName::IsolationConfiguration => 0u128.into(),
                HvArm64RegisterName::GuestCrashCtl => {
                    u64::from(hvdef::GuestCrashCtl::new().with_crash_notify(true)).into()
                }
                r if let Some(idx) = guest_crash_param_index(r) => {
                    self.vp.partition.hv1.guest_crash_p[idx]
                        .load(Ordering::Relaxed)
                        .into()
                }
                register => {
                    tracelimit::warn_ratelimited!(?register, "unsupported register get");
                    return Err((HvError::InvalidParameter, i));
                }
            };
        }
        Ok(())
    }
}

impl SetVpRegisters for HvfHypercallHandler<'_, '_> {
    fn set_vp_registers(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        vtl: Option<Vtl>,
        registers: &[HvRegisterAssoc],
    ) -> HvRepResult {
        self.vp.exits.set_vp_registers.increment();
        validate_target(
            partition_id,
            vp_index,
            vtl,
            self.vp.inner.vp_info.base.vp_index.index(),
        )
        .map_err(|e| (e, 0))?;

        for (i, &HvRegisterAssoc { name, value, .. }) in registers.iter().enumerate() {
            match name.into() {
                r if is_synic_reg(r) => {
                    validate_synic_vector(r, value.as_u64()).map_err(|e| (e, i))?;
                    self.vp
                        .hv1
                        .write_reg(
                            name,
                            value,
                            &mut HvfNoVtlProtections(&self.vp.partition.guest_memory),
                        )
                        .map_err(|e| (e, i))?;
                }
                HvArm64RegisterName::GuestOsId => self
                    .vp
                    .partition
                    .hv1
                    .guest_os_id
                    .store(value.as_u64(), Ordering::Relaxed),
                HvArm64RegisterName::VpAssistPage => self
                    .vp
                    .vp_assist_page
                    .write(value.as_u64(), &self.vp.partition.guest_memory)
                    .map_err(|e| (e, i))?,
                HvArm64RegisterName::PartitionInfoPage => self
                    .vp
                    .partition
                    .hv1
                    .partition_info_page
                    .lock()
                    .write(value.as_u64(), &self.vp.partition.guest_memory)
                    .map_err(|e| (e, i))?,
                HvArm64RegisterName::ReferenceTsc => {
                    let mut reg = self.vp.partition.hv1.reference_tsc_page.lock();
                    reg.write(value.as_u64(), &self.vp.partition.guest_memory)
                        .map_err(|e| (e, i))?;
                    if reg.enabled() {
                        publish_reference_tsc_page(
                            &reg.page,
                            self.vp.partition.reference_clock.tsc_page(),
                        );
                    }
                }
                HvArm64RegisterName::SyncContext => {
                    self.vp.sync_context = value.as_u64();
                }
                HvArm64RegisterName::SyntheticException => {
                    self.vp.synthetic_exception_vector = value.as_u64();
                }
                r if let Some(idx) = guest_crash_param_index(r) => {
                    self.vp.partition.hv1.guest_crash_p[idx]
                        .store(value.as_u64(), Ordering::Relaxed);
                }
                HvArm64RegisterName::GuestCrashCtl
                    if hvdef::GuestCrashCtl::from(value.as_u64()).crash_notify() =>
                {
                    let [p0, p1, p2, p3, p4] = self
                        .vp
                        .partition
                        .hv1
                        .guest_crash_p
                        .each_ref()
                        .map(|p| p.load(Ordering::Relaxed));
                    // Rate-limited: the guest can write this register as
                    // often as it likes.
                    tracelimit::error_ratelimited!(
                        p0 = format_args!("{p0:#x}"),
                        p1 = format_args!("{p1:#x}"),
                        p2 = format_args!("{p2:#x}"),
                        p3 = format_args!("{p3:#x}"),
                        p4 = format_args!("{p4:#x}"),
                        ctl = format_args!("{:#x}", value.as_u64()),
                        "guest reported crash"
                    );
                }
                HvArm64RegisterName::GuestCrashCtl => {}
                register => {
                    tracelimit::warn_ratelimited!(?register, "unsupported register set");
                    return Err((HvError::InvalidParameter, i));
                }
            }
        }
        Ok(())
    }
}

struct HvfNoVtlProtections<'a>(&'a guestmem::GuestMemory);
impl<'a> hv1_emulator::VtlProtectAccess for HvfNoVtlProtections<'a> {
    fn check_modify_and_lock_overlay_page(
        &mut self,
        gpn: u64,
        _check_perms: hvdef::HvMapGpaFlags,
        _new_perms: Option<hvdef::HvMapGpaFlags>,
    ) -> Result<guestmem::UserLockedPages, HvError> {
        // Overlay pages are written through the returned locked pages, so lock
        // them for write.
        self.0
            .lock_user_gpns(guestmem::AccessType::Write, &[gpn])
            .map_err(|_| HvError::OperationDenied)
    }

    fn unlock_overlay_page(&mut self, _gpn: u64) -> Result<(), HvError> {
        Ok(())
    }
}

const LONG_SPIN_WAIT_COUNT: u32 = 0x800;

impl NotifyLongSpinWait for HvfHypercallHandler<'_, '_> {
    fn notify_long_spin_wait(&mut self, spinwait_count: u64) -> hvdef::HvResult<()> {
        self.vp.exits.long_spin_wait.increment();
        if spinwait_count <= u64::from(LONG_SPIN_WAIT_COUNT) * 2 {
            std::thread::yield_now();
        } else {
            self.vp.back_off_contended_spin();
        }
        Ok(())
    }
}

/// Returns the VPs other than `self_vp` that an `HvSyncContext` call targets.
fn sync_context_targets(
    self_vp: usize,
    vp_count: usize,
    processor_set: ProcessorSet<'_>,
    flags: HvSyncContextFlags,
) -> Result<Vec<usize>, HvError> {
    let mut targets: Vec<usize> = if flags.all_processors() {
        (0..vp_count).collect()
    } else {
        processor_set.into_iter().map(|vp| vp as usize).collect()
    };
    if targets.iter().any(|&vp| vp >= vp_count) {
        return Err(HvError::InvalidParameter);
    }
    targets.retain(|&vp| vp != self_vp);
    Ok(targets)
}

impl SyncContext for HvfHypercallHandler<'_, '_> {
    fn sync_context(
        &mut self,
        processor_set: ProcessorSet<'_>,
        flags: HvSyncContextFlags,
    ) -> hvdef::HvResult<()> {
        self.vp.exits.sync_context.increment();
        let self_vp = self.vp.inner.vp_info.base.vp_index.index() as usize;
        let vps = &self.vp.partition.vps;

        // A VP that is not running guest code synchronizes its context when it
        // next enters the guest. Force the running ones out, and wait for each
        // to return from `hv_vcpu_run`.
        let running: Vec<_> = sync_context_targets(self_vp, vps.len(), processor_set, flags)?
            .into_iter()
            .filter_map(|vp| vps[vp].force_exit().map(|exits| (&vps[vp], exits)))
            .collect();
        for (vp, exits) in running {
            vp.wait_for_exit(exits);
        }
        Ok(())
    }
}

impl PostMessage for HvfHypercallHandler<'_, '_> {
    fn post_message(&mut self, connection_id: u32, message: &[u8]) -> hvdef::HvResult<()> {
        self.vp.exits.post_message.increment();
        self.vp
            .partition
            .synic_ports
            .handle_post_message(Vtl::Vtl0, connection_id, false, message)
    }
}

impl SignalEvent for HvfHypercallHandler<'_, '_> {
    fn signal_event(&mut self, connection_id: u32, flag: u16) -> hvdef::HvResult<()> {
        self.vp.exits.signal_event.increment();
        self.vp
            .partition
            .synic_ports
            .handle_signal_event(Vtl::Vtl0, connection_id, flag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::GuestMemory;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    #[test]
    fn validate_target_accepts_self_and_rejects_foreign_vp_or_higher_vtl() {
        assert_eq!(
            validate_target(
                hvdef::HV_PARTITION_ID_SELF,
                hvdef::HV_VP_INDEX_SELF,
                None,
                2
            ),
            Ok(())
        );
        assert_eq!(
            validate_target(hvdef::HV_PARTITION_ID_SELF, 2, Some(Vtl::Vtl0), 2),
            Ok(())
        );
        assert_eq!(
            validate_target(hvdef::HV_PARTITION_ID_SELF, 3, None, 2),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            validate_target(1, hvdef::HV_VP_INDEX_SELF, None, 0),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            validate_target(
                hvdef::HV_PARTITION_ID_SELF,
                hvdef::HV_VP_INDEX_SELF,
                Some(Vtl::Vtl2),
                0
            ),
            Err(HvError::AccessDenied)
        );
    }

    #[test]
    fn overlay_page_register_checks_reserved_bits_and_keeps_mapped_contents() {
        let gm = GuestMemory::allocate(0x2000);
        gm.write_at(0x1000, &[0xaa; 64]).unwrap();
        let mut reg = OverlayPageRegister::default();

        // Reserved bits 1..=11 must be rejected.
        assert_eq!(reg.write(0x1003, &gm), Err(HvError::InvalidParameter));

        // Unmapped GPA must be rejected when enabled.
        assert!(reg.write(0x5001, &gm).is_err());

        // Disabled value does not touch guest memory even if GPN is unmapped.
        assert_eq!(reg.write(0x5000, &gm), Ok(()));
        assert_eq!(reg.value(), 0x5000);

        // Enabling the overlay maps a zeroed page.
        assert_eq!(reg.write(0x1001, &gm), Ok(()));
        assert_eq!(reg.value(), 0x1001);
        let mut buf = [0xffu8; 64];
        gm.read_at(0x1000, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 64]);

        // Rewriting the same value keeps the overlay contents.
        gm.write_at(0x1000, &[0x55; 64]).unwrap();
        assert_eq!(reg.write(0x1001, &gm), Ok(()));
        gm.read_at(0x1000, &mut buf).unwrap();
        assert_eq!(buf, [0x55u8; 64]);
    }

    #[test]
    fn vp_runtime_counts_the_threads_cpu_time() {
        let start = vp_runtime();
        let wall = std::time::Instant::now();
        // Use CPU for about 20 ms of this thread's time.
        while vp_runtime() - start < 200_000 {
            std::hint::spin_loop();
        }
        let ran = vp_runtime() - start;
        let passed = wall.elapsed().as_nanos() as u64 / 100;
        // The thread cannot have run for longer than the time that passed.
        assert!(ran <= passed + 10_000, "ran {ran}, passed {passed}");

        // Sleeping takes time but uses almost no CPU.
        let start = vp_runtime();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(vp_runtime() - start < 250_000);
    }

    #[test]
    fn reference_tsc_page_is_published_whole() {
        let contents = || hvdef::HvReferenceTscPage {
            tsc_sequence: 1,
            tsc_scale: 0x6aaa_aaaa_aaaa_aaaa,
            tsc_offset: -12345,
            ..FromZeros::new_zeroed()
        };
        let page = OverlayPage::default();
        publish_reference_tsc_page(&page, contents());
        let published: Vec<u8> = page.iter().map(|b| b.load(Ordering::Relaxed)).collect();
        assert_eq!(published, contents().as_bytes());
    }

    #[test]
    fn advertised_features_include_what_windows_requires() {
        let privileges = ADVERTISED_FEATURES.privileges();
        assert!(privileges.access_apic_msrs());
        assert!(privileges.access_synic_msrs());
        assert!(privileges.access_synthetic_timer_msrs());
        assert!(privileges.access_partition_reference_tsc());
        assert!(privileges.access_partition_reference_counter());
        assert!(ADVERTISED_FEATURES.direct_synthetic_timers());
        assert!(ADVERTISED_FEATURES.guest_crash_regs_available());
    }

    #[test]
    fn synic_vectors_must_be_sgis_or_ppis() {
        let sint = |vector| u64::from(HvSynicSint::new().with_vector(vector));
        let stimer = |vector| {
            u64::from(
                HvSynicStimerConfig::new()
                    .with_enabled(true)
                    .with_direct_mode(true)
                    .with_apic_vector(vector),
            )
        };
        assert_eq!(
            validate_synic_vector(HvArm64RegisterName::Sint2, sint(31)),
            Ok(())
        );
        assert_eq!(
            validate_synic_vector(HvArm64RegisterName::Sint15, sint(32)),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            validate_synic_vector(HvArm64RegisterName::Stimer0Config, stimer(16)),
            Ok(())
        );
        assert_eq!(
            validate_synic_vector(HvArm64RegisterName::Stimer3Config, stimer(0x40)),
            Err(HvError::InvalidParameter)
        );
        // Counts and other SynIC registers carry no vector.
        assert_eq!(
            validate_synic_vector(HvArm64RegisterName::Stimer1Count, !0),
            Ok(())
        );
        assert_eq!(validate_synic_vector(HvArm64RegisterName::Sipp, !0), Ok(()));
    }

    #[test]
    fn sync_context_target_selection_excludes_self_and_validates_bounds() {
        let masks = [0u64];
        let set = ProcessorSet::from_processor_masks(1, &masks).unwrap();
        let all = HvSyncContextFlags::new().with_all_processors(true);
        assert_eq!(sync_context_targets(1, 4, set, all), Ok(vec![0, 2, 3]));

        let masks = [0b1011u64];
        let set = ProcessorSet::from_processor_masks(1, &masks).unwrap();
        assert_eq!(
            sync_context_targets(1, 4, set, HvSyncContextFlags::new()),
            Ok(vec![0, 3])
        );

        // An out-of-range VP fails the call, whatever else it targets.
        let masks = [0b1_0001u64];
        let set = ProcessorSet::from_processor_masks(1, &masks).unwrap();
        assert_eq!(
            sync_context_targets(1, 4, set, HvSyncContextFlags::new()),
            Err(HvError::InvalidParameter)
        );
    }
}
