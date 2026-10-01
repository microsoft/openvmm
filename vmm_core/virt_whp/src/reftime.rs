// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI on WHP, whose guest keeps time on the reference TSC page.
//!
//! Active only for partitions built with
//! [`TimeAbiConfig::ReferenceTime`](virt::time_abi::TimeAbiConfig::ReferenceTime),
//! which have the Hyper-V guest interface and a CPU profile:
//! [`crate::cpu_profile`] programs the processor features and the CPUID, the
//! profile's identity leaves ([`virt::time_abi::reftime`]) included, and the
//! hypervisor serves the Hyper-V interface:
//!
//! - **Partition.** The Hyper-V guest interface with the hypervisor's own
//!   enlightenments, the offloaded APIC, no isolation, no VTL2, and no nested
//!   virtualization.
//! - **Synthetic processor features.** Exactly those of the profile's
//!   privileges ([`synthetic_features`]), so the hypervisor maintains the
//!   reference TSC page and serves the synthetic MSRs that the privileges
//!   grant, and implements no other synthetic MSR, the reference counter
//!   included.
//! - **Identity.** With synthetic processor features, WHP answers the
//!   hypervisor range with Hyper-V leaves of its own, so every leaf of the
//!   range that the effective CPUID lists exits, the explicit zero leaves
//!   included, and OpenVMM answers it from the effective CPUID.
//! - **MSRs.** `UnhandledMsrs` exits deliver every access to an MSR that WHP
//!   does not implement for the partition. The MSRs that the time ABI hides,
//!   and every MSR from `0x40000000` to `0x400001ff` that reaches OpenVMM so,
//!   raise #GP ([`serve_msr`]), and OpenVMM serves the MSRs that the CPU
//!   profile pins ([`crate::cpu_profile::serve_msr`]).
//! - **TSC writes.** `TscMsrWrite` exits deliver guest writes of `IA32_TSC`,
//!   which raise #GP ([`serve_msr`]): the hypervisor would apply the write
//!   and invalidate the page for good. The hypervisor keeps serving reads.
//! - **Capture and restore.** The partition unit's freeze of partition time
//!   stops reference time, the TSCs, and the LAPIC timers at once, so it is
//!   the capture anchor: the backend dates each freeze that the partition
//!   unit makes. A restore sets the saved state while time stays frozen,
//!   including the page's sequence number, register `0x501A`, which it
//!   writes before reference time, so that the hypervisor's next update of
//!   the page moves the sequence number past the saved one, and the thaw
//!   restarts them all from the anchor.
//!
//! A guest probe verified the hypervisor's side of these semantics, with the
//! same synthetic processor features, on Windows 11 with a Core i9-12900H:
//! its reads of the reference counter raised #GP, and the page stayed valid
//! while it ran and across partition time freezes.

use crate::Hv1State;
use crate::WhpPartitionInner;
use crate::WhpProcessor;
use crate::WhpResultExt;
use crate::cpu_profile::NativeCpuid;
use crate::cpu_profile::VpCpuid;
use crate::cpu_profile::check_feature_banks;
use hvdef::Vtl;
use virt::CpuidLeafSet;
use virt::IsolationType;
use virt::VpIndex;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::reftime;
use virt::time_abi::reftime::IDENTITY_MSR_RANGE;
use virt::time_abi::reftime::ReferenceTimeAnchor;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::time_abi::reftime::ReferenceTimeBasis;
use virt::time_abi::reftime::ReferenceTimeReading;
use virt::time_abi::reftime::ReferenceTimeResumed;
use virt::time_abi::reftime::ResumeFrom;
use virt::time_abi::reftime::set_error;
use whp::abi::WHV_EXTENDED_VM_EXITS;
use whp::abi::WHV_SYNTHETIC_PROCESSOR_FEATURES;
use whp::abi::WHV_X64_MSR_EXIT_BITMAP;

/// `IA32_TSC_ADJUST`, which the time ABI hides.
const MSR_IA32_TSC_ADJUST: u32 = 0x3b;

/// `IA32_TSC_DEADLINE`, which the time ABI hides.
const MSR_IA32_TSC_DEADLINE: u32 = x86defs::X86X_MSR_TSC_DEADLINE;

/// The legacy P6 L2-cache MSRs that the backend stubs for Windows booting
/// from the PCAT BIOS (`MYSTERY_MSRS` in `vp.rs`). No CPU profile pins them
/// and a microVM never probes them, so they raise #GP on a time ABI
/// partition, as on MSHV.
const LEGACY_L2_CACHE_MSRS: [u32; 9] = [0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e];

/// Leaves of the hypervisor range that preflight reads as VP 0 sees them, to
/// check that the explicit zero leaves took effect there: the first leaf past
/// the identity, the Hyper-V virtualization stack interface leaf (where
/// `"VS#1"` would appear), the last identity leaf, and three hypervisor
/// signature bases. They stand for the rest of the explicit zero leaves, which
/// exit to OpenVMM the same way, and the guest's boot check reads them all.
pub(crate) const PREFLIGHT_SENTINEL_LEAVES: [u32; 6] = [
    0x4000_0006,
    0x4000_0081,
    0x4000_00ff,
    0x4000_0100,
    0x4000_0200,
    0x4000_ff00,
];

/// Programs a new WHP partition to deliver the MSR exits of `msr_exits` to
/// OpenVMM, among them the unhandled-MSR exits, which deliver every access to
/// an MSR that WHP does not implement for the partition: the MSR exits and
/// their bitmap. Fails with `error` if WHP lacks one of them.
pub(crate) fn configure_msr_exits(
    whp_config: &mut whp::PartitionConfig,
    extended_exits: &mut WHV_EXTENDED_VM_EXITS,
    msr_exits: WHV_X64_MSR_EXIT_BITMAP,
    error: fn(String) -> TimeAbiError,
) -> Result<(), TimeAbiError> {
    let available_exits = whp::capabilities::extended_vm_exits()
        .map_err(|err| error(format!("cannot query the extended VM exits: {err}")))?;
    let exits = WHV_EXTENDED_VM_EXITS::X64MsrExit;
    if available_exits.0 & exits.0 != exits.0 {
        return Err(error(format!(
            "WHP lacks MSR exits (extended VM exits {:#x})",
            available_exits.0
        )));
    }
    *extended_exits |= exits;

    let available_msr_exits = whp::capabilities::x64_msr_exit_bitmap()
        .map_err(|err| error(format!("cannot query the MSR exits: {err}")))?;
    if !available_msr_exits.is_set(msr_exits) {
        return Err(error(format!(
            "WHP lacks the MSR exits {:#x} (MSR exit bitmap {:#x})",
            msr_exits.0 & !available_msr_exits.0,
            available_msr_exits.0
        )));
    }
    whp_config
        .set_property(whp::PartitionProperty::X64MsrExitBitmap(msr_exits))
        .map_err(|err| {
            error(format!(
                "cannot enable the MSR exits {:#x}: {err}",
                msr_exits.0
            ))
        })?;
    Ok(())
}

/// An access to an MSR that exited to OpenVMM.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum MsrAccess {
    Read,
    Write(u64),
}

impl MsrAccess {
    /// Returns the access of an MSR exit.
    pub(crate) fn of(info: &whp::abi::WHV_X64_MSR_ACCESS_CONTEXT) -> Self {
        if info.AccessInfo.IsWrite() {
            Self::Write((info.Rax & 0xffff_ffff) | (info.Rdx << 32))
        } else {
            Self::Read
        }
    }
}

/// How an MSR access that OpenVMM serves completes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum MsrOutcome {
    /// The read returns this value.
    Read(u64),
    /// The write takes effect.
    Written,
    /// The access raises #GP.
    Fault,
}

/// Serves an access to an MSR that the time ABI hides, which
/// raises #GP: `IA32_TSC_ADJUST`, `IA32_TSC_DEADLINE`, and the legacy L2-cache
/// MSRs. Returns `None` for every other MSR.
pub(crate) fn serve_hidden_msr(vp: VpIndex, msr: u32, access: MsrAccess) -> Option<MsrOutcome> {
    if matches!(msr, MSR_IA32_TSC_ADJUST | MSR_IA32_TSC_DEADLINE) {
        tracelimit::info_ratelimited!(
            vp = vp.index(),
            msr,
            ?access,
            "time ABI: hidden timer MSR access raises #GP"
        );
        return Some(MsrOutcome::Fault);
    }
    LEGACY_L2_CACHE_MSRS
        .contains(&msr)
        .then_some(MsrOutcome::Fault)
}

/// Returns a failure to build or check a reference-time partition
/// (`E_REFTIME_UNSUPPORTED`).
pub(crate) fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Returns a failure of the partition's identity (`E_REFTIME_IDENTITY`).
fn identity_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeIdentity, message)
}

/// Fails with `E_REFTIME_UNSUPPORTED` unless WHP can build a time ABI
/// partition: one that is not isolated and has the Hyper-V guest interface,
/// without VTL2, served by the hypervisor's own enlightenments, which need
/// the offloaded APIC, and without nested virtualization, whose
/// enlightenments the profile does not grant.
pub(crate) fn validate_partition(
    isolation: IsolationType,
    hv_config: Option<&virt::HvConfig>,
    nested_virt: bool,
    user_mode_apic: bool,
    offload_enlightenments: bool,
) -> Result<(), TimeAbiError> {
    if isolation != IsolationType::None {
        return Err(unsupported(format!(
            "the time ABI does not support {isolation:?} isolation"
        )));
    }
    let Some(hv_config) = hv_config else {
        return Err(unsupported(
            "the time ABI requires the Hyper-V guest interface",
        ));
    };
    if hv_config.vtl2.is_some() {
        return Err(unsupported("the time ABI does not support VTL2"));
    }
    if nested_virt {
        return Err(unsupported(
            "the time ABI does not support nested virtualization",
        ));
    }
    if user_mode_apic || !offload_enlightenments {
        return Err(unsupported(
            "the time ABI requires the hypervisor's enlightenments and the \
             offloaded APIC",
        ));
    }
    Ok(())
}

/// The MSR exits of a time ABI partition: every access to an MSR that
/// WHP does not implement for it, which delivers the MSRs that [`serve_msr`]
/// faults and those that the CPU profile pins
/// ([`crate::cpu_profile::serve_msr`]), and guest writes of `IA32_TSC`, which
/// [`serve_msr`] faults.
const MSR_EXITS: WHV_X64_MSR_EXIT_BITMAP = WHV_X64_MSR_EXIT_BITMAP(
    WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs.0 | WHV_X64_MSR_EXIT_BITMAP::TscMsrWrite.0,
);

/// Programs a new WHP partition for the time ABI: the MSR exits
/// and their bitmap, [`MSR_EXITS`]. The partition must have passed
/// [`validate_partition`].
pub(crate) fn configure(
    whp_config: &mut whp::PartitionConfig,
    extended_exits: &mut WHV_EXTENDED_VM_EXITS,
) -> Result<(), TimeAbiError> {
    configure_msr_exits(whp_config, extended_exits, MSR_EXITS, unsupported)
}

/// Returns the synthetic processor features of a time ABI partition: those
/// of the profile's privileges, `0xb83`. Fails with
/// `E_REFTIME_UNSUPPORTED` unless WHP offers each of them (`supported`).
pub(crate) fn synthetic_features(
    supported: whp::SyntheticProcessorFeatures,
) -> Result<whp::SyntheticProcessorFeatures, TimeAbiError> {
    let features = reftime::synthetic_features(reftime::PRIVILEGES).map(u64::from)?;
    let missing = features & !supported.bank0.0;
    if missing != 0 {
        return Err(unsupported(format!(
            "WHP does not offer the synthetic processor features {missing:#x}"
        )));
    }
    let mut synthetic = whp::SyntheticProcessorFeatures::default();
    synthetic.bank0 = WHV_SYNTHETIC_PROCESSOR_FEATURES(features);
    Ok(synthetic)
}

/// Serves an MSR access that exited to OpenVMM on a reference-time partition:
/// the MSRs that the time ABI hides, every MSR of `0x40000000` to
/// `0x400001ff`, which WHP delivers only when the profile does not grant it,
/// and guest writes of `IA32_TSC` raise #GP. Returns `None` for every other
/// MSR, which the CPU profile ([`crate::cpu_profile::serve_msr`]) or the
/// backend handles.
pub(crate) fn serve_msr(vp: VpIndex, msr: u32, access: MsrAccess) -> Option<MsrOutcome> {
    if msr == x86defs::X86X_MSR_TSC && matches!(access, MsrAccess::Write(_)) {
        tracelimit::info_ratelimited!(
            vp = vp.index(),
            ?access,
            "reference time: guest TSC write raises #GP"
        );
        return Some(MsrOutcome::Fault);
    }
    serve_hidden_msr(vp, msr, access).or_else(|| {
        IDENTITY_MSR_RANGE.contains(&msr).then(|| {
            tracelimit::info_ratelimited!(
                vp = vp.index(),
                msr,
                ?access,
                "reference time: ungranted synthetic MSR access raises #GP"
            );
            MsrOutcome::Fault
        })
    })
}

/// Checks VP 0's results at [`PREFLIGHT_SENTINEL_LEAVES`], read with
/// `vp0`: past the identity leaves, the hypervisor range reads zero. Fails
/// with `E_REFTIME_IDENTITY`.
fn check_sentinels<E: std::fmt::Display>(
    mut vp0: impl FnMut(u32) -> Result<[u32; 4], E>,
) -> Result<(), TimeAbiError> {
    for function in PREFLIGHT_SENTINEL_LEAVES {
        let result = vp0(function).map_err(|err| {
            identity_error(format!("cannot read CPUID {function:#x} of VP 0: {err}"))
        })?;
        if result != [0; 4] {
            return Err(identity_error(format!(
                "VP 0 reads CPUID {function:#x} as {result:#x?}, expected zero"
            )));
        }
    }
    Ok(())
}

impl ReferenceTimeBackend for WhpPartitionInner {
    /// Verifies that the hypervisor serves the partition's Hyper-V interface,
    /// that the partition models Hyper-V with its reference TSC page, that its
    /// CPUID and MSR exits are in place, and that VP 0 reads the identity
    /// leaves exactly and zero at the sentinel leaves past them. The
    /// hypervisor maintains the page itself, so its reference time needs no
    /// check.
    fn preflight(&self) -> Result<(), TimeAbiError> {
        let profile = self.cpu_profile_state()?;
        if !matches!(self.hvstate, Hv1State::Offloaded) {
            return Err(unsupported(
                "the hypervisor does not serve the partition's Hyper-V interface",
            ));
        }
        if !self.caps.hv1 || !self.caps.hv1_reference_tsc_page {
            return Err(identity_error(
                "the partition's capabilities lack the Hyper-V reference TSC page",
            ));
        }
        let exits = self
            .vtl0
            .whp
            .extended_vm_exits()
            .map_err(|err| unsupported(format!("cannot read the extended VM exits: {err}")))?;
        let required = WHV_EXTENDED_VM_EXITS::X64CpuidExit | WHV_EXTENDED_VM_EXITS::X64MsrExit;
        let msr_exits = self
            .vtl0
            .whp
            .x64_msr_exit_bitmap()
            .map_err(|err| unsupported(format!("cannot read the MSR exit bitmap: {err}")))?;
        if exits.0 & required.0 != required.0 || !msr_exits.is_set(MSR_EXITS) {
            return Err(unsupported(format!(
                "the partition lacks CPUID, MSR, unhandled-MSR, or TSC-write exits (extended VM \
                 exits {:#x}, MSR exits {:#x})",
                exits.0, msr_exits.0
            )));
        }
        let mut native = NativeCpuid::new(&self.vtl0.whp);
        check_feature_banks(|function, index| native.get(function, index))?;
        let effective = CpuidLeafSet::new(self.effective_record(profile, &mut native)?);
        reftime::check_identity(
            &mut |function, index| effective.result(function, index, &[0; 4]),
            self.vps.len() as u32,
        )?;
        let vp0 = VpCpuid {
            cpuid: &self.cpuid,
            exits: profile.exit_list(),
            topology: &self.cpuid_topology,
            apic_id: self.vps.first().map_or(0, |vp| vp.vp_info.apic_id),
        };
        check_sentinels(|function| vp0.result(function, 0, || native.get(function, 0)))
    }

    /// The anchor is the partition unit's freeze of partition time, which
    /// holds `R_c` and every TSC.
    fn capture_anchor(&self) -> Result<ReferenceTimeAnchor, TimeAbiError> {
        let bracket = self.freeze_date.get()?;
        let reference_time = self.partition_reference_time()?;
        let tsc = self.vp0_tsc()?;
        let (host, pairing_ns) = bracket.midpoint();
        Ok(ReferenceTimeAnchor {
            reading: ReferenceTimeReading {
                reference_time,
                host,
                pairing_ns: pairing_ns + reftime::REFERENCE_TIME_UNIT_NS,
            },
            tsc,
            tsc_hz: self.reference_tsc_hz()?,
        })
    }

    /// Thaws partition time, whose restore or freeze holds `R_c` and every
    /// TSC as of the capture anchor.
    fn resume_time(&self, from: &ResumeFrom) -> Result<ReferenceTimeResumed, TimeAbiError> {
        if from.tsc_rate_offset_ppm != 0 {
            return Err(TimeAbiError::new(
                TimeAbiCode::TestHook,
                "WHP cannot run the guest TSC at another rate than the hypervisor's",
            ));
        }
        let frozen = self.partition_reference_time()?;
        if frozen != from.reference_time {
            return Err(set_error(format!(
                "frozen reference time is {frozen}, not the capture anchor's {}",
                from.reference_time
            )));
        }
        self.freeze_date.thawed();
        let bracket = self.vtl0.thaw_time_dated()?;
        let tsc = self.vp0_tsc()?;
        if from.invalidate_page {
            self.invalidate_page(tsc)?;
        }
        let (host, pairing_ns) = bracket.midpoint();
        Ok(ReferenceTimeResumed {
            host,
            pairing_ns,
            tsc,
            tsc_hz: self.reference_tsc_hz()?,
        })
    }

    fn read_reference_time(&self) -> Result<ReferenceTimeReading, TimeAbiError> {
        reftime::tightest_reading(|| self.partition_reference_time())
    }

    fn reference_basis(&self) -> Result<ReferenceTimeBasis, TimeAbiError> {
        Ok(ReferenceTimeBasis::Hypervisor {
            tsc_hz: self.reference_tsc_hz()?,
        })
    }

    fn freezes_time(&self) -> bool {
        true
    }
}

impl WhpPartitionInner {
    /// The `invalidate-reference-page` test hook: writes VP 0's TSC, `tsc`,
    /// moved by [`reftime::INVALIDATE_TSC_STEP`], while partition time runs,
    /// which makes the hypervisor invalidate the guest's reference TSC page
    /// for good. The guest must have enabled the page (`E_TEST_HOOK`).
    fn invalidate_page(&self, tsc: u64) -> Result<(), TimeAbiError> {
        let page: virt::x86::vm::ReferenceTscPage =
            self.bsp().get_register_state(Vtl::Vtl0).map_err(|err| {
                reftime::invalidate_error(format!("cannot read the page's register: {err}"))
            })?;
        if !hvdef::HvRegisterReferenceTsc::from(page.tsc_reference_page).enable() {
            return Err(reftime::invalidate_error(
                "the guest has not enabled its reference TSC page",
            ));
        }
        let value = tsc.wrapping_add(reftime::INVALIDATE_TSC_STEP);
        self.vtl0
            .whp
            .vp(VpIndex::BSP.index())
            .set_register(whp::Register64::Tsc, value)
            .map_err(|err| {
                reftime::invalidate_error(format!("cannot write the TSC of VP 0: {err}"))
            })?;
        tracing::warn!(
            tsc = value,
            "time ABI test hook: VP 0's TSC was written while partition time runs, which \
             invalidates the reference TSC page"
        );
        Ok(())
    }

    /// Reads VTL0's partition reference time (`E_REFTIME_SET`).
    fn partition_reference_time(&self) -> Result<u64, TimeAbiError> {
        self.vtl0
            .whp
            .reference_time()
            .map_err(|err| set_error(format!("cannot read the partition's reference time: {err}")))
    }

    /// Reads VP 0's TSC (`E_REFTIME_SET`).
    fn vp0_tsc(&self) -> Result<u64, TimeAbiError> {
        self.vtl0
            .whp
            .vp(VpIndex::BSP.index())
            .get_register(whp::Register64::Tsc)
            .map_err(|err| set_error(format!("cannot read the TSC of VP 0: {err}")))
    }

    /// Returns the guest TSC rate, the hypervisor's (`E_REFTIME_SET`).
    fn reference_tsc_hz(&self) -> Result<u64, TimeAbiError> {
        self.caps
            .clock_frequencies
            .map(|rates| rates.tsc_hz)
            .ok_or_else(|| set_error("the partition reports no TSC rate"))
    }
}

impl WhpProcessor<'_> {
    /// Serves an MSR exit that the time ABI owns ([`serve_msr`]), ahead of
    /// every other MSR handler. Returns `false` on a partition without the
    /// time ABI and for every other MSR.
    pub(crate) fn handle_time_abi_msr(
        &self,
        info: &whp::abi::WHV_X64_MSR_ACCESS_CONTEXT,
        exit: whp::Exit<'_>,
    ) -> Result<bool, crate::Error> {
        if !self.vp.partition.reference_time {
            return Ok(false);
        }
        let access = MsrAccess::of(info);
        let Some(outcome) = serve_msr(self.vp.index, info.MsrNumber, access) else {
            return Ok(false);
        };
        tracing::trace!(
            vp = self.vp.index.index(),
            msr = info.MsrNumber,
            ?access,
            ?outcome,
            "time ABI MSR access"
        );
        self.complete_msr_access(exit, outcome)?;
        Ok(true)
    }

    /// Completes an MSR exit that OpenVMM served itself with `outcome`, for
    /// the time ABI ([`serve_msr`]) or the CPU profile
    /// ([`crate::cpu_profile::serve_msr`]).
    pub(crate) fn complete_msr_access(
        &self,
        exit: whp::Exit<'_>,
        outcome: MsrOutcome,
    ) -> Result<(), crate::Error> {
        // RDMSR and WRMSR are two bytes long. A faulting access does not
        // retire, so RIP stays.
        let rip = exit.vp_context.Rip.wrapping_add(2);
        match outcome {
            MsrOutcome::Read(value) => whp::set_registers!(
                self.current_whp(),
                [
                    (whp::Register64::Rax, value & 0xffff_ffff),
                    (whp::Register64::Rdx, value >> 32),
                    (whp::Register64::Rip, rip),
                ]
            )
            .for_op("complete an MSR read")?,
            MsrOutcome::Written => self
                .current_whp()
                .set_register(whp::Register64::Rip, rip)
                .for_op("complete an MSR write")?,
            MsrOutcome::Fault => {
                let event = hvdef::HvX64PendingExceptionEvent::new()
                    .with_event_pending(true)
                    .with_event_type(hvdef::HV_X64_PENDING_EVENT_EXCEPTION)
                    .with_deliver_error_code(true)
                    .with_vector(x86defs::Exception::GENERAL_PROTECTION_FAULT.0.into());
                self.current_whp()
                    .set_register(whp::Register128::PendingEvent, event.into())
                    .for_op("inject #GP for an MSR access")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_time_partitions_need_the_offloaded_hyperv_interface() {
        let hv = virt::HvConfig {
            allow_device_assignment: false,
            vtl2: None,
        };
        validate_partition(IsolationType::None, Some(&hv), false, false, true).unwrap();
        for (isolation, hv_config, nested_virt, user_mode_apic, offload) in [
            (IsolationType::Vbs, Some(&hv), false, false, true),
            (IsolationType::None, None, false, false, true),
            (IsolationType::None, Some(&hv), true, false, true),
            (IsolationType::None, Some(&hv), false, true, true),
            (IsolationType::None, Some(&hv), false, false, false),
        ] {
            assert_eq!(
                validate_partition(isolation, hv_config, nested_virt, user_mode_apic, offload)
                    .unwrap_err()
                    .code,
                TimeAbiCode::ReftimeUnsupported
            );
        }
    }

    #[test]
    fn reference_time_partitions_have_the_profile_features() {
        let mut supported = whp::SyntheticProcessorFeatures::default();
        supported.bank0 = WHV_SYNTHETIC_PROCESSOR_FEATURES(!0);
        assert_eq!(synthetic_features(supported).unwrap().bank0.0, 0xb83);
        // WHP without the frequency MSRs.
        supported.bank0 = WHV_SYNTHETIC_PROCESSOR_FEATURES(0x383);
        let error = synthetic_features(supported).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        assert!(error.message.contains("0x800"), "{}", error.message);
    }

    #[test]
    fn ungranted_synthetic_and_hidden_msrs_fault() {
        let vp = VpIndex::new(1);
        for msr in [
            0x3b,
            0x6e0,
            0x88,
            0x11e,
            0x4000_0000,
            0x4000_0020,
            0x4000_0100,
            0x4000_01ff,
        ] {
            assert_eq!(
                serve_msr(vp, msr, MsrAccess::Read),
                Some(MsrOutcome::Fault),
                "{msr:#x}"
            );
            assert_eq!(
                serve_msr(vp, msr, MsrAccess::Write(0)),
                Some(MsrOutcome::Fault),
                "{msr:#x}"
            );
        }
        // The CPU profile and the backend serve the rest.
        for msr in [0x10, 0x87, 0x3fff_ffff, 0x4000_0200, 0xc001_0015] {
            assert_eq!(serve_msr(vp, msr, MsrAccess::Read), None, "{msr:#x}");
        }
    }

    /// A guest TSC write exits and raises #GP; reads stay with WHP.
    #[test]
    fn tsc_writes_exit_and_fault() {
        assert!(MSR_EXITS.is_set(WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs));
        assert!(MSR_EXITS.is_set(WHV_X64_MSR_EXIT_BITMAP::TscMsrWrite));
        assert!(!MSR_EXITS.is_set(WHV_X64_MSR_EXIT_BITMAP::TscMsrRead));
        let vp = VpIndex::new(1);
        for value in [0, 1 << 40, u64::MAX] {
            assert_eq!(
                serve_msr(vp, 0x10, MsrAccess::Write(value)),
                Some(MsrOutcome::Fault)
            );
        }
        assert_eq!(serve_msr(vp, 0x10, MsrAccess::Read), None);
    }

    #[test]
    fn sentinel_leaves_read_zero() {
        check_sentinels(|_| Ok::<_, &str>([0; 4])).unwrap();
        let error = check_sentinels(|function| {
            Ok::<_, &str>(if function == 0x4000_0100 {
                [0x4000_0101, 0, 0, 0]
            } else {
                [0; 4]
            })
        })
        .unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);
        assert!(error.message.contains("0x40000100"), "{}", error.message);
        assert_eq!(
            check_sentinels(|_| Err("no VP")).unwrap_err().code,
            TimeAbiCode::ReftimeIdentity
        );
    }
}

/// Tests against WHP itself. Run them with `--ignored` on a host with the
/// Windows Hypervisor Platform.
#[cfg(test)]
mod whp_tests {
    use crate::cpu_profile::test_cpuid::WhpPartition;
    use crate::cpu_profile::test_cpuid::whp_partition;

    fn tsc(partition: &whp::Partition, vp: u32) -> u64 {
        partition.vp(vp).get_register(whp::Register64::Tsc).unwrap()
    }

    #[test]
    #[ignore = "requires WHP"]
    fn time_suspension_is_idempotent() {
        // The partition unit's freeze and a restore both suspend time, and a
        // fresh partition's time is frozen until a VP first runs.
        let Some(WhpPartition { partition, .. }) = whp_partition(2) else {
            return;
        };
        partition.suspend_time().unwrap();
        partition.suspend_time().unwrap();
        let frozen = tsc(&partition, 0);
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(tsc(&partition, 0), frozen);
        partition.resume_time().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(tsc(&partition, 0) > frozen);
        println!("second resume: {:?}", partition.resume_time());
    }
}
