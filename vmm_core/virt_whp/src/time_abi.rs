// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI on WHP, in its raw-TSC mode.
//!
//! Active only for partitions built with
//! [`TimeAbiConfig::RawTsc`](virt::time_abi::TimeAbiConfig::RawTsc), which
//! have a CPU profile too: [`crate::cpu_profile`] programs the processor
//! features and the CPUID, the identity leaves included. [`crate::reftime`]
//! implements the reference-time mode. It meets the time ABI's backend
//! obligations with these WHP mechanisms:
//!
//! - **Partition.** No Hyper-V guest interface (so no synthetic processor
//!   features), the in-hypervisor (offloaded) APIC, no isolation, no VTL2,
//!   and no nested virtualization. Without synthetic features WHP reports no
//!   hypervisor CPUID leaf and serves no synthetic MSR of its own.
//! - **Identity MSRs.** `UnhandledMsrs` exits deliver every access to an MSR
//!   that WHP does not implement, which without synthetic features includes
//!   the whole identity range, to [`TimeAbiMsrs`] before any other MSR
//!   handling. With their feature bits clear, WHP does not implement
//!   `IA32_TSC_ADJUST` and `IA32_TSC_DEADLINE` either; they raise #GP, and
//!   so do the legacy L2-cache MSRs that the backend stubs for the PCAT BIOS.
//!   The same exits deliver the MSRs that the CPU profile pins.
//! - **Rates.** The guest TSC runs at the host rate: OpenVMM never sets the
//!   `ProcessorClockFrequency` partition property. The offloaded APIC timer
//!   runs at WHP's fixed 200 MHz (WHP cannot set `InterruptClockFrequency`).
//! - **Synchronized TSC set.** Partition time is suspended, the target is
//!   written to every VP and read back while frozen, and partition time
//!   resumes explicitly before any VP runs, so the guest TSC runs from the
//!   restore anchor. Every VP exists from partition creation, so no VP can be
//!   created after the set.
//! - **Guest TSC offset.** With partition time running, VP 0's TSC is the
//!   host TSC plus a constant offset. The backend measures it at every start
//!   by reading VP 0's TSC between two host TSC reads, after resuming
//!   partition time, which a stop, a reset, and a new partition suspend; the
//!   offset pairs the guest TSC with host UTC in every time sample.
//!
//! These semantics were measured on Windows Server 2025 bare metal (Xeon Gold
//! 6138, Skylake-SP) and on Azure runners (Xeon Platinum 8370C and 8573C).

use crate::WhpPartitionInner;
use crate::WhpProcessor;
use crate::WhpResultExt;
use crate::cpu_profile::NativeCpuid;
use crate::cpu_profile::check_feature_banks;
use inspect::Inspect;
use std::sync::Arc;
use virt::CpuidLeafSet;
use virt::IsolationType;
use virt::VpIndex;
use virt::time_abi::BackendPreflight;
use virt::time_abi::HostTimeSample;
use virt::time_abi::IdentityMsrRoute;
use virt::time_abi::MAX_ANCHOR_PAIRING_NS;
use virt::time_abi::TimeAbiBackend;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::TimeAbiMsrs;
use virt::time_abi::TscAnchor;
use virt::time_abi::TscSetReport;
use virt::time_abi::TscSyncMethod;
use virt::time_abi::host::sample_host_time;
use virt::time_abi::phase_us;
use virt::time_abi::publish::NativeRateBasis;
use virt::time_abi::tsc::GuestTscOffset;
use virt::time_abi::tsc::OffsetSearch;
use virt::time_abi::tsc_restart;
use whp::abi::WHV_EXTENDED_VM_EXITS;
use whp::abi::WHV_PROCESSOR_FEATURES1;
use whp::abi::WHV_X64_MSR_EXIT_BITMAP;
use x86defs::cpuid::CpuidFunction;

/// `IA32_TSC_ADJUST`, which the time ABI hides.
const MSR_IA32_TSC_ADJUST: u32 = 0x3b;

/// `IA32_TSC_DEADLINE`, which the time ABI hides.
const MSR_IA32_TSC_DEADLINE: u32 = x86defs::X86X_MSR_TSC_DEADLINE;

/// The legacy P6 L2-cache MSRs that the backend stubs for Windows booting
/// from the PCAT BIOS (`MYSTERY_MSRS` in `vp.rs`). No CPU profile pins them
/// and a microVM never probes them, so they raise #GP on a time ABI
/// partition, as on MSHV.
const LEGACY_L2_CACHE_MSRS: [u32; 9] = [0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e];

/// Leaves of the hypervisor range that preflight reads natively, to check
/// that WHP reports nothing there: the first leaf past the identity, the
/// Hyper-V virtualization stack interface leaf (where `"VS#1"` would
/// appear), the last identity leaf, and three hypervisor signature bases.
/// The explicit zero leaves among them stand for the rest, which WHP answers
/// the same way, and the guest's boot check reads them all.
pub(crate) const PREFLIGHT_SENTINEL_LEAVES: [u32; 6] = [
    0x4000_0006,
    0x4000_0081,
    0x4000_00ff,
    0x4000_0100,
    0x4000_0200,
    0x4000_ff00,
];

/// How many bracketed reads of VP 0's TSC a capture anchor takes at most. A
/// nested register read takes 17 to 25 µs and only an occasional one pairs
/// within the bound, so the search tries as many as MSHV does; capture
/// latency is not on the restore path.
const ANCHOR_ATTEMPTS: usize = 64;

/// A capture anchor paired this tightly ends the search early. A WHP
/// register read takes 9.5 to 11 µs on bare metal and 17 to 25 µs nested.
const ANCHOR_TARGET_PAIRING_NS: u64 = 6_000;

/// Time ABI state of a WHP partition.
#[derive(Inspect)]
pub(crate) struct WhpTimeAbi {
    /// The identity MSR handler, shared with the worker.
    #[inspect(
        rename = "tsc_invariant_control",
        with = "|x| x.tsc_invariant_control()"
    )]
    msrs: Arc<TimeAbiMsrs>,
}

impl WhpTimeAbi {
    /// Programs a new WHP partition for the time ABI: the MSR exits and the
    /// unhandled-MSR exits ([`configure_msr_exits`]), which deliver the
    /// identity MSRs that `msrs` serves, and the MSRs that the CPU profile
    /// pins ([`crate::cpu_profile::serve_msr`]). The partition must have
    /// passed [`validate_partition`].
    pub(crate) fn configure(
        msrs: &Arc<TimeAbiMsrs>,
        whp_config: &mut whp::PartitionConfig,
        extended_exits: &mut WHV_EXTENDED_VM_EXITS,
    ) -> Result<Self, TimeAbiError> {
        configure_msr_exits(
            whp_config,
            extended_exits,
            WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs,
            routing_error,
        )?;
        Ok(Self { msrs: msrs.clone() })
    }
}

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

/// Returns a time ABI failure to route the identity (`E_IDENTITY_ROUTING`).
pub(crate) fn routing_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::IdentityRouting, message)
}

/// Fails unless the partition can carry the time ABI: no isolation, no
/// Hyper-V guest interface (whose synthetic processor features would serve
/// the identity CPUID and MSRs natively, and which VTL2 requires), no nested
/// virtualization, and the offloaded APIC.
pub(crate) fn validate_partition(
    isolation: IsolationType,
    hv_configured: bool,
    nested_virt: bool,
    user_mode_apic: bool,
) -> Result<(), TimeAbiError> {
    if isolation != IsolationType::None {
        return Err(routing_error(format!(
            "the WHP time ABI does not support {isolation:?} isolation"
        )));
    }
    if hv_configured {
        return Err(routing_error(
            "the WHP time ABI cannot be combined with the Hyper-V guest interface",
        ));
    }
    if nested_virt {
        return Err(routing_error(
            "the WHP time ABI cannot be combined with nested virtualization",
        ));
    }
    if user_mode_apic {
        return Err(TimeAbiError::new(
            TimeAbiCode::LapicRateUnavailable,
            "the WHP time ABI requires the offloaded APIC, not the user-mode APIC",
        ));
    }
    Ok(())
}

/// Checks that WHP answers the [`PREFLIGHT_SENTINEL_LEAVES`] with zeros,
/// reading each with `native`. Fails with `E_IDENTITY_ROUTING`.
pub(crate) fn check_native_sentinels<E: std::fmt::Display>(
    mut native: impl FnMut(u32) -> Result<[u32; 4], E>,
) -> Result<(), TimeAbiError> {
    for function in PREFLIGHT_SENTINEL_LEAVES {
        let result = native(function)
            .map_err(|err| routing_error(format!("cannot read CPUID {function:#x}: {err}")))?;
        if result != [0; 4] {
            return Err(routing_error(format!(
                "WHP reports CPUID {function:#x} as {result:#x?} instead of zeros"
            )));
        }
    }
    Ok(())
}

/// Checks that the guest TSC runs at the host rate: the partition's
/// `ProcessorClockFrequency` must equal WHP's capability. Fails with
/// `E_TSC_SCALING_ACTIVE`.
pub(crate) fn check_unscaled(partition_hz: u64, capability_hz: u64) -> Result<(), TimeAbiError> {
    if partition_hz != capability_hz {
        return Err(TimeAbiError::new(
            TimeAbiCode::TscScalingActive,
            format!(
                "the partition TSC runs at {partition_hz} Hz, but the host TSC runs at {capability_hz} Hz"
            ),
        ));
    }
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

/// Serves an MSR access that the time ABI owns: the identity range through
/// `msrs`, and the MSRs the time ABI hides ([`serve_hidden_msr`]). Returns
/// `None` for every other MSR, which the CPU profile
/// ([`crate::cpu_profile::serve_msr`]) or the backend handles.
pub(crate) fn serve_msr(
    msrs: &TimeAbiMsrs,
    vp: VpIndex,
    msr: u32,
    access: MsrAccess,
) -> Option<MsrOutcome> {
    if let Some(outcome) = serve_hidden_msr(vp, msr, access) {
        return Some(outcome);
    }
    let outcome = match access {
        MsrAccess::Read => msrs.read(vp, msr)?.map(MsrOutcome::Read),
        MsrAccess::Write(value) => msrs.write(vp, msr, value)?.map(|()| MsrOutcome::Written),
    };
    Some(outcome.unwrap_or(MsrOutcome::Fault))
}

/// Serves an access to an MSR that the time ABI hides in either mode, which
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

/// One bracketed read of VP 0's TSC: host samples taken immediately before
/// and after the read.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct AnchorCandidate {
    tsc: u64,
    before: HostTimeSample,
    after: HostTimeSample,
}

impl AnchorCandidate {
    /// The host monotonic time the read took, in nanoseconds.
    fn width_ns(&self) -> u64 {
        self.after
            .monotonic_ns
            .saturating_sub(self.before.monotonic_ns)
    }

    /// Pairs the TSC with the midpoint of the bracket, which differs from the
    /// read instant by at most half the bracket. UTC is derived from the
    /// first sample and the monotonic midpoint, so a UTC step inside the
    /// bracket does not skew it.
    fn anchor(&self) -> TscAnchor {
        let half = self.width_ns() / 2;
        TscAnchor {
            tsc: self.tsc,
            sample: HostTimeSample {
                utc_ns: self.before.utc_ns + half,
                monotonic_ns: self.before.monotonic_ns + half,
            },
            pairing_ns: self.width_ns().div_ceil(2),
        }
    }
}

/// Chooses the tightest candidate. Fails with `E_TSC_ANCHOR` if none pairs
/// within `bound_ns`.
fn select_anchor(candidates: &[AnchorCandidate], bound_ns: u64) -> Result<TscAnchor, TimeAbiError> {
    let best = candidates
        .iter()
        .min_by_key(|candidate| candidate.width_ns())
        .ok_or_else(|| TimeAbiError::new(TimeAbiCode::TscAnchor, "no TSC read was attempted"))?;
    let anchor = best.anchor();
    if anchor.pairing_ns > bound_ns {
        return Err(TimeAbiError::new(
            TimeAbiCode::TscAnchor,
            format!(
                "the tightest of {} VP 0 TSC reads pairs within {} ns, above the {bound_ns} ns bound",
                candidates.len(),
                anchor.pairing_ns
            ),
        ));
    }
    Ok(anchor)
}

/// Checks that every VP read back `target`. Fails with
/// `E_TSC_SYNC_READBACK`, naming the first VP that differs.
fn check_readback(target: u64, readback: &[(VpIndex, u64)]) -> Result<(), TimeAbiError> {
    if let Some((vp, value)) = readback.iter().find(|(_, value)| *value != target) {
        return Err(TimeAbiError::new(
            TimeAbiCode::TscSyncReadback,
            format!(
                "VP {} holds TSC {value:#x} instead of the synchronized {target:#x}",
                vp.index()
            ),
        ));
    }
    Ok(())
}

impl WhpPartitionInner {
    fn time_abi_state(&self) -> Result<&WhpTimeAbi, TimeAbiError> {
        self.time_abi.as_ref().ok_or_else(|| {
            TimeAbiError::new(
                TimeAbiCode::TscSyncUnsupported,
                "the partition was built without the time ABI",
            )
        })
    }

    fn time_abi_vps(&self) -> impl Iterator<Item = VpIndex> + '_ {
        self.vps.iter().map(|vp| vp.vp_info.base.vp_index)
    }
}

impl TimeAbiBackend for WhpPartitionInner {
    fn native_tsc_hz(&self) -> Result<u64, TimeAbiError> {
        let hz = whp::capabilities::processor_clock_frequency().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::TscRateUnavailable,
                format!("cannot query WHvCapabilityCodeProcessorClockFrequency: {err}"),
            )
        })?;
        if hz == 0 {
            return Err(TimeAbiError::new(
                TimeAbiCode::TscRateUnavailable,
                "WHvCapabilityCodeProcessorClockFrequency is zero",
            ));
        }
        Ok(hz)
    }

    fn lapic_hz(&self) -> Result<u64, TimeAbiError> {
        let hz = self.vtl0.whp.apic_frequency().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::LapicRateUnavailable,
                format!("cannot read the InterruptClockFrequency partition property: {err}"),
            )
        })?;
        if hz == 0 {
            return Err(TimeAbiError::new(
                TimeAbiCode::LapicRateUnavailable,
                "the InterruptClockFrequency partition property is zero",
            ));
        }
        Ok(hz)
    }

    fn preflight(&self) -> Result<BackendPreflight, TimeAbiError> {
        let started = std::time::Instant::now();
        self.time_abi_state()?;
        let profile = self.cpu_profile_state()?;

        // Partition creation set up the exits, and the build checked that
        // every programmed CPUID result exits. Check that the exits are in
        // place and that WHP answers the leaves that do not exit with zeros.
        let exits =
            self.vtl0.whp.extended_vm_exits().map_err(|err| {
                routing_error(format!("cannot read the extended VM exits: {err}"))
            })?;
        let required = WHV_EXTENDED_VM_EXITS::X64CpuidExit | WHV_EXTENDED_VM_EXITS::X64MsrExit;
        let msr_exits = self
            .vtl0
            .whp
            .x64_msr_exit_bitmap()
            .map_err(|err| routing_error(format!("cannot read the MSR exit bitmap: {err}")))?;
        if exits.0 & required.0 != required.0
            || !msr_exits.is_set(WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs)
        {
            return Err(routing_error(format!(
                "the partition lacks CPUID, MSR, or unhandled-MSR exits (extended VM exits {:#x}, MSR exits {:#x})",
                exits.0, msr_exits.0
            )));
        }
        let mut native = NativeCpuid::new(&self.vtl0.whp);
        check_native_sentinels(|function| native.get(function, 0))?;
        check_feature_banks(|function, index| native.get(function, index))?;

        // The guest-visible identity and time bits.
        let effective = CpuidLeafSet::new(self.effective_record(profile, &mut native)?);
        let mut lookup = |function, index| effective.result(function, index, &[0; 4]);
        virt::time_abi::identity::check_identity(&mut lookup, self.vps.len() as u32)?;
        let invariant_tsc =
            profile
                .cpuid
                .result(CpuidFunction::ExtendedPowerManagement.0, 0, &[0; 4])[3]
                & virt::cpu_profile::time_bits::INVARIANT_TSC_EDX
                != 0;
        virt::cpu_profile::time_bits::check_time_bits(&mut lookup, invariant_tsc)?;

        // The synchronized set suspends partition time. A partition whose
        // VPs never ran keeps its time frozen until the first VP run, so the
        // probe leaves the partition as it was.
        self.vtl0.whp.suspend_time().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::TscSyncUnsupported,
                format!("cannot suspend partition time: {err}"),
            )
        })?;

        let partition_hz = self.vtl0.whp.tsc_frequency().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::TscRateUnavailable,
                format!("cannot read the ProcessorClockFrequency partition property: {err}"),
            )
        })?;
        check_unscaled(partition_hz, self.native_tsc_hz()?)?;

        tracing::info!(
            tsc_hz = partition_hz,
            invariant_tsc,
            tsc_invariant_feature = WHV_PROCESSOR_FEATURES1(profile.features_bank1)
                .is_set(WHV_PROCESSOR_FEATURES1::TscInvariantSupport),
            cpuid_reads = native.reads(),
            elapsed_us = started.elapsed().as_micros() as u64,
            "time ABI: WHP preflight"
        );
        Ok(BackendPreflight {
            msr_route: IdentityMsrRoute::ExitToVmm,
            sync: TscSyncMethod::FrozenWrite,
            native_rate: NativeRateBasis::Hypervisor,
        })
    }

    fn capture_anchor(&self) -> Result<TscAnchor, TimeAbiError> {
        self.time_abi_state()?;
        let bsp = self.vtl0.whp.vp(VpIndex::BSP.index());
        let mut candidates = Vec::with_capacity(ANCHOR_ATTEMPTS);
        for _ in 0..ANCHOR_ATTEMPTS {
            let before = sample_host_time()?;
            let tsc = bsp.get_register(whp::Register64::Tsc).map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::TscAnchor,
                    format!("cannot read the TSC of VP 0: {err}"),
                )
            })?;
            let after = sample_host_time()?;
            let candidate = AnchorCandidate { tsc, before, after };
            candidates.push(candidate);
            if candidate.anchor().pairing_ns <= ANCHOR_TARGET_PAIRING_NS {
                break;
            }
        }
        let anchor = select_anchor(&candidates, MAX_ANCHOR_PAIRING_NS)?;
        tracing::info!(
            tsc = anchor.tsc,
            pairing_ns = anchor.pairing_ns,
            attempts = candidates.len(),
            "time ABI: capture anchor"
        );
        Ok(anchor)
    }

    fn set_synchronized_tsc(
        &self,
        target: &mut dyn FnMut(&HostTimeSample) -> Result<u64, TimeAbiError>,
    ) -> Result<TscSetReport, TimeAbiError> {
        let started = std::time::Instant::now();
        self.time_abi_state()?;
        let tsc_hz = self.native_tsc_hz()?;
        let partition = &self.vtl0.whp;

        // While partition time is suspended, every VP's TSC holds its last
        // value, so the frozen read-back is exact. Writes while time runs
        // would skew the VPs by the 10 to 25 µs each register write takes.
        partition.suspend_time().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::TscSyncUnsupported,
                format!("cannot suspend partition time: {err}"),
            )
        })?;
        let suspended = started.elapsed();

        let sample = sample_host_time()?;
        let target = target(&sample)?;

        let failed = |vp: VpIndex, what: &str, err: whp::WHvError| {
            TimeAbiError::new(
                TimeAbiCode::TscSyncReadback,
                format!("cannot {what} the TSC of VP {}: {err}", vp.index()),
            )
        };
        for vp in self.time_abi_vps() {
            partition
                .vp(vp.index())
                .set_register(whp::Register64::Tsc, target)
                .map_err(|err| failed(vp, "write", err))?;
        }
        let written = started.elapsed();
        let readback = self
            .time_abi_vps()
            .map(|vp| {
                partition
                    .vp(vp.index())
                    .get_register(whp::Register64::Tsc)
                    .map(|value| (vp, value))
                    .map_err(|err| failed(vp, "read back", err))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let read = started.elapsed();
        let result = check_readback(target, &readback);

        // Resume before any VP runs, so the guest TSC runs from the restore
        // anchor rather than from the first VP run. A failed set leaves time
        // suspended: the restore is rejected and no VP runs.
        let resuming = sample_host_time();
        if result.is_ok() {
            partition.resume_time().map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::TscSyncUnsupported,
                    format!("cannot resume partition time: {err}"),
                )
            })?;
        }
        let resumed = sample_host_time();
        tracing::info!(
            vps = readback.len(),
            target,
            readback_equal = result.is_ok(),
            suspend_us = suspended.as_micros() as u64,
            write_us = phase_us(suspended, written),
            readback_us = phase_us(written, read),
            total_us = started.elapsed().as_micros() as u64,
            "time ABI: synchronized TSC set with partition time suspended"
        );
        result?;
        // The hypervisor restarts every VP's TSC from the target somewhere
        // inside the call that resumes partition time, which can take a
        // hundred microseconds to return. VP 0's TSC, read with host time
        // after the call, places the restart.
        let before = sample_host_time()?;
        let tsc = partition
            .vp(VpIndex::BSP.index())
            .get_register(whp::Register64::Tsc)
            .map_err(|err| failed(VpIndex::BSP, "read", err))?;
        let after = sample_host_time()?;
        let pair = AnchorCandidate { tsc, before, after }.anchor();
        Ok(TscSetReport {
            target,
            sample,
            resumed: tsc_restart(target, tsc_hz, &resuming?, &resumed?, &pair),
            readback,
            method: TscSyncMethod::FrozenWrite,
        })
    }

    fn guest_tsc_offset(&self) -> Result<GuestTscOffset, TimeAbiError> {
        self.time_abi_state()?;
        // Partition time stays suspended after creation, a reset, or a stop
        // until the partition starts, which resumes it before any VP runs.
        // Resume it now, so that the guest TSC keeps the measured offset.
        for (_, vtlp) in self.vtlps() {
            vtlp.set_time_frozen(false);
        }
        let tsc_hz = self.native_tsc_hz()?;
        let search = OffsetSearch::at_rate(tsc_hz);
        let bsp = self.vtl0.whp.vp(VpIndex::BSP.index());
        let measured = GuestTscOffset::measure(search, || bsp.get_register(whp::Register64::Tsc))
            .map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::TscAnchor,
                    format!("cannot read the TSC of VP 0: {err}"),
                )
            })?
            .ok_or_else(|| {
                TimeAbiError::new(
                    TimeAbiCode::TscAnchor,
                    "the host TSC went backwards around every read of VP 0's TSC",
                )
            })?;
        measured.log(tsc_hz);
        measured.within_bound(search, tsc_hz)
    }
}

impl WhpProcessor<'_> {
    /// Serves an MSR exit that the time ABI owns, ahead of every other MSR
    /// handler: in the raw-TSC mode, see [`serve_msr`], and in the
    /// reference-time mode, [`crate::reftime::serve_msr`]. Returns `false` on
    /// a partition without the time ABI and for every other MSR.
    pub(crate) fn handle_time_abi_msr(
        &self,
        info: &whp::abi::WHV_X64_MSR_ACCESS_CONTEXT,
        exit: whp::Exit<'_>,
    ) -> Result<bool, crate::Error> {
        let partition = &self.vp.partition;
        let access = MsrAccess::of(info);
        let outcome = if let Some(time_abi) = &partition.time_abi {
            serve_msr(&time_abi.msrs, self.vp.index, info.MsrNumber, access)
        } else if partition.reference_time {
            crate::reftime::serve_msr(self.vp.index, info.MsrNumber, access)
        } else {
            return Ok(false);
        };
        let Some(outcome) = outcome else {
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
    use crate::cpu_profile::is_zero_fill;
    use crate::cpu_profile::test_cpuid;
    use crate::cpu_profile::test_cpuid::whp_cpuid;
    use virt::cpu_profile::msr::MSR_AMD_DE_CFG;
    use virt::cpu_profile::msr::MSR_AMD_HWCR;
    use virt::time_abi::DeclaredRates;
    use virt::time_abi::msr::MSR_APIC_FREQUENCY;
    use virt::time_abi::msr::MSR_TSC_FREQUENCY;
    use virt::time_abi::msr::MSR_TSC_INVARIANT_CONTROL;
    use virt::time_abi::msr::MSR_VP_INDEX;
    use vm_topology::processor::x86::X2ApicState;

    const VP_COUNT: u32 = 8;

    fn declared_msrs() -> TimeAbiMsrs {
        let msrs = TimeAbiMsrs::new();
        msrs.declare(DeclaredRates::new(2_194_843_000, 200_000_000).unwrap())
            .unwrap();
        msrs
    }

    #[test]
    fn partition_validation_rejects_unsupported_configurations() {
        validate_partition(IsolationType::None, false, false, false).unwrap();
        for (isolation, hv, nested, user_mode_apic, code) in [
            (
                IsolationType::Vbs,
                false,
                false,
                false,
                TimeAbiCode::IdentityRouting,
            ),
            (
                IsolationType::None,
                true,
                false,
                false,
                TimeAbiCode::IdentityRouting,
            ),
            (
                IsolationType::None,
                false,
                true,
                false,
                TimeAbiCode::IdentityRouting,
            ),
            (
                IsolationType::None,
                false,
                false,
                true,
                TimeAbiCode::LapicRateUnavailable,
            ),
        ] {
            assert_eq!(
                validate_partition(isolation, hv, nested, user_mode_apic)
                    .unwrap_err()
                    .code,
                code
            );
        }
    }

    #[test]
    fn native_sentinels_must_read_zero() {
        let mut read = Vec::new();
        check_native_sentinels(|function| {
            read.push(function);
            Ok::<_, String>(whp_cpuid(function, 0))
        })
        .unwrap();
        assert_eq!(read, PREFLIGHT_SENTINEL_LEAVES);
        let topology = test_cpuid::topology(VP_COUNT, X2ApicState::Supported);
        let profile = cpu_profile::pinned(test_cpuid::PROFILES[0]).unwrap();
        let config = virt::cpu_profile::cpuid::backend_cpuid(&test_cpuid::build_effective_cpuid(
            profile, &topology,
        ));
        for leaf in [0x4000_0006, 0x4000_0081] {
            assert!(
                config
                    .leaves()
                    .iter()
                    .any(|c| c.function == leaf && is_zero_fill(c))
            );
        }

        for (leaf, result) in [
            (0x4000_0081, [0x3123_5356, 0, 0, 0]),
            (0x4000_0100, [0x4000_0101, 0x4b4d_564b, 0x564b_4d56, 0x4d]),
        ] {
            let error = check_native_sentinels(|function| {
                Ok::<_, String>(if function == leaf { result } else { [0; 4] })
            })
            .unwrap_err();
            assert_eq!(error.code, TimeAbiCode::IdentityRouting);
        }
        assert_eq!(
            check_native_sentinels(|_| Err("no VP")).unwrap_err().code,
            TimeAbiCode::IdentityRouting
        );
    }

    #[test]
    fn scaling_is_detected() {
        check_unscaled(2_194_843_000, 2_194_843_000).unwrap();
        assert_eq!(
            check_unscaled(1_000_000_000, 2_194_843_000)
                .unwrap_err()
                .code,
            TimeAbiCode::TscScalingActive
        );
    }

    #[test]
    fn msr_exits_serve_the_identity_and_hide_the_timer_msrs() {
        let msrs = declared_msrs();
        let read = |vp, msr| serve_msr(&msrs, VpIndex::new(vp), msr, MsrAccess::Read);
        let write = |msr, value| serve_msr(&msrs, VpIndex::BSP, msr, MsrAccess::Write(value));
        assert_eq!(read(5, MSR_VP_INDEX), Some(MsrOutcome::Read(5)));
        assert_eq!(
            read(0, MSR_TSC_FREQUENCY),
            Some(MsrOutcome::Read(2_194_843_000))
        );
        assert_eq!(
            read(1, MSR_APIC_FREQUENCY),
            Some(MsrOutcome::Read(200_000_000))
        );
        assert_eq!(
            read(2, MSR_TSC_INVARIANT_CONTROL),
            Some(MsrOutcome::Read(0))
        );
        assert_eq!(
            write(MSR_TSC_INVARIANT_CONTROL, 1),
            Some(MsrOutcome::Written)
        );
        assert_eq!(
            read(7, MSR_TSC_INVARIANT_CONTROL),
            Some(MsrOutcome::Read(1))
        );
        assert_eq!(
            write(MSR_TSC_INVARIANT_CONTROL, 0),
            Some(MsrOutcome::Written)
        );
        assert_eq!(write(MSR_TSC_INVARIANT_CONTROL, 2), Some(MsrOutcome::Fault));
        for msr in [MSR_VP_INDEX, MSR_TSC_FREQUENCY, MSR_APIC_FREQUENCY] {
            assert_eq!(write(msr, 0), Some(MsrOutcome::Fault), "{msr:#x}");
        }
        // Undefined identity MSRs, such as the hypercall MSRs, fault.
        for msr in [
            0x4000_0000,
            0x4000_0001,
            0x4000_0020,
            0x4000_0073,
            0x4000_01ff,
        ] {
            assert_eq!(read(0, msr), Some(MsrOutcome::Fault), "{msr:#x}");
            assert_eq!(write(msr, 1), Some(MsrOutcome::Fault), "{msr:#x}");
        }
        for msr in [MSR_IA32_TSC_ADJUST, MSR_IA32_TSC_DEADLINE] {
            assert_eq!(read(0, msr), Some(MsrOutcome::Fault), "{msr:#x}");
            assert_eq!(write(msr, 0), Some(MsrOutcome::Fault), "{msr:#x}");
        }
        // The legacy L2-cache MSRs that the backend otherwise stubs fault.
        for msr in [0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e] {
            assert_eq!(read(0, msr), Some(MsrOutcome::Fault), "{msr:#x}");
            assert_eq!(write(msr, 0), Some(MsrOutcome::Fault), "{msr:#x}");
        }
        // Every other MSR, AMD's configuration MSRs included, is left to the
        // CPU profile and the backend.
        for msr in [
            0x10,
            0x1b,
            0x3a,
            0x6df,
            0x6e1,
            0x3fff_ffff,
            0x4000_0200,
            MSR_AMD_HWCR,
            MSR_AMD_DE_CFG,
        ] {
            assert_eq!(read(0, msr), None, "{msr:#x}");
            assert_eq!(write(msr, 0), None, "{msr:#x}");
        }
    }

    #[test]
    fn frequency_reads_fault_before_the_rates_are_declared() {
        let msrs = TimeAbiMsrs::new();
        for msr in [MSR_TSC_FREQUENCY, MSR_APIC_FREQUENCY] {
            assert_eq!(
                serve_msr(&msrs, VpIndex::BSP, msr, MsrAccess::Read),
                Some(MsrOutcome::Fault)
            );
        }
    }

    fn sample(monotonic_ns: u64) -> HostTimeSample {
        HostTimeSample {
            utc_ns: 1_800_000_000_000_000_000 + monotonic_ns,
            monotonic_ns,
        }
    }

    #[test]
    fn anchors_pair_with_the_tightest_bracket_midpoint() {
        let candidates = [
            AnchorCandidate {
                tsc: 100,
                before: sample(1_000),
                after: sample(22_000),
            },
            AnchorCandidate {
                tsc: 200,
                before: sample(50_000),
                after: sample(59_001),
            },
            AnchorCandidate {
                tsc: 300,
                before: sample(90_000),
                after: sample(108_000),
            },
        ];
        let anchor = select_anchor(&candidates, MAX_ANCHOR_PAIRING_NS).unwrap();
        assert_eq!(anchor.tsc, 200);
        assert_eq!(anchor.sample, sample(54_500));
        assert_eq!(anchor.pairing_ns, 4_501);

        let error = select_anchor(&candidates[..1], 10_000).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::TscAnchor);
        assert!(error.message.contains("10500 ns"), "{error}");
        assert_eq!(
            select_anchor(&[], MAX_ANCHOR_PAIRING_NS).unwrap_err().code,
            TimeAbiCode::TscAnchor
        );
    }

    #[test]
    fn readback_requires_every_vp() {
        let readback: Vec<_> = (0..4).map(|vp| (VpIndex::new(vp), 0x1234)).collect();
        check_readback(0x1234, &readback).unwrap();
        let mut skewed = readback;
        skewed[2].1 = 0x1235;
        let error = check_readback(0x1234, &skewed).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::TscSyncReadback);
        assert!(error.message.contains("VP 2"), "{error}");
    }
}

/// Tests against WHP itself. Run them with `--ignored` on a host with the
/// Windows Hypervisor Platform.
#[cfg(test)]
mod whp_tests {
    use super::*;
    use crate::cpu_profile::test_cpuid::WhpPartition;
    use crate::cpu_profile::test_cpuid::native;
    use crate::cpu_profile::test_cpuid::whp_partition;
    use virt::time_abi::identity::IDENTITY_MAX_LEAF;
    use virt::time_abi::rate::LAPIC_HZ_HYPERV;

    fn tsc(partition: &whp::Partition, vp: u32) -> u64 {
        partition.vp(vp).get_register(whp::Register64::Tsc).unwrap()
    }

    #[test]
    #[ignore = "requires WHP"]
    fn partition_meets_the_static_obligations() {
        let Some(WhpPartition {
            partition,
            cpu_profile,
            ..
        }) = whp_partition(4)
        else {
            return;
        };
        let started = std::time::Instant::now();
        check_native_sentinels(|function| native(&partition, function, 0)).unwrap();
        check_feature_banks(|function, index| native(&partition, function, index)).unwrap();
        println!("native checks: {} us", started.elapsed().as_micros());
        // WHP answers the whole identity range past the exits, and every
        // hypervisor signature base, with zeros.
        let bases = (0x4000_0100..=0x4000_ff00).step_by(0x100);
        for function in (IDENTITY_MAX_LEAF + 1..=0x4000_00ff).chain(bases) {
            assert_eq!(
                native(&partition, function, 0).unwrap(),
                [0; 4],
                "{function:#x}"
            );
        }
        check_unscaled(
            partition.tsc_frequency().unwrap(),
            whp::capabilities::processor_clock_frequency().unwrap(),
        )
        .unwrap();
        assert_eq!(partition.apic_frequency().unwrap(), LAPIC_HZ_HYPERV);
        let exits = partition.extended_vm_exits().unwrap();
        assert!(exits.is_set(WHV_EXTENDED_VM_EXITS::X64CpuidExit));
        assert!(exits.is_set(WHV_EXTENDED_VM_EXITS::X64MsrExit));
        assert!(
            partition
                .x64_msr_exit_bitmap()
                .unwrap()
                .is_set(WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs)
        );
        println!(
            "tsc_hz {} bank1 {:#x} native 0x80000007 {:#x?}",
            partition.tsc_frequency().unwrap(),
            cpu_profile.features_bank1,
            native(&partition, 0x8000_0007, 0).unwrap()
        );
    }

    #[test]
    #[ignore = "requires WHP"]
    fn time_suspension_is_idempotent() {
        // The preflight probe and the synchronized set both suspend time, and
        // a fresh partition's time is frozen until a VP first runs.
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

    #[test]
    #[ignore = "requires WHP"]
    fn synchronized_set_is_exact_while_suspended() {
        for vp_count in [1, 2, 4, 8] {
            let Some(WhpPartition { partition, .. }) = whp_partition(vp_count) else {
                return;
            };
            let hz = partition.tsc_frequency().unwrap();
            partition.resume_time().unwrap();
            for vp in 0..vp_count {
                partition
                    .vp(vp)
                    .set_register(whp::Register64::Tsc, 1_000_000 * u64::from(vp + 1))
                    .unwrap();
            }

            let started = std::time::Instant::now();
            partition.suspend_time().unwrap();
            let target = 0x1234_5678_9abc;
            for vp in 0..vp_count {
                partition
                    .vp(vp)
                    .set_register(whp::Register64::Tsc, target)
                    .unwrap();
            }
            let readback: Vec<_> = (0..vp_count)
                .map(|vp| (VpIndex::new(vp), tsc(&partition, vp)))
                .collect();
            check_readback(target, &readback).unwrap();
            let elapsed = started.elapsed();
            std::thread::sleep(std::time::Duration::from_millis(10));
            for vp in 0..vp_count {
                assert_eq!(tsc(&partition, vp), target, "VP {vp} moved while suspended");
            }
            partition.resume_time().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            // Time runs again without any VP run, from the target.
            let advanced = tsc(&partition, 0) - target;
            assert!(advanced >= hz / 100 && advanced < hz, "advanced {advanced}");
            println!(
                "{vp_count} VPs: suspend, write, and read back in {} us",
                elapsed.as_micros()
            );
        }
    }

    #[test]
    #[ignore = "requires WHP"]
    fn capture_anchor_pairs_within_the_bound() {
        let Some(WhpPartition { partition, .. }) = whp_partition(1) else {
            return;
        };
        partition.resume_time().unwrap();
        let bsp = partition.vp(0);
        let candidates: Vec<_> = (0..ANCHOR_ATTEMPTS)
            .map(|_| {
                let before = sample_host_time().unwrap();
                let tsc = bsp.get_register(whp::Register64::Tsc).unwrap();
                let after = sample_host_time().unwrap();
                AnchorCandidate { tsc, before, after }
            })
            .collect();
        let mut widths: Vec<u64> = candidates.iter().map(|c| c.width_ns()).collect();
        widths.sort_unstable();
        println!("bracket widths (ns): {widths:?}");
        let anchor = select_anchor(&candidates, MAX_ANCHOR_PAIRING_NS).unwrap();
        println!("pairing {} ns", anchor.pairing_ns);
    }

    #[test]
    #[ignore = "requires WHP"]
    fn guest_tsc_keeps_its_offset_from_the_host_tsc() {
        let Some(WhpPartition { partition, .. }) = whp_partition(1) else {
            return;
        };
        partition.resume_time().unwrap();
        let bsp = partition.vp(0);
        let search = OffsetSearch::at_rate(whp::capabilities::processor_clock_frequency().unwrap());
        let measure = || {
            GuestTscOffset::measure(search, || bsp.get_register(whp::Register64::Tsc))
                .unwrap()
                .unwrap()
                .offset
        };
        let first = measure();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let second = measure();
        println!("offsets: {first:x?}, {second:x?}");
        assert!(first.agrees_with(&second), "{first:x?} {second:x?}");
    }
}
