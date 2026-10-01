// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI on KVM, whose guest keeps time on the reference TSC page.
//!
//! Active only for partitions built with
//! [`TimeAbiConfig::ReferenceTime`](virt::time_abi::TimeAbiConfig::ReferenceTime),
//! which have the Hyper-V guest interface and a CPU profile:
//! [`super::cpu_profile`] programs the CPUID, the profile's identity leaves
//! ([`virt::time_abi::reftime`]) included, and KVM serves the Hyper-V
//! interface from them:
//!
//! - **Identity.** KVM's in-kernel Hyper-V emulation takes the Hyper-V
//!   leaves from the CPUID that OpenVMM programs. `KVM_CAP_HYPERV_ENFORCE_CPUID`,
//!   which the time ABI requires, makes every Hyper-V MSR and hypercall that the
//!   profile's privileges withhold raise #GP or fail, the reference counter
//!   included. The CPUID has no KVM signature, and
//!   `KVM_CAP_ENFORCE_PV_FEATURE_CPUID` makes KVM's paravirtual MSRs, the
//!   kvmclock MSRs among them, raise #GP too. The partition capabilities come
//!   from the CPUID, so the partition models Hyper-V (`hv1`) with its
//!   reference TSC page.
//! - **Reference TSC page.** KVM maintains the page from its master clock,
//!   which needs a TSC-stable host. Without it, KVM marks the page invalid,
//!   and a guest without the reference counter stops, so preflight requires
//!   `KVM_CLOCK_TSC_STABLE`.
//! - **Hidden MSRs.** An MSR filter denies `IA32_TSC_ADJUST`,
//!   `IA32_TSC_DEADLINE`, and the legacy P6 L2-cache MSRs, and the MSRs that
//!   the CPU profile pins, and `KVM_MSR_EXIT_REASON_FILTER` delivers their
//!   accesses to OpenVMM, where the hidden ones raise #GP: with their CPUID
//!   bits clear, KVM would still serve `IA32_TSC_ADJUST`, and would read
//!   `IA32_TSC_DEADLINE` as 0 and ignore writes; KVM serves reads of
//!   `MSR_IA32_BBL_CR_CTL3`, and OpenVMM stubs the other L2-cache MSRs for
//!   the PCAT BIOS. The filter leaves the Hyper-V range to KVM.
//! - **TSC writes.** The filter also denies guest writes of `IA32_TSC`,
//!   which raise #GP in OpenVMM: KVM would move that VP's TSC, and with it
//!   the time that the still valid page gives the guest. Reads stay with KVM.
//! - **LAPIC.** The in-kernel LAPIC timer counts KVM's fixed 1 GHz bus
//!   clock, which `HV_X64_MSR_APIC_FREQUENCY` reports.
//! - **Capture and restore.** KVM cannot freeze time, so its clock, the
//!   TSCs, and the LAPIC timers run through a capture: the capture anchor is
//!   a read of KVM's clock once the processors' state is saved, and the
//!   capture counts each saved LAPIC timer down to it. A restore writes one
//!   common TSC offset that makes every VP's TSC resume from the anchor's, and
//!   then sets KVM's clock to the anchor's reference time, which recomputes
//!   the page. The page lies in guest RAM, which the snapshot holds, and KVM
//!   increments the sequence number that it finds there when it rewrites the
//!   page, so the partition's saved state does not hold it.
//!
//! **Restore and the saved per-VP TSC.** A time ABI restore omits every VP's
//! saved TSC (core strips the `tsc` element before VP state restore), so no
//! host-initiated `IA32_TSC` write reaches KVM's TSC synchronization
//! heuristic. That heuristic treats a write within about a second of the TSC
//! KVM expects as a synchronization attempt and keeps its own offset; Linux
//! 6.6 applies it to the first write after vCPU creation too, which would
//! discard the saved TSC of a snapshot taken within about a second of the
//! guest's boot. Each vCPU instead keeps its creation-time offset until the
//! restore writes the common offset, before any VP runs, on every kernel. KVM
//! computes the LAPIC timer's TSC deadline when the LAPIC state is set, so the
//! restore orchestrator sets the LAPIC state again after the common offset.

use super::KvmPartitionInner;
use std::ops::RangeInclusive;
use virt::VpIndex;
use virt::time_abi::HostTimeSample;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::reftime::HostBracket;
use virt::time_abi::reftime::REFERENCE_TIME_UNIT_NS;
use virt::time_abi::reftime::ReferenceTimeAnchor;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::time_abi::reftime::ReferenceTimeBasis;
use virt::time_abi::reftime::ReferenceTimeReading;
use virt::time_abi::reftime::ReferenceTimeResumed;
use virt::time_abi::reftime::ResumeFrom;
use virt::time_abi::reftime::invalidate_error;
use virt::time_abi::reftime::set_error;
use virt::x86::MsrError;

/// `IA32_TSC_ADJUST`, which the time ABI hides.
const MSR_IA32_TSC_ADJUST: u32 = 0x3b;

/// `IA32_TSC_DEADLINE`, which the time ABI hides.
const MSR_IA32_TSC_DEADLINE: u32 = 0x6e0;

/// The TSC MSRs that the time ABI hides; they raise #GP.
const HIDDEN_TSC_MSRS: [u32; 2] = [MSR_IA32_TSC_ADJUST, MSR_IA32_TSC_DEADLINE];

/// The legacy P6 L2-cache MSRs that the backend stubs for Windows booting
/// from the PCAT BIOS (`MYSTERY_MSRS` in the parent module). No CPU profile
/// pins them and a microVM never probes them, so they raise #GP on a time
/// ABI partition, as on MSHV. KVM itself serves reads of `0x11e`
/// (`MSR_IA32_BBL_CR_CTL3`), so the filter denies them all.
const LEGACY_L2_CACHE_MSRS: [RangeInclusive<u32>; 4] =
    [0x88..=0x8a, 0x116..=0x116, 0x118..=0x11b, 0x11e..=0x11e];

/// Whether a guest access to `msr` raises #GP on a time ABI partition.
fn is_hidden_msr(msr: u32) -> bool {
    HIDDEN_TSC_MSRS.contains(&msr)
        || LEGACY_L2_CACHE_MSRS
            .iter()
            .any(|range| range.contains(&msr))
}

/// Returns the MSR filter ranges that deny every guest access to the hidden
/// TSC MSRs and the legacy L2-cache MSRs ([`is_hidden_msr`]), so they exit to
/// OpenVMM.
fn hidden_msr_filter() -> [kvm::MsrFilterRange; 6] {
    let [l2_a, l2_b, l2_c, l2_d] = LEGACY_L2_CACHE_MSRS;
    [
        kvm::MsrFilterRange::deny(MSR_IA32_TSC_ADJUST..=MSR_IA32_TSC_ADJUST),
        kvm::MsrFilterRange::deny(MSR_IA32_TSC_DEADLINE..=MSR_IA32_TSC_DEADLINE),
        kvm::MsrFilterRange::deny(l2_a),
        kvm::MsrFilterRange::deny(l2_b),
        kvm::MsrFilterRange::deny(l2_c),
        kvm::MsrFilterRange::deny(l2_d),
    ]
}

/// Returns a failure to build or check a time ABI partition
/// (`E_REFTIME_UNSUPPORTED`).
fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Fails unless KVM can build a time ABI partition with `hv_config`, which
/// needs the Hyper-V guest interface and `KVM_CAP_HYPERV_ENFORCE_CPUID`.
pub(crate) fn validate_partition(
    kvm: &kvm::Kvm,
    hv_config: Option<&virt::HvConfig>,
) -> Result<(), TimeAbiError> {
    if hv_config.is_none() {
        return Err(unsupported(
            "the time ABI requires the Hyper-V guest interface",
        ));
    }
    if !kvm
        .check_extension(kvm::KVM_CAP_HYPERV_ENFORCE_CPUID)
        .is_ok_and(|value| value > 0)
    {
        return Err(unsupported(
            "KVM lacks KVM_CAP_HYPERV_ENFORCE_CPUID (Linux 5.14 or later), without which it \
             would serve the Hyper-V MSRs that the profile withholds, the reference counter \
             included",
        ));
    }
    Ok(())
}

/// Returns the MSR filter ranges of a time ABI partition: deny the hidden
/// MSRs ([`hidden_msr_filter`]), guest writes of `IA32_TSC`, and
/// `profile`, the ranges of the MSRs that the CPU profile pins
/// ([`profile_msr_filter`](super::cpu_profile::profile_msr_filter)), so they
/// exit to OpenVMM.
fn reference_time_msr_filter(profile: &[kvm::MsrFilterRange]) -> Vec<kvm::MsrFilterRange> {
    let mut ranges = hidden_msr_filter().to_vec();
    ranges.push(kvm::MsrFilterRange {
        read: false,
        ..kvm::MsrFilterRange::deny(x86defs::X86X_MSR_TSC..=x86defs::X86X_MSR_TSC)
    });
    ranges.extend_from_slice(profile);
    ranges
}

/// Routes the MSRs of a time ABI partition to user space: user-space exits
/// for unknown and filtered MSRs, and one MSR filter that denies the
/// [`reference_time_msr_filter`] ranges. Every other MSR, the Hyper-V range
/// included, keeps its in-kernel handling.
pub(crate) fn install_reference_time_msr_filter(
    vm: &kvm::Partition,
    profile: &[kvm::MsrFilterRange],
) -> Result<(), TimeAbiError> {
    for (name, cap) in [
        (
            "KVM_CAP_X86_USER_SPACE_MSR",
            kvm::KVM_CAP_X86_USER_SPACE_MSR,
        ),
        ("KVM_CAP_X86_MSR_FILTER", kvm::KVM_CAP_X86_MSR_FILTER),
    ] {
        if !vm.check_extension(cap).is_ok_and(|value| value > 0) {
            return Err(unsupported(format!(
                "KVM lacks {name} (Linux 5.10 or later)"
            )));
        }
    }
    vm.enable_msr_exits(kvm::KVM_MSR_EXIT_REASON_UNKNOWN | kvm::KVM_MSR_EXIT_REASON_FILTER)
        .map_err(|err| unsupported(format!("cannot enable user-space MSR exits: {err:#}")))?;
    vm.set_msr_filter(true, &reference_time_msr_filter(profile))
        .map_err(|err| unsupported(format!("cannot install the MSR filter: {err:#}")))?;
    Ok(())
}

/// Fails with `E_REFTIME_CLOCK_UNSTABLE` unless KVM's clock of `vm` is
/// TSC-stable, which the reference TSC page needs.
///
/// KVM decides whether its clock is TSC-stable, whether it uses its master
/// clock, only once it has seen every vCPU's TSC, which it checks at the
/// first `KVM_RUN` or `KVM_SET_CLOCK`. Before any vCPU runs, `KVM_GET_CLOCK`
/// therefore never reports `KVM_CLOCK_TSC_STABLE`, so this sets the clock to
/// its own value first, which moves it back by the time between the two
/// calls, before the guest has read it.
fn check_clock_stable(vm: &kvm::Partition) -> Result<(), TimeAbiError> {
    let clock = vm
        .get_clock_ns()
        .map_err(|err| unsupported(format!("cannot read KVM's clock: {err:#}")))?;
    vm.set_clock_ns(clock.clock)
        .map_err(|err| unsupported(format!("cannot set KVM's clock: {err:#}")))?;
    let clock = vm
        .get_clock_ns()
        .map_err(|err| unsupported(format!("cannot read KVM's clock: {err:#}")))?;
    if clock.flags & kvm::KVM_CLOCK_TSC_STABLE == 0 {
        return Err(TimeAbiError::new(
            TimeAbiCode::ReftimeClockUnstable,
            format!(
                "KVM's clock is not TSC-stable (KVM_GET_CLOCK flags {:#x}): KVM would mark the \
                 reference TSC page invalid",
                clock.flags
            ),
        ));
    }
    Ok(())
}

/// The reference-time state of a KVM partition.
#[derive(Debug)]
pub(crate) struct KvmReferenceTime(());

impl KvmReferenceTime {
    /// Sets up the vCPUs of a new time ABI partition: KVM's paravirtual MSRs
    /// raise #GP.
    pub(crate) fn new(vm: &kvm::Partition, vcpus: &[u32]) -> Result<Self, TimeAbiError> {
        for &vcpu in vcpus {
            vm.vp(vcpu)
                .enable_enforce_pv_feature_cpuid()
                .map_err(|err| {
                    unsupported(format!(
                        "cannot hide KVM's paravirtual MSRs on vCPU {vcpu}: {err:#}"
                    ))
                })?;
        }
        Ok(Self(()))
    }

    /// Handles a guest read of `msr` that exited to user space. `None` means
    /// the MSR is not the time ABI's.
    pub(crate) fn read_msr(&self, vp: VpIndex, msr: u32) -> Option<Result<u64, MsrError>> {
        is_hidden_msr(msr).then(|| {
            tracelimit::info_ratelimited!(vp = vp.index(), msr, "hidden MSR read raises #GP");
            Err(MsrError::InvalidAccess)
        })
    }

    /// Handles a guest write of `value` to `msr` that exited to user space.
    /// `None` means the MSR is not the time ABI's.
    pub(crate) fn write_msr(
        &self,
        vp: VpIndex,
        msr: u32,
        value: u64,
    ) -> Option<Result<(), MsrError>> {
        if msr == x86defs::X86X_MSR_TSC {
            tracelimit::info_ratelimited!(
                vp = vp.index(),
                value,
                "reference time: guest TSC write raises #GP"
            );
            return Some(Err(MsrError::InvalidAccess));
        }
        is_hidden_msr(msr).then(|| {
            tracelimit::info_ratelimited!(
                vp = vp.index(),
                msr,
                value,
                "hidden MSR write raises #GP"
            );
            Err(MsrError::InvalidAccess)
        })
    }
}

impl ReferenceTimeBackend for KvmPartitionInner {
    /// Verifies that the partition models Hyper-V with its reference TSC page,
    /// that KVM enforces its Hyper-V CPUID, and that KVM's clock is
    /// TSC-stable ([`check_clock_stable`]), which the page needs.
    fn preflight(&self) -> Result<(), TimeAbiError> {
        if !self.caps.hv1 || !self.caps.hv1_reference_tsc_page {
            return Err(TimeAbiError::new(
                TimeAbiCode::ReftimeIdentity,
                "the partition's CPUID grants no Hyper-V reference TSC page",
            ));
        }
        if !self.hyperv_enforce_cpuid {
            return Err(unsupported(
                "KVM does not enforce the partition's Hyper-V CPUID",
            ));
        }
        check_clock_stable(&self.kvm)
    }

    /// The anchor is the read of KVM's clock, between two host clock reads:
    /// `R_c` is the clock in 100 ns units, rounded up as the partition's
    /// saved reference time is, and `T_c` is VP 0's TSC, read right after
    /// the clock. The TSC follows the clock by a `KVM_GET_MSRS` round trip,
    /// which no restore can tell from the time that the guest ran before the
    /// capture, so the anchor need not pair them more closely; the host TSC
    /// that `KVM_CLOCK_HOST_TSC` pairs with the clock gives the guest TSC
    /// only while the TSC is unscaled, which a restore at another rate ends.
    fn capture_anchor(&self) -> Result<ReferenceTimeAnchor, TimeAbiError> {
        let (clock, bracket) = HostBracket::around(|| self.kvm.get_clock_ns());
        let clock = clock.map_err(|err| set_error(format!("cannot read KVM's clock: {err:#}")))?;
        let bracket = bracket?;
        check_clock_flags(clock.flags, "at the capture anchor")?;
        let vp0 = self.vp_kvm(VpIndex::BSP);
        let tsc = guest_tsc(&vp0)?;
        let (host, pairing_ns) = bracket.midpoint();
        Ok(ReferenceTimeAnchor {
            reading: ReferenceTimeReading {
                reference_time: clock.clock.div_ceil(REFERENCE_TIME_UNIT_NS),
                host,
                pairing_ns,
            },
            tsc,
            tsc_hz: vp_tsc_hz(&vp0)?,
        })
    }

    /// Writes one common TSC offset that makes every VP's TSC run from `T_c`,
    /// computed from VP 0's TSC, so that it holds a scaled TSC too, after the
    /// rate hook's `KVM_SET_TSC_KHZ`, and reads every offset back. Then sets
    /// KVM's clock to `R_c`, which recomputes the page: that is the restore
    /// anchor. KVM increments the sequence number of the page that it finds
    /// in guest RAM when it rewrites it.
    fn resume_time(&self, from: &ResumeFrom) -> Result<ReferenceTimeResumed, TimeAbiError> {
        let vp0 = self.vp_kvm(VpIndex::BSP);
        if from.tsc_rate_offset_ppm != 0 {
            self.scale_tsc(from.tsc_rate_offset_ppm)?;
        }

        // The guest TSC is the scaled host TSC plus the offset, so VP 0's
        // TSC less its offset is the scaled host TSC, as of the read.
        let previous = vp0
            .tsc_offset()
            .map_err(|err| set_error(format!("cannot read VP 0's TSC offset: {err:#}")))?;
        let scaled_host_tsc = guest_tsc(&vp0)?.wrapping_sub(previous);
        let offset = from.tsc.wrapping_sub(scaled_host_tsc);
        let vps = || {
            self.vps.iter().map(|vp| {
                (
                    vp.vp_info().base.vp_index,
                    self.kvm.vp(vp.vp_info().apic_id),
                )
            })
        };
        for (vp_index, vp) in vps() {
            vp.set_tsc_offset(offset).map_err(|err| {
                set_error(format!(
                    "cannot set VP {}'s TSC offset to {offset:#x}: {err:#}",
                    vp_index.index()
                ))
            })?;
        }
        let readback = vps()
            .map(|(vp_index, vp)| {
                vp.tsc_offset()
                    .map(|value| (vp_index, value))
                    .map_err(|err| {
                        set_error(format!(
                            "cannot read back VP {}'s TSC offset: {err:#}",
                            vp_index.index()
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        check_offset_readback(offset, &readback)?;

        let clock_ns = from
            .reference_time
            .checked_mul(REFERENCE_TIME_UNIT_NS)
            .ok_or_else(|| {
                set_error(format!(
                    "reference time {} overflows KVM's clock",
                    from.reference_time
                ))
            })?;
        let (result, bracket) = HostBracket::around(|| self.kvm.set_clock_ns(clock_ns));
        result.map_err(|err| set_error(format!("cannot set KVM's clock: {err:#}")))?;
        let bracket = bracket?;
        let clock = self
            .kvm
            .get_clock_ns()
            .map_err(|err| set_error(format!("cannot read KVM's clock: {err:#}")))?;
        check_clock_flags(clock.flags, "after the restore")?;
        let tsc = guest_tsc(&vp0)?;
        if from.invalidate_page {
            self.invalidate_page()?;
        }
        let (host, pairing_ns) = bracket.midpoint();
        tracing::info!(
            reference_time = from.reference_time,
            tsc_target = from.tsc,
            offset = format_args!("{offset:#x}"),
            offset_change = offset.wrapping_sub(previous) as i64,
            vps = readback.len(),
            "reference time: TSCs and KVM's clock restarted from the capture anchor"
        );
        Ok(ReferenceTimeResumed {
            host,
            pairing_ns,
            tsc,
            tsc_hz: vp_tsc_hz(&vp0)?,
        })
    }

    /// Reads KVM's clock with host UTC, which `KVM_GET_CLOCK` pairs with it
    /// (`KVM_CLOCK_REALTIME`) while the clock is TSC-stable, and with host
    /// monotonic time, which two reads around it place.
    fn read_reference_time(&self) -> Result<ReferenceTimeReading, TimeAbiError> {
        let (clock, bracket) = HostBracket::around(|| self.kvm.get_clock_ns());
        let clock = clock.map_err(|err| set_error(format!("cannot read KVM's clock: {err:#}")))?;
        let bracket = bracket?;
        if clock.flags & kvm::KVM_CLOCK_REALTIME == 0 {
            return Err(TimeAbiError::new(
                TimeAbiCode::ReftimeClockUnstable,
                format!(
                    "KVM pairs its clock with host UTC only while it is TSC-stable \
                     (KVM_GET_CLOCK flags {:#x})",
                    clock.flags
                ),
            ));
        }
        let (middle, _) = bracket.midpoint();
        Ok(ReferenceTimeReading {
            reference_time: clock.clock / REFERENCE_TIME_UNIT_NS,
            host: HostTimeSample {
                utc_ns: clock.realtime,
                monotonic_ns: middle.monotonic_ns,
            },
            // Reference time counts KVM's clock in whole units.
            pairing_ns: REFERENCE_TIME_UNIT_NS,
        })
    }

    fn reference_basis(&self) -> Result<ReferenceTimeBasis, TimeAbiError> {
        Ok(ReferenceTimeBasis::HostRaw)
    }

    fn freezes_time(&self) -> bool {
        false
    }
}

impl KvmPartitionInner {
    /// The `invalidate-reference-page` test hook: leaves the guest's
    /// reference TSC page as KVM leaves one that it marks broken, invalid for
    /// good. A host write of `HV_X64_MSR_REFERENCE_TSC` without its enable bit
    /// stops KVM from maintaining the page, which the guest does not see
    /// until it reads the MSR again, and the page's sequence number in guest
    /// RAM becomes 0. The guest must have enabled the page (`E_TEST_HOOK`).
    fn invalidate_page(&self) -> Result<(), TimeAbiError> {
        let vp0 = self.vp_kvm(VpIndex::BSP);
        let mut value = [0];
        vp0.get_msrs(&[hvdef::HV_X64_MSR_REFERENCE_TSC], &mut value)
            .map_err(|err| invalidate_error(format!("cannot read the page's MSR: {err:#}")))?;
        let page = hvdef::HvRegisterReferenceTsc::from(value[0]);
        if !page.enable() {
            return Err(invalidate_error(
                "the guest has not enabled its reference TSC page",
            ));
        }
        vp0.set_msrs(&[(
            hvdef::HV_X64_MSR_REFERENCE_TSC,
            page.with_enable(false).into(),
        )])
        .map_err(|err| invalidate_error(format!("cannot disable the page: {err:#}")))?;
        let gpa = page.gpn() * hvdef::HV_PAGE_SIZE;
        self.gm.write_plain(gpa, &0_u32).map_err(|err| {
            invalidate_error(format!(
                "cannot zero the sequence number of the page at {gpa:#x}: {err}"
            ))
        })?;
        tracing::warn!(
            gpa = format_args!("{gpa:#x}"),
            "time ABI test hook: the reference TSC page is invalid"
        );
        Ok(())
    }

    /// Runs every vCPU's TSC at VP 0's rate offset by `ppm` ppm, the
    /// `dest-rate-offset-ppm` test hook, which needs a host that can scale the
    /// TSC (`E_TEST_HOOK`).
    fn scale_tsc(&self, ppm: i32) -> Result<(), TimeAbiError> {
        let hook_error = |message: String| TimeAbiError::new(TimeAbiCode::TestHook, message);
        if !self
            .kvm
            .check_extension(kvm::KVM_CAP_TSC_CONTROL)
            .is_ok_and(|value| value > 0)
        {
            return Err(hook_error(
                "dest-rate-offset-ppm needs KVM to scale the TSC (KVM_CAP_TSC_CONTROL)".into(),
            ));
        }
        let native_khz = vp_tsc_hz(&self.vp_kvm(VpIndex::BSP))? / 1000;
        let khz = u32::try_from(i128::from(native_khz) * (1_000_000 + i128::from(ppm)) / 1_000_000)
            .map_err(|_| hook_error(format!("a TSC rate of {native_khz} kHz {ppm:+} ppm")))?;
        for vp in &self.vps {
            self.kvm
                .vp(vp.vp_info().apic_id)
                .set_tsc_frequency_khz(khz)
                .map_err(|err| {
                    hook_error(format!(
                        "cannot run VP {}'s TSC at {khz} kHz: {err:#}",
                        vp.vp_info().base.vp_index.index()
                    ))
                })?;
        }
        tracing::warn!(
            native_khz,
            khz,
            ppm,
            "time ABI test hook: the guest TSC runs at another rate"
        );
        Ok(())
    }
}

/// Fails with `E_REFTIME_CLOCK_UNSTABLE` unless KVM's clock, whose
/// `KVM_GET_CLOCK` flags are `flags`, is TSC-stable, which the page needs.
fn check_clock_flags(flags: u32, when: &str) -> Result<(), TimeAbiError> {
    if flags & kvm::KVM_CLOCK_TSC_STABLE == 0 {
        return Err(TimeAbiError::new(
            TimeAbiCode::ReftimeClockUnstable,
            format!(
                "KVM's clock is not TSC-stable {when} (KVM_GET_CLOCK flags {flags:#x}): KVM \
                 marks the reference TSC page invalid"
            ),
        ));
    }
    Ok(())
}

/// Checks the read-back of the common TSC offset of a restore: every vCPU's
/// offset must be `offset` (`E_REFTIME_SET`).
fn check_offset_readback(offset: u64, readback: &[(VpIndex, u64)]) -> Result<(), TimeAbiError> {
    let mismatched: Vec<_> = readback
        .iter()
        .filter(|(_, value)| *value != offset)
        .map(|(vp, value)| format!("VP {}: {value:#x}", vp.index()))
        .collect();
    if !mismatched.is_empty() {
        return Err(set_error(format!(
            "KVM_VCPU_TSC_OFFSET read back differs from the common offset {offset:#x}: {}",
            mismatched.join(", ")
        )));
    }
    Ok(())
}

/// Reads `vp`'s TSC, which KVM computes for the instant of the read
/// (`E_REFTIME_SET`).
fn guest_tsc(vp: &kvm::Processor<'_>) -> Result<u64, TimeAbiError> {
    let mut tsc = [0];
    vp.get_msrs(&[x86defs::X86X_MSR_TSC], &mut tsc)
        .map_err(|err| set_error(format!("cannot read VP's TSC: {err:#}")))?;
    Ok(tsc[0])
}

/// Returns the rate, in Hz, at which `vp`'s TSC runs (`E_REFTIME_SET`).
fn vp_tsc_hz(vp: &kvm::Processor<'_>) -> Result<u64, TimeAbiError> {
    match vp.tsc_frequency() {
        Ok(Some(hz)) => Ok(hz),
        Ok(None) => Err(TimeAbiError::new(
            TimeAbiCode::ReftimeClockUnstable,
            "KVM reports no TSC frequency: the host TSC is unstable",
        )),
        Err(err) => Err(set_error(format!("KVM_GET_TSC_KHZ failed: {err:#}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::cpu_profile::profile_msr_filter;
    use cpu_profile::CpuVendor;
    use test_with_tracing::test;

    /// The MSRs that a time ABI partition hides.
    const HIDDEN_MSRS: [u32; 11] = [
        0x3b, 0x6e0, 0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e,
    ];

    /// Maps an MSR exit result to `Some(Ok(value))`, `Some(Err(()))` for #GP,
    /// or `None` when the time ABI does not handle the MSR.
    fn outcome<T>(result: Option<Result<T, MsrError>>) -> Option<Result<T, ()>> {
        result.map(|result| {
            result.map_err(|err| assert!(matches!(err, MsrError::InvalidAccess), "{err:?}"))
        })
    }

    #[test]
    fn legacy_l2_cache_msrs_are_the_legacy_stubs() {
        let hidden: Vec<u32> = LEGACY_L2_CACHE_MSRS.into_iter().flatten().collect();
        assert_eq!(hidden, super::super::MYSTERY_MSRS);
    }

    #[test]
    fn offset_readback_requires_every_vp() {
        let vps = |values: &[u64]| -> Vec<(VpIndex, u64)> {
            values
                .iter()
                .enumerate()
                .map(|(index, &value)| (VpIndex::new(index as u32), value))
                .collect()
        };
        check_offset_readback(7, &vps(&[7, 7, 7, 7])).unwrap();
        check_offset_readback(7, &[]).unwrap();
        let error = check_offset_readback(7, &vps(&[7, 8, 7, 9])).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeSet);
        assert!(error.message.contains("VP 1: 0x8"), "{}", error.message);
        assert!(error.message.contains("VP 3: 0x9"), "{}", error.message);
    }

    #[test]
    fn msr_exits_hide_the_tsc_msrs_and_leave_the_rest() {
        let reference_time = KvmReferenceTime(());
        let vp = VpIndex::new(1);
        for msr in HIDDEN_MSRS {
            assert_eq!(
                outcome(reference_time.read_msr(vp, msr)),
                Some(Err(())),
                "{msr:#x}"
            );
            assert_eq!(
                outcome(reference_time.write_msr(vp, msr, 0)),
                Some(Err(())),
                "{msr:#x}"
            );
        }
        // KVM serves the Hyper-V MSRs, and the CPU profile those that it pins.
        for msr in [
            0x4000_0000,
            0x4000_0020,
            0x4000_0021,
            0x4000_0022,
            0x4000_0100,
            0x87,
            0x8b,
            0xc001_0000,
            0xc001_1029,
        ] {
            assert_eq!(outcome(reference_time.read_msr(vp, msr)), None, "{msr:#x}");
            assert_eq!(
                outcome(reference_time.write_msr(vp, msr, 0)),
                None,
                "{msr:#x}"
            );
        }
        // A guest TSC write raises #GP; the filter leaves reads to KVM.
        assert_eq!(
            outcome(reference_time.write_msr(vp, 0x10, 1 << 40)),
            Some(Err(()))
        );
        assert_eq!(outcome(reference_time.read_msr(vp, 0x10)), None);
    }

    /// The filter denies the hidden MSRs, so they exit to OpenVMM, and guest
    /// writes of `IA32_TSC`, but not its reads, and leaves the Hyper-V range to
    /// KVM, which serves it from the profile's CPUID.
    #[test]
    fn msr_filter_leaves_the_hyperv_range_to_kvm() {
        for vendor in [CpuVendor::Amd, CpuVendor::Intel] {
            let ranges = reference_time_msr_filter(&profile_msr_filter(vendor));
            // KVM uses the first range that covers the MSR and the access.
            let denies = |msr: u32, write: bool| {
                ranges
                    .iter()
                    .find(|range| {
                        msr.wrapping_sub(range.base) < range.nmsrs
                            && if write { range.write } else { range.read }
                    })
                    .is_some_and(|range| {
                        let bit = msr - range.base;
                        range.bitmap[bit as usize / 8] & (1 << (bit % 8)) == 0
                    })
            };
            for msr in HIDDEN_MSRS {
                assert!(
                    denies(msr, false) && denies(msr, true),
                    "{vendor:?}: {msr:#x}"
                );
            }
            assert!(denies(0x10, true), "{vendor:?}: IA32_TSC writes");
            assert!(!denies(0x10, false), "{vendor:?}: IA32_TSC reads");
            assert!(ranges.len() <= kvm::KVM_MSR_FILTER_MAX_RANGES as usize);
            for range in &ranges {
                assert!(
                    range.base + range.nmsrs <= 0x4000_0000 || range.base > 0x4000_01ff,
                    "{vendor:?}: {:#x} + {}",
                    range.base,
                    range.nmsrs
                );
            }
        }
    }
}

/// Tests against the host's KVM.
#[cfg(test)]
mod kvm_tests {
    use super::*;
    use crate::arch::x86_64::cpu_profile::profile_msr_filter;
    use cpu_profile::CpuVendor;
    use test_with_tracing::test;

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn partitions_need_the_hyperv_interface() {
        let kvm = kvm::Kvm::new().unwrap();
        let error = validate_partition(&kvm, None).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        validate_partition(
            &kvm,
            Some(&virt::HvConfig {
                allow_device_assignment: false,
                vtl2: None,
            }),
        )
        .unwrap();
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn reference_time_msr_filter_installs() {
        let kvm = kvm::Kvm::new().unwrap();
        let vm = kvm.new_vm(kvm::VmType::Default).unwrap();
        for vendor in [CpuVendor::Amd, CpuVendor::Intel] {
            install_reference_time_msr_filter(&vm, &profile_msr_filter(vendor)).unwrap();
        }
    }

    /// On a host whose TSC is stable, KVM's clock is TSC-stable before any
    /// vCPU runs.
    #[test]
    #[ignore = "requires /dev/kvm on a host whose TSC is stable"]
    fn clock_is_stable_before_any_vcpu_runs() {
        for vp_count in [1, 4] {
            let kvm = kvm::Kvm::new().unwrap();
            let mut vm = kvm.new_vm(kvm::VmType::Default).unwrap();
            for vcpu in 0..vp_count {
                vm.add_vp(vcpu).unwrap();
            }
            check_clock_stable(&vm).unwrap();
        }
    }
}
