// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI's reference time: its Hyper-V partition profile.
//!
//! A time ABI partition runs its guest on the hypervisor's own Hyper-V
//! reference TSC page. The hypervisor maintains the page and serves the
//! synthetic MSRs that [`PRIVILEGES`] grant, and raises #GP on every other
//! synthetic MSR, the reference counter included, so that the page is the
//! guest's only clock. OpenVMM fixes the identity leaves
//! ([`identity_cpuid_leaves`]) on every backend, whatever the hypervisor
//! would present.
//!
//! The profile's MSR policy:
//!
//! | MSR | Name | Guest access |
//! | --- | --- | --- |
//! | `0x40000000` | Guest OS ID | Read and write |
//! | `0x40000001` | Hypercall | Read and write |
//! | `0x40000002` | VP index | Read |
//! | `0x40000021` | Reference TSC | Read and write: the page's address and enable bit |
//! | `0x40000022` | TSC frequency | Read |
//! | `0x40000023` | APIC frequency | Read |
//! | `0x40000020` | Reference counter | #GP |
//! | Any other MSR from `0x40000000` to `0x400001ff` | | #GP |
//! | `0x10` | `IA32_TSC` | Read. A write raises #GP on KVM and WHP; on MSHV, it invalidates the page for good |
//! | `0x3b` | `IA32_TSC_ADJUST` | #GP |
//! | `0x6e0` | `IA32_TSC_DEADLINE` | #GP |
//!
//! A guest write of `IA32_TSC` would move that processor's TSC under the
//! page: MSHV and WHP would then invalidate the page for good, and KVM would
//! keep it valid with its time jumped, which the guest could not detect. KVM
//! and WHP therefore reject the write. MSHV's hypervisor offers no intercept
//! of it, so there the write invalidates the page, and a guest whose only
//! clock is the page fails at its next clock read instead of keeping wrong
//! time.
//!
//! The CPU time bits and the CPU profile's MSR pinning apply too.
//!
//! A time ABI snapshot holds guest time as of its capture anchor, the
//! instant at which guest time stopped: the TSCs, the LAPIC timers, and
//! reference time `R_c`. A restore resumes each from there, and the
//! hypervisor computes the page for its own TSC rate, so the guest sees the
//! downtime as a pause, which the restore packet reports. The backend
//! primitives ([`ReferenceTimeBackend`]) take the capture anchor, restart
//! reference time from it, and pair reference time with host UTC for time
//! samples. A backend whose freeze of partition time stops reference time
//! (MSHV and WHP) dates each freeze that the partition unit makes
//! ([`FreezeDate`]), which anchors a capture that follows it.

use super::TimeAbiCode;
use super::TimeAbiError;
use super::host::HostTimeSample;
use super::host::sample_host_time;
use super::identity;
use crate::CpuidLeaf;
use hvdef::HvPartitionPrivilege;
use hvdef::HvPartitionSyntheticProcessorFeatures;
use parking_lot::Mutex;

/// The synthetic MSRs of the Hyper-V interface. The hypervisor serves those
/// that [`PRIVILEGES`] grant, and raises #GP on every other one.
pub const IDENTITY_MSR_RANGE: std::ops::RangeInclusive<u32> = 0x4000_0000..=0x4000_01ff;

/// The privileges of the profile, `0xa60`: the hypercall MSRs, the VP index,
/// the reference TSC page, and the frequency MSRs. Linux recognizes Hyper-V
/// only with the first two.
pub const PRIVILEGES: HvPartitionPrivilege = HvPartitionPrivilege::new()
    .with_access_hypercall_msrs(true)
    .with_access_vp_index(true)
    .with_access_partition_reference_tsc(true)
    .with_access_frequency_msrs(true);

/// Returns the synthetic processor features with which MSHV and WHP grant
/// `privileges`: the hypervisor-present and `Hv#1` features, and the access
/// feature of each privilege.
///
/// Their feature bank encodes the privileges differently from leaf
/// `0x40000003`: for [`PRIVILEGES`], it is `0xb83`. Fails with
/// `E_REFTIME_UNSUPPORTED` for a privilege that has no access feature.
pub fn synthetic_features(
    privileges: HvPartitionPrivilege,
) -> Result<HvPartitionSyntheticProcessorFeatures, TimeAbiError> {
    // The privileges that have an access feature.
    let mapped = HvPartitionPrivilege::new()
        .with_access_vp_runtime_msr(true)
        .with_access_partition_reference_counter(true)
        .with_access_synic_msrs(true)
        .with_access_synthetic_timer_msrs(true)
        .with_access_apic_msrs(true)
        .with_access_hypercall_msrs(true)
        .with_access_vp_index(true)
        .with_access_partition_reference_tsc(true)
        .with_access_guest_idle_msr(true)
        .with_access_frequency_msrs(true);
    let unmapped = u64::from(privileges) & !u64::from(mapped);
    if unmapped != 0 {
        return Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            format!("privileges {unmapped:#x} have no synthetic processor feature"),
        ));
    }
    Ok(HvPartitionSyntheticProcessorFeatures::new()
        .with_hypervisor_present(true)
        .with_hv1(true)
        .with_access_vp_run_time_reg(privileges.access_vp_runtime_msr())
        .with_access_partition_reference_counter(privileges.access_partition_reference_counter())
        .with_access_synic_regs(privileges.access_synic_msrs())
        .with_access_synthetic_timer_regs(privileges.access_synthetic_timer_msrs())
        .with_access_intr_ctrl_regs(privileges.access_apic_msrs())
        .with_access_hypercall_regs(privileges.access_hypercall_msrs())
        .with_access_vp_index(privileges.access_vp_index())
        .with_access_partition_reference_tsc(privileges.access_partition_reference_tsc())
        .with_access_guest_idle_reg(privileges.access_guest_idle_msr())
        .with_access_frequency_regs(privileges.access_frequency_msrs()))
}

/// Returns the six identity leaves `0x40000000..=0x40000005` of a VM with
/// `vp_count` VPs, with [`PRIVILEGES`] in leaf `0x40000003`. Every VP sees the
/// same values.
pub fn identity_cpuid_leaves(vp_count: u32) -> [CpuidLeaf; 6] {
    let [ebx, ecx, edx] = identity::VENDOR_SIGNATURE;
    let privileges = u64::from(PRIVILEGES);
    [
        CpuidLeaf::new(0x4000_0000, [identity::IDENTITY_MAX_LEAF, ebx, ecx, edx]),
        CpuidLeaf::new(0x4000_0001, [identity::INTERFACE_SIGNATURE, 0, 0, 0]),
        CpuidLeaf::new(
            0x4000_0002,
            [
                identity::NVX_BUILD_SIGNATURE,
                identity::TIME_ABI_VERSION_EBX,
                0,
                0,
            ],
        ),
        CpuidLeaf::new(
            0x4000_0003,
            [
                privileges as u32,
                (privileges >> 32) as u32,
                0,
                identity::FEATURES_EDX,
            ],
        ),
        CpuidLeaf::new(0x4000_0004, [0, identity::SPINLOCK_RETRIES_EBX, 0, 0]),
        CpuidLeaf::new(0x4000_0005, [vp_count, vp_count, 0, 0]),
    ]
}

/// Returns the hypervisor leaves that the time ABI adds to the effective
/// CPUID of a VM with `vp_count` VPs
/// ([`cpu_profile::cpuid::effective_cpuid`](crate::cpu_profile::cpuid::effective_cpuid)):
/// the identity leaves, then the explicit zero leaves, which hide what the
/// hypervisor would present beyond them.
pub fn hypervisor_cpuid_leaves(vp_count: u32) -> Vec<CpuidLeaf> {
    identity_cpuid_leaves(vp_count)
        .into_iter()
        .chain(identity::identity_zero_cpuid_leaves())
        .collect()
}

/// Checks the identity leaves that a VP sees: the six leaves exactly, and
/// the explicit zero leaves. `cpuid` returns a VP's view of a leaf. Fails
/// with `E_REFTIME_IDENTITY`.
pub fn check_identity(
    cpuid: &mut dyn FnMut(u32, u32) -> [u32; 4],
    vp_count: u32,
) -> Result<(), TimeAbiError> {
    for leaf in hypervisor_cpuid_leaves(vp_count) {
        let actual = cpuid(leaf.function, 0);
        if actual != leaf.result {
            return Err(TimeAbiError::new(
                TimeAbiCode::ReftimeIdentity,
                format!(
                    "CPUID {:#x} is {actual:#x?}, expected {:#x?}",
                    leaf.function, leaf.result
                ),
            ));
        }
    }
    Ok(())
}

/// Host clock reads right before and right after a call into a backend, which
/// date what the call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBracket {
    /// The host clocks right before the call.
    pub before: HostTimeSample,
    /// The host clocks right after it.
    pub after: HostTimeSample,
}

impl HostBracket {
    /// Calls `call` between two host clock reads, and returns its result with
    /// the reads, or with their failure.
    pub fn around<T>(call: impl FnOnce() -> T) -> (T, Result<Self, TimeAbiError>) {
        let before = sample_host_time();
        let result = call();
        let after = sample_host_time();
        let bracket = before.and_then(|before| {
            Ok(Self {
                before,
                after: after?,
            })
        });
        (result, bracket)
    }

    /// Returns the host monotonic time that the call took, in nanoseconds.
    pub fn width_ns(&self) -> u64 {
        self.after
            .monotonic_ns
            .saturating_sub(self.before.monotonic_ns)
    }

    /// Returns the host time at the middle of the call, and the most that the
    /// instant of what the call did can be from it, in nanoseconds. UTC
    /// follows the monotonic clock from the first read, so that a step of host
    /// UTC during the call does not move the middle.
    pub fn midpoint(&self) -> (HostTimeSample, u64) {
        let half = self.width_ns() / 2;
        (
            HostTimeSample {
                utc_ns: self.before.utc_ns.saturating_add(half),
                monotonic_ns: self.before.monotonic_ns + half,
            },
            self.width_ns().div_ceil(2),
        )
    }
}

/// Reference time read with the host time of the instant of the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTimeReading {
    /// Reference time, in 100 ns units.
    pub reference_time: u64,
    /// Host UTC and host monotonic time at the instant of `reference_time`.
    pub host: HostTimeSample,
    /// The most that the instants of `reference_time` and `host` can differ,
    /// in nanoseconds.
    pub pairing_ns: u64,
}

/// The unit of reference time, in nanoseconds.
pub const REFERENCE_TIME_UNIT_NS: u64 = 100;

/// How many bracketed reads of reference time [`tightest_reading`] tries.
const READING_ATTEMPTS: usize = 16;

/// A bracketed read this tight, in nanoseconds, ends [`tightest_reading`]'s
/// attempts early.
const READING_TARGET_NS: u64 = 1_000;

/// Reads reference time with `read` between two host clock reads, up to 16
/// times, and returns the tightest reading: one whose host time is the middle
/// of its bracket, and whose pairing is half the bracket, plus the unit of
/// reference time, since reference time reads the same throughout a unit.
///
/// It serves a backend that reads reference time through a call that host
/// time can only bracket (MSHV and WHP).
pub fn tightest_reading(
    mut read: impl FnMut() -> Result<u64, TimeAbiError>,
) -> Result<ReferenceTimeReading, TimeAbiError> {
    let mut tightest: Option<(u64, HostBracket)> = None;
    for _ in 0..READING_ATTEMPTS {
        let (reference_time, bracket) = HostBracket::around(&mut read);
        let (reference_time, bracket) = (reference_time?, bracket?);
        if tightest.is_none_or(|(_, tightest)| bracket.width_ns() < tightest.width_ns()) {
            tightest = Some((reference_time, bracket));
        }
        if bracket.width_ns() <= READING_TARGET_NS {
            break;
        }
    }
    let (reference_time, bracket) = tightest.expect("at least one attempt");
    let (host, pairing_ns) = bracket.midpoint();
    Ok(ReferenceTimeReading {
        reference_time,
        host,
        pairing_ns: pairing_ns + REFERENCE_TIME_UNIT_NS,
    })
}

/// The capture anchor of the time ABI: the instant at which guest time
/// stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTimeAnchor {
    /// `R_c`, reference time at the anchor, with the anchor's host time.
    pub reading: ReferenceTimeReading,
    /// `T_c`, VP 0's TSC at the anchor.
    pub tsc: u64,
    /// The rate, in Hz, at which the guest TSC ran up to the anchor, on this
    /// host.
    pub tsc_hz: u64,
}

/// What [`ReferenceTimeBackend::resume_time`] restarts reference time from:
/// a capture anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeFrom {
    /// `R_c`, reference time at the capture anchor, in 100 ns units.
    pub reference_time: u64,
    /// `T_c`, VP 0's TSC at the capture anchor.
    pub tsc: u64,
    /// The `dest-rate-offset-ppm` test hook: run the guest TSC at the native
    /// rate offset by this many ppm, which only a KVM backend that can scale
    /// the TSC can do; 0 runs it at the native rate.
    pub tsc_rate_offset_ppm: i32,
    /// The `invalidate-reference-page` test hook: once reference time
    /// restarts, invalidate the guest's reference TSC page for good, so that
    /// the guest's next clock read finds it invalid.
    pub invalidate_page: bool,
}

/// The restore anchor of the time ABI: the instant at which reference time
/// restarted from `R_c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTimeResumed {
    /// The host time of the restore anchor.
    pub host: HostTimeSample,
    /// The most that the anchor's instant can be from `host`, in
    /// nanoseconds.
    pub pairing_ns: u64,
    /// VP 0's TSC, read right after reference time restarted, from which a
    /// restored LAPIC timer counts the time that has run since.
    pub tsc: u64,
    /// The rate, in Hz, at which the guest TSC runs from then on.
    pub tsc_hz: u64,
}

/// What a partition's reference time counts, which bounds how far the
/// correction of a time sample can be from the rate at which host UTC runs
/// against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceTimeBasis {
    /// The host kernel's raw monotonic clock, which counts the clocksource of
    /// host UTC without its correction: KVM's clock, while it is stable.
    HostRaw,
    /// The hypervisor's reference time, which counts the TSC at the
    /// hypervisor's rate, `tsc_hz`: MSHV and WHP.
    Hypervisor {
        /// The hypervisor's TSC rate, in Hz.
        tsc_hz: u64,
    },
}

/// Returns a failure to read or set a partition's reference time
/// (`E_REFTIME_SET`).
pub fn set_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeSet, message)
}

/// The TSC cycles by which a backend moves VP 0's TSC to invalidate the
/// reference TSC page for the `invalidate-reference-page` test hook: 2^40,
/// minutes at any plausible rate, so that a page that stayed valid would
/// show the jump.
pub const INVALIDATE_TSC_STEP: u64 = 1 << 40;

/// Returns a failure of the `invalidate-reference-page` test hook
/// (`E_TEST_HOOK`).
pub fn invalidate_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::TestHook, message)
}

/// The freeze of partition time that the partition unit made last, dated, on
/// a backend whose freeze stops reference time (MSHV and WHP), which is the
/// capture anchor of a capture that follows it.
///
/// The backend records the host clock reads around each call that freezes
/// running time ([`Self::froze`]), and forgets them when time runs again
/// ([`Self::thawed`]), so that a capture finds the freeze that stopped the
/// time that it saves.
#[derive(Debug, Default)]
pub struct FreezeDate(Mutex<Option<Result<HostBracket, TimeAbiError>>>);

impl FreezeDate {
    /// Records `bracket`, the host clock reads around a call that froze
    /// running partition time, or their failure.
    pub fn froze(&self, bracket: Result<HostBracket, TimeAbiError>) {
        *self.0.lock() = Some(bracket);
    }

    /// Forgets the last freeze: partition time runs again.
    pub fn thawed(&self) {
        *self.0.lock() = None;
    }

    /// Returns the host clock reads around the freeze that stopped partition
    /// time, which holds still (`E_REFTIME_SET` if time runs, or if a freeze
    /// that the partition unit did not make stopped it, such as the one of a
    /// new partition).
    pub fn get(&self) -> Result<HostBracket, TimeAbiError> {
        self.0.lock().clone().unwrap_or_else(|| {
            Err(set_error(
                "partition time was not stopped by a freeze of the partition unit",
            ))
        })
    }
}

/// The backend primitives of the time ABI, which a partition built with
/// [`TimeAbiConfig::ReferenceTime`](super::TimeAbiConfig::ReferenceTime)
/// implements ([`Partition::reference_time`](crate::Partition::reference_time)).
///
/// Every method but [`Self::read_reference_time`] is called with all VPs
/// stopped.
pub trait ReferenceTimeBackend: Send + Sync {
    /// Verifies, once after the partition is built and before any VP runs,
    /// that the hypervisor serves the profile: that it presents the identity
    /// leaves, grants exactly [`PRIVILEGES`], and keeps a stable reference
    /// time. Fails with `E_REFTIME_UNSUPPORTED`, `E_REFTIME_IDENTITY`, or
    /// `E_REFTIME_CLOCK_UNSTABLE`.
    fn preflight(&self) -> Result<(), TimeAbiError>;

    /// Takes the capture anchor of a capture, once the processors' state is
    /// saved, before the memory is. Fails with `E_REFTIME_SET`.
    ///
    /// On a backend whose partition unit freezes partition time when it stops
    /// the VPs (MSHV and WHP), the anchor is that freeze ([`FreezeDate`]):
    /// `R_c` and `T_c` are the frozen reference time and VP 0's frozen TSC.
    /// On one whose time runs through the save (KVM), the anchor is now, so
    /// that every saved LAPIC count precedes it.
    fn capture_anchor(&self) -> Result<ReferenceTimeAnchor, TimeAbiError> {
        Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            "this backend cannot capture reference time",
        ))
    }

    /// Restarts reference time from the capture anchor `from`, with every
    /// VP stopped, after a restore of the partition's saved state, or after a
    /// capture that rolls back from after its anchor, and returns the restore
    /// anchor. Fails with `E_REFTIME_SET`, or `E_TEST_HOOK` for a rate hook
    /// that the backend cannot apply.
    ///
    /// Each VP's TSC resumes from its value at the capture anchor, and
    /// reference time from `R_c`. A backend that freezes partition time
    /// (MSHV and WHP) holds both as of the anchor already, which a restore
    /// sets while time is frozen, and thaws partition time: the thaw is the
    /// restore anchor. One whose time runs (KVM) writes one common TSC offset
    /// that makes every VP's TSC run from `T_c`, and then sets its clock to
    /// `R_c`, which is the restore anchor.
    ///
    /// With [`ResumeFrom::invalidate_page`], the backend then invalidates the
    /// guest's reference TSC page for good: MSHV and WHP by writing VP 0's
    /// TSC while partition time runs, KVM by no longer maintaining the page,
    /// whose sequence number it zeroes in guest RAM. A guest that has not
    /// enabled the page fails it with `E_TEST_HOOK`.
    fn resume_time(&self, from: &ResumeFrom) -> Result<ReferenceTimeResumed, TimeAbiError> {
        let _ = from;
        Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            "this backend cannot restore reference time",
        ))
    }

    /// Reads reference time with host time, for a time sample, while the VPs
    /// may run. Fails with `E_REFTIME_SET`.
    fn read_reference_time(&self) -> Result<ReferenceTimeReading, TimeAbiError> {
        Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            "this backend cannot pair reference time with host time",
        ))
    }

    /// Returns what the partition's reference time counts.
    fn reference_basis(&self) -> Result<ReferenceTimeBasis, TimeAbiError> {
        Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            "this backend cannot pair reference time with host time",
        ))
    }

    /// Returns whether partition time stands still while the partition unit
    /// has stopped the VPs (MSHV and WHP): a save then holds every LAPIC
    /// timer as of the capture anchor, and a restore sets each while time is
    /// frozen. Otherwise (KVM), time runs through a capture, which counts each
    /// saved timer down to the anchor, and through a restore, which sets each
    /// timer again once reference time restarts.
    fn freezes_time(&self) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CpuidLeafSet;
    use crate::x86::X86PartitionCapabilities;
    use vm_topology::processor::TopologyBuilder;
    use vm_topology::processor::x86::X2ApicState;

    #[test]
    fn the_privileges_map_to_the_synthetic_feature_bank() {
        assert_eq!(u64::from(synthetic_features(PRIVILEGES).unwrap()), 0xb83);
        // Each privilege maps to its own access feature.
        let all = HvPartitionPrivilege::new()
            .with_access_vp_runtime_msr(true)
            .with_access_partition_reference_counter(true)
            .with_access_synic_msrs(true)
            .with_access_synthetic_timer_msrs(true)
            .with_access_apic_msrs(true)
            .with_access_guest_idle_msr(true);
        let features = synthetic_features(all).unwrap();
        assert_eq!(
            u64::from(features),
            u64::from(
                HvPartitionSyntheticProcessorFeatures::new()
                    .with_hypervisor_present(true)
                    .with_hv1(true)
                    .with_access_vp_run_time_reg(true)
                    .with_access_partition_reference_counter(true)
                    .with_access_synic_regs(true)
                    .with_access_synthetic_timer_regs(true)
                    .with_access_intr_ctrl_regs(true)
                    .with_access_guest_idle_reg(true)
            )
        );
    }

    #[test]
    fn a_privilege_without_a_synthetic_feature_is_unsupported() {
        let error =
            synthetic_features(PRIVILEGES.with_access_tsc_invariant_controls(true)).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        assert!(error.message.contains("0x8000"), "{}", error.message);
    }

    /// The identity leaves make a partition `hv1` with the reference TSC page,
    /// so that its saved state holds reference time and the page MSR, and
    /// grant nothing else.
    #[test]
    fn the_identity_leaves_give_hv1_with_the_reference_tsc_page() {
        let topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(2)
            .unwrap();
        let mut leaves = hypervisor_cpuid_leaves(2);
        // The CPU time bits set the hypervisor bit, and the topology needs
        // x2APIC.
        leaves.push(CpuidLeaf::new(0, [1, 0, 0, 0]));
        leaves.push(CpuidLeaf::new(1, [0, 0, (1 << 31) | (1 << 21), 0]));
        let cpuid = CpuidLeafSet::new(leaves);
        let mut lookup = |leaf, subleaf| cpuid.result(leaf, subleaf, &[0; 4]);
        let caps = X86PartitionCapabilities::from_cpuid(&topology, &mut lookup).unwrap();
        assert!(caps.hv1);
        assert!(caps.hv1_reference_tsc_page);
        let [eax, ebx, ..] = cpuid.result(0x4000_0003, 0, &[0; 4]);
        assert_eq!(
            u64::from(eax) | (u64::from(ebx) << 32),
            u64::from(PRIVILEGES)
        );
    }

    #[test]
    fn identity_checks_reject_another_view() {
        let leaves = CpuidLeafSet::new(hypervisor_cpuid_leaves(4));
        let mut view = |leaf, subleaf| leaves.result(leaf, subleaf, &[0; 4]);
        check_identity(&mut view, 4).unwrap();

        // The hypervisor's own leaves, as MSHV presents them without the
        // results: another highest leaf and its hardware features.
        let mut native = |leaf, subleaf| match leaf {
            0x4000_0000 => [0x4000_0006, 0x7263_694d, 0x666f_736f, 0x7648_2074],
            0x4000_0006 => [0x40e, 0, 0, 0],
            _ => leaves.result(leaf, subleaf, &[0; 4]),
        };
        let error = check_identity(&mut native, 4).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);
        assert!(error.message.contains("0x40000000"), "{}", error.message);

        // Another VP count.
        let error = check_identity(&mut view, 2).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);
        assert!(error.message.contains("0x40000005"), "{}", error.message);
    }

    // Test: Take the middle of a call's bracket of host clock reads, across
    //       which host UTC stepped by 7 µs more than the call took.
    // Expected: The middle is half the monotonic width after the first read,
    //       on both clocks, so the step does not move it, and the pairing
    //       bound is half the width, rounded up.
    #[test]
    fn a_bracket_dates_its_call_at_its_middle() {
        let bracket = HostBracket {
            before: HostTimeSample {
                utc_ns: 1_000,
                monotonic_ns: 500,
            },
            after: HostTimeSample {
                utc_ns: 9_001,
                monotonic_ns: 1_501,
            },
        };
        assert_eq!(bracket.width_ns(), 1_001);
        assert_eq!(
            bracket.midpoint(),
            (
                HostTimeSample {
                    utc_ns: 1_500,
                    monotonic_ns: 1_000,
                },
                501
            )
        );
    }

    // Test: Read reference time where the first three reads are slow, then
    //       one that fails.
    // Expected: The reading is a later, tight one, whose pairing covers half
    //       its bracket and a unit of reference time; a failed read fails
    //       the reading.
    #[test]
    fn the_tightest_bracketed_reading_wins() {
        let mut reads = 0;
        let reading = tightest_reading(|| {
            reads += 1;
            if reads <= 3 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Ok(reads)
        })
        .unwrap();
        assert!(reading.reference_time > 3, "{reading:?}");
        assert!(
            (REFERENCE_TIME_UNIT_NS..1_000_000).contains(&reading.pairing_ns),
            "{reading:?}"
        );

        let error = tightest_reading(|| Err(set_error("no clock"))).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeSet);
    }

    // Test: Ask a partition's freeze date for the capture anchor before any
    //       freeze, after a dated freeze, after the thaw, and after a freeze
    //       whose host clock reads failed.
    // Expected: Only the dated freeze, while it holds, gives the anchor's
    //       reads; otherwise the capture fails with E_REFTIME_SET, or with the
    //       reads' failure.
    #[test]
    fn a_capture_finds_the_freeze_that_holds() {
        let date = FreezeDate::default();
        assert_eq!(date.get().unwrap_err().code, TimeAbiCode::ReftimeSet);
        let bracket = HostBracket {
            before: HostTimeSample {
                utc_ns: 10,
                monotonic_ns: 20,
            },
            after: HostTimeSample {
                utc_ns: 30,
                monotonic_ns: 40,
            },
        };
        date.froze(Ok(bracket));
        assert_eq!(date.get().unwrap(), bracket);
        date.thawed();
        assert_eq!(date.get().unwrap_err().code, TimeAbiCode::ReftimeSet);
        date.froze(Err(TimeAbiError::new(
            TimeAbiCode::HostIdentity,
            "no host clock",
        )));
        assert_eq!(date.get().unwrap_err().code, TimeAbiCode::HostIdentity);
    }
}
