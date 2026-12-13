// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI's reference-time mode on KVM.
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
//!   which the mode requires, makes every Hyper-V MSR and hypercall that the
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
//!   `IA32_TSC_DEADLINE`, and the legacy P6 L2-cache MSRs, as in the raw-TSC
//!   mode ([`super::time_abi`]), and the MSRs that the CPU profile pins, and
//!   `KVM_MSR_EXIT_REASON_FILTER` delivers their accesses to OpenVMM, where
//!   the hidden ones raise #GP. The filter leaves the Hyper-V range to KVM.
//! - **LAPIC.** The in-kernel LAPIC timer counts KVM's fixed 1 GHz bus
//!   clock, which `HV_X64_MSR_APIC_FREQUENCY` reports.

use super::KvmPartitionInner;
use super::time_abi::hidden_msr_filter;
use super::time_abi::install_msr_filter;
use super::time_abi::is_hidden_msr;
use virt::VpIndex;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::x86::MsrError;

/// Returns a failure to build or check a reference-time partition
/// (`E_REFTIME_UNSUPPORTED`).
fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Fails unless KVM can build a reference-time partition with `hv_config`:
/// the mode needs the Hyper-V guest interface and
/// `KVM_CAP_HYPERV_ENFORCE_CPUID`.
pub(crate) fn validate_partition(
    kvm: &kvm::Kvm,
    hv_config: Option<&virt::HvConfig>,
) -> Result<(), TimeAbiError> {
    if hv_config.is_none() {
        return Err(unsupported(
            "the reference-time mode requires the Hyper-V guest interface",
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

/// Returns the MSR filter ranges of a reference-time partition: deny the
/// hidden MSRs ([`hidden_msr_filter`]) and `profile`, the ranges of the MSRs
/// that the CPU profile pins
/// ([`profile_msr_filter`](super::cpu_profile::profile_msr_filter)), so they
/// exit to OpenVMM.
fn reference_time_msr_filter(profile: &[kvm::MsrFilterRange]) -> Vec<kvm::MsrFilterRange> {
    let mut ranges = hidden_msr_filter().to_vec();
    ranges.extend_from_slice(profile);
    ranges
}

/// Routes the MSRs of a reference-time partition to user space: user-space
/// exits for unknown and filtered MSRs, and one MSR filter that denies the
/// [`reference_time_msr_filter`] ranges. Every other MSR, the Hyper-V range
/// included, keeps its in-kernel handling.
pub(crate) fn install_reference_time_msr_filter(
    vm: &kvm::Partition,
    profile: &[kvm::MsrFilterRange],
) -> Result<(), TimeAbiError> {
    install_msr_filter(vm, &reference_time_msr_filter(profile), unsupported)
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
    /// Sets up the vCPUs of a new partition for the reference-time mode:
    /// KVM's paravirtual MSRs raise #GP.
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

    fn freezes_time(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::cpu_profile::profile_msr_filter;
    use cpu_profile::CpuVendor;
    use test_with_tracing::test;

    /// The MSRs that a reference-time partition hides.
    const HIDDEN_MSRS: [u32; 11] = [
        0x3b, 0x6e0, 0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e,
    ];

    /// Maps an MSR exit result to `Some(Ok(value))`, `Some(Err(()))` for #GP,
    /// or `None` when the reference-time mode does not handle the MSR.
    fn outcome<T>(result: Option<Result<T, MsrError>>) -> Option<Result<T, ()>> {
        result.map(|result| {
            result.map_err(|err| assert!(matches!(err, MsrError::InvalidAccess), "{err:?}"))
        })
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
    }

    /// The filter denies the hidden MSRs, so they exit to OpenVMM, and leaves
    /// the Hyper-V range to KVM, which serves it from the profile's CPUID.
    #[test]
    fn msr_filter_leaves_the_hyperv_range_to_kvm() {
        for vendor in [CpuVendor::Amd, CpuVendor::Intel] {
            let ranges = reference_time_msr_filter(&profile_msr_filter(vendor));
            let denies = |msr: u32| {
                ranges.iter().any(|range| {
                    let bit = msr.wrapping_sub(range.base);
                    bit < range.nmsrs
                        && range.read
                        && range.write
                        && range.bitmap[bit as usize / 8] & (1 << (bit % 8)) == 0
                })
            };
            for msr in HIDDEN_MSRS {
                assert!(denies(msr), "{vendor:?}: {msr:#x}");
            }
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
