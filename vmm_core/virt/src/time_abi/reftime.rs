// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI's reference-time mode: its Hyper-V partition profile.
//!
//! A partition in this mode runs its guest on the hypervisor's own Hyper-V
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
//!
//! The CPU time bits and the CPU profile's MSR pinning apply as in the
//! raw-TSC mode.

use super::TimeAbiCode;
use super::TimeAbiError;
use super::identity;
use crate::CpuidLeaf;
use hvdef::HvPartitionPrivilege;
use hvdef::HvPartitionSyntheticProcessorFeatures;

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
/// `vp_count` VPs: those of the raw-TSC mode, with [`PRIVILEGES`] in leaf
/// `0x40000003`. Every VP sees the same values.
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

/// Returns the hypervisor leaves that the reference-time mode adds to the
/// effective CPUID of a VM with `vp_count` VPs
/// ([`cpu_profile::cpuid::effective_cpuid`](crate::cpu_profile::cpuid::effective_cpuid)):
/// the identity leaves, then the raw-TSC mode's explicit zero leaves, which
/// hide what the hypervisor would present beyond them.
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

/// The backend primitives of the reference-time mode, which a partition built
/// with [`TimeAbiConfig::ReferenceTime`](super::TimeAbiConfig::ReferenceTime)
/// implements ([`Partition::reference_time`](crate::Partition::reference_time)).
///
/// Every method is called with all VPs stopped.
pub trait ReferenceTimeBackend: Send + Sync {
    /// Verifies, once after the partition is built and before any VP runs,
    /// that the hypervisor serves the profile: that it presents the identity
    /// leaves, grants exactly [`PRIVILEGES`], and keeps a stable reference
    /// time. Fails with `E_REFTIME_UNSUPPORTED`, `E_REFTIME_IDENTITY`, or
    /// `E_REFTIME_CLOCK_UNSTABLE`.
    fn preflight(&self) -> Result<(), TimeAbiError>;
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
}
