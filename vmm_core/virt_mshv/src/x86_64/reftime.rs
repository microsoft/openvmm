// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI's reference-time mode on MSHV.
//!
//! Active only for partitions built with
//! [`TimeAbiConfig::ReferenceTime`](virt::time_abi::TimeAbiConfig::ReferenceTime),
//! which have the Hyper-V guest interface and a CPU profile:
//! [`super::cpu_profile`] presents the CPUID, the profile's identity leaves
//! ([`virt::time_abi::reftime`]) included, and its processor features, and
//! the hypervisor serves the Hyper-V interface:
//!
//! - **Synthetic processor features.** The partition has exactly those of the
//!   profile's privileges ([`synthetic_features`]), so the hypervisor
//!   maintains the reference TSC page, serves the synthetic MSRs that the
//!   privileges grant, and raises #GP on every other synthetic MSR, the
//!   reference counter included.
//! - **Identity.** Under these features, the hypervisor presents hypervisor
//!   leaves of its own, `0x40000000` to `0x40000006`. The CPU profile
//!   registers the identity leaves and the explicit zero leaves over them,
//!   wherever VP 0's view differs, and preflight checks VP 0's view of them,
//!   and that VP 0 reads zero at sentinel leaves past them.
//! - **MSRs.** The hypervisor serves the Hyper-V MSRs, so no identity MSR is
//!   intercepted. The intercepts of the MSRs that the CPU profile pins arrive
//!   as in the raw-TSC mode ([`super::time_abi`]), and the profile's processor
//!   features hide `IA32_TSC_ADJUST` and the TSC-deadline timer.
//!
//! A guest probe verified these semantics, with the same synthetic processor
//! features and registered results, on Azure MSHV hosts, Intel and AMD, with
//! Linux 6.18.34.mshv3: the guest read the identity leaves exactly, its reads
//! of the reference counter raised #GP, and the page stayed valid while the
//! guest ran and across partition time freezes.

use super::cpu_profile::vp0_cpuid_entries;
use super::time_abi::PREFLIGHT_SENTINEL_LEAVES;
use crate::MshvPartition;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::reftime;
use virt::time_abi::reftime::ReferenceTimeBackend;

/// Returns a failure to build a reference-time partition
/// (`E_REFTIME_UNSUPPORTED`).
fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Returns a failure of the partition's identity (`E_REFTIME_IDENTITY`).
fn identity_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeIdentity, message)
}

/// Fails with `E_REFTIME_UNSUPPORTED` unless MSHV can build a reference-time
/// partition: one that is not isolated, has the Hyper-V guest interface, and
/// has no nested virtualization, whose synthetic processor features and MSR
/// policy would replace the profile's.
pub(super) fn validate_partition(
    isolation: virt::IsolationType,
    hv_configured: bool,
    nested_virt: bool,
) -> Result<(), TimeAbiError> {
    if isolation != virt::IsolationType::None {
        return Err(unsupported(format!(
            "the reference-time mode does not support {isolation:?} isolation"
        )));
    }
    if !hv_configured {
        return Err(unsupported(
            "the reference-time mode requires the Hyper-V guest interface",
        ));
    }
    if nested_virt {
        return Err(unsupported(
            "the reference-time mode does not support nested virtualization",
        ));
    }
    Ok(())
}

/// Returns the synthetic processor features of a reference-time partition:
/// those of the profile's privileges, `0xb83`.
pub(super) fn synthetic_features() -> Result<u64, TimeAbiError> {
    reftime::synthetic_features(reftime::PRIVILEGES).map(u64::from)
}

/// Checks VP 0's view of the hypervisor range, where `values` are VP 0's
/// results at the identity leaves and the explicit zero leaves of a VM with
/// `vp_count` VPs ([`reftime::hypervisor_cpuid_leaves`]), then at
/// [`PREFLIGHT_SENTINEL_LEAVES`]. Fails with `E_REFTIME_IDENTITY`.
fn check_hypervisor_leaves(values: &[[u32; 4]], vp_count: u32) -> Result<(), TimeAbiError> {
    let leaves = reftime::hypervisor_cpuid_leaves(vp_count);
    let (identity, sentinels) = values.split_at(leaves.len().min(values.len()));
    let view = CpuidLeafSet::new(
        leaves
            .iter()
            .zip(identity)
            .map(|(leaf, &result)| CpuidLeaf::new(leaf.function, result))
            .collect(),
    );
    reftime::check_identity(
        &mut |function, index| view.result(function, index, &[0; 4]),
        vp_count,
    )?;
    for (function, &actual) in PREFLIGHT_SENTINEL_LEAVES.iter().zip(sentinels) {
        if actual != [0; 4] {
            return Err(identity_error(format!(
                "VP 0 reads CPUID {function:#x} as {actual:#x?}, expected zero"
            )));
        }
    }
    Ok(())
}

impl ReferenceTimeBackend for MshvPartition {
    /// Verifies that the partition models Hyper-V with its reference TSC page,
    /// and that VP 0 reads the identity leaves exactly and zero at the
    /// sentinel leaves past them. The hypervisor maintains the page itself,
    /// so its reference time needs no check.
    fn preflight(&self) -> Result<(), TimeAbiError> {
        let bsp = self.inner.time_abi_bsp(TimeAbiCode::ReftimeIdentity)?;
        let caps = self.inner.caps();
        if !caps.hv1 || !caps.hv1_reference_tsc_page {
            return Err(identity_error(
                "the partition's capabilities lack the Hyper-V reference TSC page",
            ));
        }
        let vp_count = self.inner.config.processor_topology.vp_count();
        let entries: Vec<(u32, u32)> = reftime::hypervisor_cpuid_leaves(vp_count)
            .iter()
            .map(|leaf| leaf.function)
            .chain(PREFLIGHT_SENTINEL_LEAVES)
            .map(|function| (function, 0))
            .collect();
        let (values, _) = vp0_cpuid_entries(bsp, &entries, TimeAbiCode::ReftimeIdentity)?;
        check_hypervisor_leaves(&values, vp_count)
    }

    fn freezes_time(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_time_partitions_need_the_hyperv_interface_alone() {
        validate_partition(virt::IsolationType::None, true, false).unwrap();
        for (isolation, hv, nested) in [
            (virt::IsolationType::Snp, true, false),
            (virt::IsolationType::None, false, false),
            (virt::IsolationType::None, true, true),
        ] {
            assert_eq!(
                validate_partition(isolation, hv, nested).unwrap_err().code,
                TimeAbiCode::ReftimeUnsupported
            );
        }
    }

    #[test]
    fn reference_time_partitions_have_the_profile_features() {
        assert_eq!(synthetic_features().unwrap(), 0xb83);
    }

    /// Returns VP 0's results at the entries that preflight reads, for a view
    /// that presents the identity leaves of `vp_count` VPs exactly.
    fn identity_view(vp_count: u32) -> Vec<[u32; 4]> {
        reftime::hypervisor_cpuid_leaves(vp_count)
            .iter()
            .map(|leaf| leaf.result)
            .chain(PREFLIGHT_SENTINEL_LEAVES.map(|_| [0; 4]))
            .collect()
    }

    #[test]
    fn preflight_reads_the_identity_and_zero_past_it() {
        check_hypervisor_leaves(&identity_view(4), 4).unwrap();

        // The hypervisor's own highest leaf.
        let mut values = identity_view(4);
        values[0] = [0x4000_0006, 0x7263_694d, 0x666f_736f, 0x7648_2074];
        let error = check_hypervisor_leaves(&values, 4).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);
        assert!(error.message.contains("0x40000000"), "{}", error.message);

        // Another VP count.
        let error = check_hypervisor_leaves(&identity_view(4), 2).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);

        // A sentinel leaf past the identity.
        let mut values = identity_view(4);
        let last = values.len() - 1;
        values[last] = [1, 0, 0, 0];
        let error = check_hypervisor_leaves(&values, 4).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeIdentity);
        assert!(
            error
                .message
                .contains(&format!("{:#x}", PREFLIGHT_SENTINEL_LEAVES[5])),
            "{}",
            error.message
        );
    }
}
