// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI on MSHV, whose guest keeps time on the reference TSC page.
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
//!   intercepted. Only the intercepts of the MSRs that the CPU profile pins
//!   arrive at OpenVMM ([`super::cpu_profile`]), and the profile's processor
//!   features hide `IA32_TSC_ADJUST` and the TSC-deadline timer.
//! - **TSC writes.** The hypervisor refuses an MSR-index intercept of
//!   `IA32_TSC`, and its generic MSR intercept delivers only the MSRs that it
//!   does not implement, so a guest write of `IA32_TSC` takes effect, unlike on
//!   KVM and WHP: the hypervisor invalidates the page for good, and a guest
//!   whose only clock is the page fails at its next clock read.
//! - **Capture and restore.** The partition unit's freeze of partition time
//!   (`TimeFreeze`) stops reference time, the TSCs, and the LAPIC timers at
//!   once, so it is the capture anchor: the backend dates each freeze that
//!   the partition unit makes. A restore sets the saved state while time
//!   stays frozen, which MSHV requires to set reference time, including the
//!   page's sequence number, `HvRegisterReferenceTscSequence`, which it
//!   writes before reference time, so that the hypervisor's next update of
//!   the page moves the sequence number past the saved one, and the thaw
//!   restarts them all from the anchor.
//!
//! A guest probe verified these semantics, with the same synthetic processor
//! features and registered results, on Azure MSHV hosts, Intel and AMD, with
//! Linux 6.18.34.mshv3: the guest read the identity leaves exactly, its reads
//! of the reference counter raised #GP, and the page stayed valid while the
//! guest ran and across partition time freezes, until the guest wrote
//! `IA32_TSC`, which left the page invalid. On both hosts, the hypervisor
//! refused MSR-index intercepts of `IA32_TSC`, `IA32_TSC_ADJUST`, and
//! `IA32_TSC_AUX` with `HV_STATUS_ACCESS_DENIED`, whatever their access types
//! and whether or not the partition had the Hyper-V interface.

use super::cpu_profile::vp0_cpuid_entries;
use super::error_chain;
use crate::KernelError;
use crate::MshvPartition;
use crate::MshvPartitionInner;
use crate::VcpuFdExt;
use hvdef::HvPartitionPropertyCode;
use hvdef::HvX64RegisterName;
use hvdef::hypercall::HvRegisterAssoc;
use mshv_ioctls::VcpuFd;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::reftime;
use virt::time_abi::reftime::ReferenceTimeAnchor;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::time_abi::reftime::ReferenceTimeBasis;
use virt::time_abi::reftime::ReferenceTimeReading;
use virt::time_abi::reftime::ReferenceTimeResumed;
use virt::time_abi::reftime::ResumeFrom;
use virt::time_abi::reftime::set_error;

/// CPUID leaves of the hypervisor range that preflight reads from VP 0 to
/// check that the explicit zero leaves took effect: the first one past the
/// identity, the Hyper-V isolation leaf `0x40000081` (where `"VS#1"` would
/// appear), and the last one, plus three hypervisor signature bases.
const PREFLIGHT_SENTINEL_LEAVES: [u32; 6] = [
    0x4000_0006,
    0x4000_0081,
    0x4000_00ff,
    0x4000_0100,
    0x4000_0200,
    0x4000_ff00,
];

/// Returns a failure to build a time ABI partition
/// (`E_REFTIME_UNSUPPORTED`).
fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Returns a failure of the partition's identity (`E_REFTIME_IDENTITY`).
fn identity_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeIdentity, message)
}

/// Fails with `E_REFTIME_UNSUPPORTED` unless MSHV can build a time ABI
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
            "the time ABI does not support {isolation:?} isolation"
        )));
    }
    if !hv_configured {
        return Err(unsupported(
            "the time ABI requires the Hyper-V guest interface",
        ));
    }
    if nested_virt {
        return Err(unsupported(
            "the time ABI does not support nested virtualization",
        ));
    }
    Ok(())
}

/// Returns the synthetic processor features of a time ABI partition: those
/// of the profile's privileges, `0xb83`.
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

    /// The anchor is the partition unit's freeze of partition time, which
    /// holds `R_c` and every TSC.
    fn capture_anchor(&self) -> Result<ReferenceTimeAnchor, TimeAbiError> {
        let bracket = self.inner.freeze_date.get()?;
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
                "MSHV cannot run the guest TSC at another rate than the hypervisor's",
            ));
        }
        let frozen = self.partition_reference_time()?;
        if frozen != from.reference_time {
            return Err(set_error(format!(
                "frozen reference time is {frozen}, not the capture anchor's {}",
                from.reference_time
            )));
        }
        self.inner.freeze_date.thawed();
        let bracket = self.inner.thaw_time_dated()?;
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

impl MshvPartitionInner {
    /// Returns VP 0 for a time ABI operation, failing with `code` before the
    /// partition is finalized.
    pub(super) fn time_abi_bsp(&self, code: TimeAbiCode) -> Result<&VcpuFd, TimeAbiError> {
        self.finalized()
            .map(|finalized| &finalized.bsp_vcpufd)
            .map_err(|error| TimeAbiError::new(code, format!("VP 0 is unavailable: {error}")))
    }
}

impl MshvPartition {
    /// The `invalidate-reference-page` test hook: writes VP 0's TSC, `tsc`,
    /// moved by [`reftime::INVALIDATE_TSC_STEP`], while partition time runs,
    /// which makes the hypervisor invalidate the guest's reference TSC page
    /// for good. The guest must have enabled the page (`E_TEST_HOOK`).
    fn invalidate_page(&self, tsc: u64) -> Result<(), TimeAbiError> {
        let bsp = self.inner.time_abi_bsp(TimeAbiCode::TestHook)?;
        let mut page = [HvRegisterAssoc::from((
            HvX64RegisterName::ReferenceTsc,
            0u64,
        ))];
        bsp.get_hvdef_regs(&mut page).map_err(|err| {
            reftime::invalidate_error(format!("cannot read the page's register: {err}"))
        })?;
        if !hvdef::HvRegisterReferenceTsc::from(page[0].value.as_u64()).enable() {
            return Err(reftime::invalidate_error(
                "the guest has not enabled its reference TSC page",
            ));
        }
        let value = tsc.wrapping_add(reftime::INVALIDATE_TSC_STEP);
        bsp.set_hvdef_regs(&[HvRegisterAssoc::from((HvX64RegisterName::Tsc, value))])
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

    /// Reads the partition's reference time, through the partition property,
    /// which a VP need not stop for (`E_REFTIME_SET`).
    fn partition_reference_time(&self) -> Result<u64, TimeAbiError> {
        self.inner
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::ReferenceTime.0)
            .map_err(|err| {
                set_error(format!(
                    "cannot read the ReferenceTime partition property: {}",
                    error_chain(&KernelError::from(err))
                ))
            })
    }

    /// Reads VP 0's TSC (`E_REFTIME_SET`).
    fn vp0_tsc(&self) -> Result<u64, TimeAbiError> {
        let bsp = self.inner.time_abi_bsp(TimeAbiCode::ReftimeSet)?;
        let mut assoc = [HvRegisterAssoc::from((HvX64RegisterName::Tsc, 0u64))];
        bsp.get_hvdef_regs(&mut assoc)
            .map_err(|err| set_error(format!("cannot read the TSC of VP 0: {err}")))?;
        Ok(assoc[0].value.as_u64())
    }

    /// Returns the guest TSC rate, the hypervisor's (`E_REFTIME_SET`).
    fn reference_tsc_hz(&self) -> Result<u64, TimeAbiError> {
        self.inner
            .caps()
            .clock_frequencies
            .map(|rates| rates.tsc_hz)
            .ok_or_else(|| set_error("the partition reports no TSC rate"))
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
