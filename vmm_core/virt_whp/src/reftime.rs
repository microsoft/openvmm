// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI's reference-time mode on WHP.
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
//!   raise #GP ([`serve_msr`]), and the MSRs that the CPU profile pins are
//!   served as in the raw-TSC mode ([`crate::time_abi`]).
//!
//! A guest probe verified the hypervisor's side of these semantics, with the
//! same synthetic processor features, on Windows 11 with a Core i9-12900H:
//! its reads of the reference counter raised #GP, and the page stayed valid
//! while it ran and across partition time freezes.

use crate::Hv1State;
use crate::WhpPartitionInner;
use crate::cpu_profile::NativeCpuid;
use crate::cpu_profile::VpCpuid;
use crate::cpu_profile::check_feature_banks;
use crate::time_abi::MsrAccess;
use crate::time_abi::MsrOutcome;
use crate::time_abi::PREFLIGHT_SENTINEL_LEAVES;
use crate::time_abi::configure_msr_exits;
use crate::time_abi::serve_hidden_msr;
use virt::CpuidLeafSet;
use virt::IsolationType;
use virt::VpIndex;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::msr::IDENTITY_MSR_RANGE;
use virt::time_abi::reftime;
use virt::time_abi::reftime::ReferenceTimeBackend;
use whp::abi::WHV_EXTENDED_VM_EXITS;
use whp::abi::WHV_SYNTHETIC_PROCESSOR_FEATURES;
use whp::abi::WHV_X64_MSR_EXIT_BITMAP;

/// Returns a failure to build or check a reference-time partition
/// (`E_REFTIME_UNSUPPORTED`).
pub(crate) fn unsupported(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeUnsupported, message)
}

/// Returns a failure of the partition's identity (`E_REFTIME_IDENTITY`).
fn identity_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::ReftimeIdentity, message)
}

/// Fails with `E_REFTIME_UNSUPPORTED` unless WHP can build a reference-time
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
            "the reference-time mode does not support {isolation:?} isolation"
        )));
    }
    let Some(hv_config) = hv_config else {
        return Err(unsupported(
            "the reference-time mode requires the Hyper-V guest interface",
        ));
    };
    if hv_config.vtl2.is_some() {
        return Err(unsupported("the reference-time mode does not support VTL2"));
    }
    if nested_virt {
        return Err(unsupported(
            "the reference-time mode does not support nested virtualization",
        ));
    }
    if user_mode_apic || !offload_enlightenments {
        return Err(unsupported(
            "the reference-time mode requires the hypervisor's enlightenments and the \
             offloaded APIC",
        ));
    }
    Ok(())
}

/// Programs a new WHP partition for the reference-time mode: the MSR exits
/// and the unhandled-MSR exits, which deliver the MSRs that [`serve_msr`]
/// faults and those that the CPU profile pins
/// ([`crate::cpu_profile::serve_msr`]). The partition must have passed
/// [`validate_partition`].
pub(crate) fn configure(
    whp_config: &mut whp::PartitionConfig,
    extended_exits: &mut WHV_EXTENDED_VM_EXITS,
) -> Result<(), TimeAbiError> {
    configure_msr_exits(whp_config, extended_exits, unsupported)
}

/// Returns the synthetic processor features of a reference-time partition:
/// those of the profile's privileges, `0xb83`. Fails with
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
/// the MSRs that the time ABI hides, and every MSR of `0x40000000` to
/// `0x400001ff`, which WHP delivers only when the profile does not grant it,
/// raise #GP. Returns `None` for every other MSR, which the CPU profile
/// ([`crate::cpu_profile::serve_msr`]) or the backend handles.
pub(crate) fn serve_msr(vp: VpIndex, msr: u32, access: MsrAccess) -> Option<MsrOutcome> {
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
        if exits.0 & required.0 != required.0
            || !msr_exits.is_set(WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs)
        {
            return Err(unsupported(format!(
                "the partition lacks CPUID, MSR, or unhandled-MSR exits (extended VM exits \
                 {:#x}, MSR exits {:#x})",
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

    fn freezes_time(&self) -> bool {
        true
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
