// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CPU profile of a WHP partition.
//!
//! Active only for partitions built with
//! [`ProtoPartitionConfig::cpu_profile`](virt::ProtoPartitionConfig::cpu_profile),
//! which have the time ABI too ([`crate::reftime`]). It programs the profile
//! with these WHP mechanisms:
//!
//! - **Processor features.** Both feature banks and the XSAVE features derive
//!   from the partition's CPU profile ([`profile_features`]), without the
//!   TSC-deadline timer, `IA32_TSC_ADJUST`, or APERF/MPERF. WHP's default
//!   banks omit speculation controls that the host offers (SPEC_CTRL, STIBP,
//!   and SSBD on Skylake-SP, PSFD on Ice Lake), so they are never used.
//! - **CPUID.** [`CpuProfileConfig::cpuid`] is the partition's complete
//!   effective CPUID. Every leaf of it outside the hypervisor range is a
//!   `CpuidResultList2` result, which WHP returns without an exit. Only the
//!   leaves WHP cannot present that way exit to OpenVMM: the leaves with
//!   per-VP APIC identity fields (1, `0xB`, `0x1F`, and `0x8000001E`), which
//!   the exit handler sets for each VP, and the identity leaves. With the
//!   Hyper-V interface's synthetic processor features, WHP answers the
//!   hypervisor range with Hyper-V leaves of its own, so the explicit zero
//!   leaves of the identity range exit too; a partition without them, as in
//!   this module's hardware tests, answers the range with zeros natively, so
//!   they need not. Each exit-list entry costs about 25 µs of partition
//!   setup, and each native CPUID read about 18 µs.
//! - **Invariant TSC.** The effective CPUID sets bit 8 of CPUID `0x80000007`
//!   EDX on every host. Azure's WHP offers no `TscInvariantSupport` to its L1
//!   partitions, so there the bit comes from the CPUID result alone; host
//!   qualification measures the invariance.
//! - **Pinned MSRs.** WHP does not implement AMD's HWCR and DE_CFG. Under an
//!   AMD CPU profile, OpenVMM serves them with the profile's fixed values
//!   ([`AMD_CONFIG_MSRS`](virt::cpu_profile::msr::AMD_CONFIG_MSRS)), which
//!   the time ABI's unhandled-MSR exits deliver, ahead of the legacy stubs,
//!   which read HWCR as 0.
//!
//! These semantics were measured on Windows Server 2025 bare metal (Xeon Gold
//! 6138, Skylake-SP) and on Azure runners (Xeon Platinum 8370C and 8573C).

use crate::WhpPartitionInner;
use crate::WhpProcessor;
use crate::cpu_contract::CpuidTopology;
use crate::cpu_contract::fixup_vp_topology_cpuid;
use crate::profile_features::WhpFeatures;
use crate::profile_features::profile_features;
use crate::profile_features::supported_surface;
use crate::reftime::MsrAccess;
use crate::reftime::MsrOutcome;
use cpu_profile::CpuProfile;
use cpu_profile::CpuVendor;
use cpu_profile::PartitionProfile;
use inspect::Inspect;
use std::sync::Arc;
use std::sync::OnceLock;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::cpu_profile::CpuProfileBackend;
use virt::cpu_profile::CpuProfileConfig;
use virt::cpu_profile::msr::amd_config_msr_read;
use virt::cpu_profile::msr::amd_config_msr_write;
use virt::cpu_profile::surface::SupportedCpuSurface;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::time_abi::identity::HYPERVISOR_CPUID_RANGE;
use virt::time_abi::identity::IDENTITY_CPUID_RANGE;
use virt::time_abi::identity::IDENTITY_MAX_LEAF;
use virt::x86::topology::per_vp_cpuid_bits;
use whp::abi::WHV_CPUID_OUTPUT;
use whp::abi::WHV_EXTENDED_VM_EXITS;
use whp::abi::WHV_PROCESSOR_FEATURES;
use whp::abi::WHV_PROCESSOR_FEATURES1;
use whp::abi::WHV_PROCESSOR_XSAVE_FEATURES;
use whp::abi::WHV_X64_CPUID_RESULT2;
use whp::abi::WHV_X64_CPUID_RESULT2_FLAGS;
use whp::abi::WHvX64CpuidResult2FlagSubleafSpecific;
use x86defs::cpuid::CpuidFunction;

/// Returns a failure to route the CPU profile's CPUID or MSRs to OpenVMM
/// (`E_IDENTITY_ROUTING`).
pub(crate) fn routing_error(message: impl Into<String>) -> TimeAbiError {
    TimeAbiError::new(TimeAbiCode::IdentityRouting, message)
}

/// The feature-bank bits that the CPU time bits clear: the TSC-deadline
/// timer, `IA32_TSC_ADJUST`, and APERF/MPERF.
const HIDDEN_FEATURES1: WHV_PROCESSOR_FEATURES1 = WHV_PROCESSOR_FEATURES1(
    WHV_PROCESSOR_FEATURES1::TscDeadlineTmrSupport.0
        | WHV_PROCESSOR_FEATURES1::TscAdjustSupport.0
        | WHV_PROCESSOR_FEATURES1::ACountMCountSupport.0,
);

/// Leaves the effective CPUID record reports besides the effective CPUID:
/// the maximum basic and extended leaves.
const EFFECTIVE_CPUID_MAX_LEAVES: [u32; 2] = [
    CpuidFunction::VendorAndMaxFunction.0,
    CpuidFunction::ExtendedMaxFunction.0,
];

/// `OSXSAVE` in CPUID `0x1` ECX: guest CR4 state, not configuration.
const ECX1_OSXSAVE: u32 = 1 << 27;
/// `OSPKE` in CPUID `0x7.0` ECX: guest CR4 state, not configuration.
const ECX7_OSPKE: u32 = 1 << 4;

/// CPU profile state of a WHP partition.
#[derive(Inspect)]
pub(crate) struct WhpCpuProfile {
    /// The partition's complete effective CPUID, with the per-VP APIC
    /// identity bits unmasked.
    #[inspect(skip)]
    pub(crate) cpuid: Arc<CpuidLeafSet>,
    /// The CPUID exit list.
    #[inspect(with = "|x| format!(\"{x:#x?}\")")]
    cpuid_exits: Vec<u32>,
    /// Whether WHP answers the hypervisor range with Hyper-V leaves of its
    /// own, as for a partition with synthetic processor features, so that
    /// the explicit zero leaves exit too.
    hyperv_leaves: bool,
    /// Processor feature bank 0.
    #[inspect(hex)]
    features_bank0: u64,
    /// Processor feature bank 1.
    #[inspect(hex)]
    pub(crate) features_bank1: u64,
    /// The XSAVE features.
    #[inspect(hex)]
    features_xsave: u64,
    /// The CPU profile the features derive from.
    #[inspect(with = "|x| x.id()")]
    profile: PartitionProfile,
    /// How many `CpuidResultList2` entries present the effective CPUID.
    cpuid_results: usize,
    /// The effective CPUID record, computed once: it depends only on the
    /// configuration, because it excludes guest state.
    #[inspect(skip)]
    effective: OnceLock<Vec<CpuidLeaf>>,
}

impl WhpCpuProfile {
    /// Programs a new WHP partition for its CPU profile: the CPUID exits, the
    /// processor features, and the CPUID results. The partition must have
    /// passed [`crate::reftime::validate_partition`].
    ///
    /// The processor feature banks and the XSAVE features derive from the
    /// CPU profile `config.profile` ([`profile_features`]), and
    /// `config.cpuid`, the complete effective CPUID, becomes the CPUID results
    /// ([`cpuid_results`]) and the exits ([`cpuid_exits`]), with the explicit
    /// zero leaves among them if WHP answers the hypervisor range with
    /// Hyper-V leaves of its own (`hyperv_leaves`).
    pub(crate) fn configure(
        config: &CpuProfileConfig,
        whp_config: &mut whp::PartitionConfig,
        extended_exits: &mut WHV_EXTENDED_VM_EXITS,
        hyperv_leaves: bool,
    ) -> Result<Self, TimeAbiError> {
        let profile = &config.profile;

        let available_exits = whp::capabilities::extended_vm_exits()
            .map_err(|err| routing_error(format!("cannot query the extended VM exits: {err}")))?;
        let exits = WHV_EXTENDED_VM_EXITS::X64CpuidExit;
        if available_exits.0 & exits.0 != exits.0 {
            return Err(routing_error(format!(
                "WHP lacks CPUID exits (extended VM exits {:#x})",
                available_exits.0
            )));
        }
        *extended_exits |= exits;

        let cpuid_exits = cpuid_exits(&config.cpuid, hyperv_leaves);
        whp_config
            .set_property(whp::PartitionProperty::CpuidExitList(&cpuid_exits))
            .map_err(|err| routing_error(format!("cannot set the CPUID exit list: {err}")))?;

        let available = whp::capabilities::processor_features().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::ProfileUnsupported,
                format!("cannot query the processor features: {err}"),
            )
        })?;
        let available_xsave = whp::capabilities::processor_xsave_features().map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::ProfileUnsupported,
                format!("cannot query the XSAVE features: {err}"),
            )
        })?;
        let derived = profile_features(
            profile,
            WhpFeatures {
                banks: [available.bank0.0, available.bank1.0],
                xsave: available_xsave.0,
            },
        )?;
        let mut features = available;
        features.bank0 = WHV_PROCESSOR_FEATURES(derived.banks[0]);
        features.bank1 = WHV_PROCESSOR_FEATURES1(derived.banks[1]);
        let features = processor_features(features);
        let xsave = derived.xsave;
        whp_config
            .set_property(whp::PartitionProperty::ProcessorFeaturesBanks(features))
            .map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::ProfileUnsupported,
                    format!(
                        "cannot set processor feature banks {:#x} and {:#x}: {err}",
                        features.bank0.0, features.bank1.0
                    ),
                )
            })?;
        whp_config
            .set_property(whp::PartitionProperty::ProcessorXsaveFeatures(
                WHV_PROCESSOR_XSAVE_FEATURES(xsave),
            ))
            .map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::ProfileUnsupported,
                    format!("cannot set XSAVE features {xsave:#x}: {err}"),
                )
            })?;
        let cpuid_results = cpuid_results(&config.cpuid);
        whp_config
            .set_property(whp::PartitionProperty::CpuidResultList2(&cpuid_results))
            .map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::CpuSurface,
                    format!(
                        "cannot program the {} CPUID results of the effective CPUID: {err}",
                        cpuid_results.len()
                    ),
                )
            })?;

        tracing::info!(
            cpuid_exits = cpuid_exits.len(),
            cpuid_results = cpuid_results.len(),
            cpu_profile = profile.id(),
            available_bank0 = format_args!("{:#x}", available.bank0.0),
            available_bank1 = format_args!("{:#x}", available.bank1.0),
            bank0 = format_args!("{:#x}", features.bank0.0),
            bank1 = format_args!("{:#x}", features.bank1.0),
            xsave = format_args!("{xsave:#x}"),
            tsc_invariant_feature = features
                .bank1
                .is_set(WHV_PROCESSOR_FEATURES1::TscInvariantSupport),
            "CPU profile: WHP partition configured"
        );

        Ok(Self {
            cpuid: config.cpuid.clone(),
            cpuid_exits,
            hyperv_leaves,
            features_bank0: features.bank0.0,
            features_bank1: features.bank1.0,
            features_xsave: xsave,
            profile: profile.clone(),
            cpuid_results: cpuid_results.len(),
            effective: OnceLock::new(),
        })
    }

    /// Returns the CPUID results of the partition (see [`partition_cpuid`]),
    /// after checking that every result reaches the guest
    /// ([`check_cpuid_delivery`]).
    pub(crate) fn partition_cpuid(
        &self,
        own: Vec<CpuidLeaf>,
    ) -> Result<CpuidLeafSet, TimeAbiError> {
        let cpuid = partition_cpuid(own, &self.cpuid, &self.cpuid_exits)?;
        check_cpuid_delivery(&cpuid, &self.cpuid_exits, self.hyperv_leaves)?;
        Ok(cpuid)
    }

    /// The CPUID exit list, sorted.
    pub(crate) fn exit_list(&self) -> &[u32] {
        &self.cpuid_exits
    }

    /// Returns the topology parameters of the per-VP CPUID results for
    /// `topology`. The extended topology subleaves past the core level that
    /// the effective CPUID lists, such as the subleaf that ends the
    /// enumeration, keep their values, with each VP's x2APIC ID.
    pub(crate) fn cpuid_topology(
        &self,
        topology: &vm_topology::processor::ProcessorTopology,
    ) -> CpuidTopology {
        CpuidTopology::new(topology).with_listed_extended_topology(&self.cpuid)
    }
}

/// Returns the host's CPUID as the root partition sees it: every leaf and
/// subleaf of the basic and extended ranges that
/// [`cpu_profile::cpuid::enumerate_basic_and_extended`] walks, read once per
/// process. It describes the processor that WHP virtualizes, for
/// [`supported_surface`] and for the host entries outside the profile
/// ([`unlisted_cpuid`]). Neither uses the hypervisor range, which describes
/// the root's hypervisor, and each of its queries exits in a root partition.
pub(crate) fn host_cpuid() -> &'static [cpu_profile::cpuid::CpuidEntry] {
    static HOST_CPUID: OnceLock<Vec<cpu_profile::cpuid::CpuidEntry>> = OnceLock::new();
    HOST_CPUID.get_or_init(|| {
        // The CPUID instruction exists only on x86-64 hosts, the only hosts
        // of x86-64 WHP partitions.
        // xtask-fmt allow-target-arch cpu-intrinsic
        #[cfg(target_arch = "x86_64")]
        let query = |leaf, subleaf| {
            let result = core::arch::x86_64::__cpuid_count(leaf, subleaf);
            Ok::<_, std::convert::Infallible>([result.eax, result.ebx, result.ecx, result.edx])
        };
        // xtask-fmt allow-target-arch cpu-intrinsic
        #[cfg(not(target_arch = "x86_64"))]
        let query = |_, _| Ok::<_, std::convert::Infallible>([0; 4]);
        cpu_profile::cpuid::enumerate_basic_and_extended(query)
            .unwrap_or_else(|never| match never {})
    })
}

/// Returns VP 0's view, from `vp0`, at every entry of `host` outside
/// `profile`'s tables ([`cpu_profile::unlisted_cpuid_candidates`]), read at
/// subleaf 0 for a subleaf-independent entry. The time ABI reserves these
/// entries, but WHP serves its own value wherever the effective CPUID does
/// not program one, so core requires each to read zero (`E_CPU_UNLISTED`):
/// no reserved entry may expose a host feature.
pub(crate) fn unlisted_cpuid<E>(
    profile: &CpuProfile,
    host: &[cpu_profile::cpuid::CpuidEntry],
    mut vp0: impl FnMut(u32, u32) -> Result<[u32; 4], E>,
) -> Result<Vec<CpuidLeaf>, E> {
    cpu_profile::unlisted_cpuid_candidates(profile, host)
        .into_iter()
        .map(|(function, index)| {
            let subleaf = index.unwrap_or(0);
            let leaf = CpuidLeaf::new(
                function,
                normalize_cpuid(function, subleaf, vp0(function, subleaf)?),
            );
            Ok(match index {
                Some(index) => leaf.indexed(index),
                None => leaf,
            })
        })
        .collect()
}

/// Returns whether WHP cannot present `function` through `CpuidResultList2`
/// alone, so that it must exit to OpenVMM: a leaf with per-VP APIC identity
/// fields, which the exit handler sets for each VP, or a hypervisor-range
/// leaf, which WHP answers without synthetic processor features only with
/// zeros, and with them with Hyper-V leaves of its own.
fn must_exit(function: u32) -> bool {
    per_vp_cpuid_bits(function) != [0; 4] || HYPERVISOR_CPUID_RANGE.contains(&function)
}

/// Returns the CPUID exit list of a time ABI partition whose effective CPUID
/// is `config`: every leaf of it that [`must_exit`], sorted and unique,
/// except the explicit zero leaves, unless WHP answers the hypervisor range
/// with Hyper-V leaves of its own (`hyperv_leaves`). The other leaves are
/// `CpuidResultList2` results ([`cpuid_results`]).
pub(crate) fn cpuid_exits(config: &CpuidLeafSet, hyperv_leaves: bool) -> Vec<u32> {
    let mut exits: Vec<u32> = config
        .leaves()
        .iter()
        .filter(|leaf| must_exit(leaf.function) && (hyperv_leaves || !is_zero_fill(leaf)))
        .map(|leaf| leaf.function)
        .collect();
    exits.sort_unstable();
    exits.dedup();
    exits
}

/// Returns the `CpuidResultList2` results of a time ABI partition whose
/// effective CPUID is `config`: one per leaf and subleaf outside the
/// hypervisor range, with its mask. The per-VP APIC identity bits are
/// unmasked in `config`, so they keep WHP's value for each VP.
///
/// WHP returns these results for leaves without an exit, and as the default
/// result of a CPUID exit, on which OpenVMM applies `config` again.
pub(crate) fn cpuid_results(config: &CpuidLeafSet) -> Vec<WHV_X64_CPUID_RESULT2> {
    let output = |registers: [u32; 4]| WHV_CPUID_OUTPUT {
        Eax: registers[0],
        Ebx: registers[1],
        Ecx: registers[2],
        Edx: registers[3],
    };
    config
        .leaves()
        .iter()
        .filter(|leaf| !HYPERVISOR_CPUID_RANGE.contains(&leaf.function) && leaf.mask != [0; 4])
        .map(|leaf| WHV_X64_CPUID_RESULT2 {
            Function: leaf.function,
            Index: leaf.index.unwrap_or(0),
            VpIndex: 0,
            Flags: if leaf.index.is_some() {
                WHvX64CpuidResult2FlagSubleafSpecific
            } else {
                WHV_X64_CPUID_RESULT2_FLAGS(0)
            },
            Output: output(std::array::from_fn(|i| leaf.result[i] & leaf.mask[i])),
            Mask: output(leaf.mask),
        })
        .collect()
}

/// Returns the processor features of a time ABI partition: `available`
/// without the TSC-deadline timer, `IA32_TSC_ADJUST`, and APERF/MPERF. The
/// invariant TSC stays where WHP offers it.
pub(crate) fn processor_features(available: whp::ProcessorFeatures) -> whp::ProcessorFeatures {
    let mut features = available;
    features.bank1 = WHV_PROCESSOR_FEATURES1(features.bank1.0 & !HIDDEN_FEATURES1.0);
    features
}

/// Returns whether `leaf` is an explicit zero leaf past the identity, which
/// WHP answers with zeros natively when it does not exit.
pub(crate) fn is_zero_fill(leaf: &CpuidLeaf) -> bool {
    leaf.function > IDENTITY_MAX_LEAF
        && IDENTITY_CPUID_RANGE.contains(&leaf.function)
        && leaf.index.is_none()
        && leaf.result == [0; 4]
        && leaf.mask == [!0; 4]
}

/// Returns the CPUID results that the exit handler applies on a time ABI
/// partition: `own`, the backend's other results, for the leaves in `exits`
/// outside the hypervisor range, then `config`, so that the effective CPUID
/// overrides every other source. A leaf that does not exit reaches the guest
/// from `config` alone, through `CpuidResultList2`.
///
/// Fails with `E_IDENTITY_ROUTING` if another result would shadow part of
/// `config`: [`CpuidLeafSet::result`] applies only the first matching leaf,
/// so a subleaf-less leaf would hide a subleaf of `config`.
pub(crate) fn partition_cpuid(
    own: Vec<CpuidLeaf>,
    config: &CpuidLeafSet,
    exits: &[u32],
) -> Result<CpuidLeafSet, TimeAbiError> {
    let mut leaves: Vec<CpuidLeaf> = own
        .into_iter()
        .filter(|leaf| {
            !HYPERVISOR_CPUID_RANGE.contains(&leaf.function)
                && exits.binary_search(&leaf.function).is_ok()
        })
        .collect();
    leaves.extend(config.leaves().iter().copied());
    let cpuid = CpuidLeafSet::new(leaves);
    for leaf in config.leaves() {
        let index = leaf.index.unwrap_or(0);
        for base in [[0; 4], [!0; 4]] {
            let result = cpuid.result(leaf.function, index, &base);
            let applied = result
                .iter()
                .zip(leaf.result)
                .zip(leaf.mask)
                .all(|((actual, expected), mask)| actual & mask == expected & mask);
            if !applied {
                return Err(routing_error(format!(
                    "another CPUID result shadows time ABI leaf {:#x}/{index:#x}",
                    leaf.function
                )));
            }
        }
    }
    Ok(cpuid)
}

/// Checks that every leaf of `cpuid` reaches the guest: a leaf in the
/// hypervisor range exits, except the explicit zero leaves, which WHP
/// answers natively unless it answers the range with Hyper-V leaves of its
/// own (`hyperv_leaves`); any other leaf exits or is a `CpuidResultList2`
/// result ([`cpuid_results`]). Fails with `E_IDENTITY_ROUTING`, naming the
/// first leaf that would not.
pub(crate) fn check_cpuid_delivery(
    cpuid: &CpuidLeafSet,
    exits: &[u32],
    hyperv_leaves: bool,
) -> Result<(), TimeAbiError> {
    if let Some(leaf) = cpuid.leaves().iter().find(|leaf| {
        HYPERVISOR_CPUID_RANGE.contains(&leaf.function)
            && (hyperv_leaves || !is_zero_fill(leaf))
            && exits.binary_search(&leaf.function).is_err()
    }) {
        return Err(routing_error(format!(
            "CPUID leaf {:#x} has a programmed result but does not exit",
            leaf.function
        )));
    }
    Ok(())
}

/// Clears the bits of a CPUID result that reflect guest state rather than
/// configuration: `OSXSAVE` and `OSPKE` follow the VP's CR4, and the XSAVE
/// area sizes in `0xD.0` and `0xD.1` EBX follow its XCR0 and XSS.
fn normalize_cpuid(function: u32, index: u32, mut result: [u32; 4]) -> [u32; 4] {
    match CpuidFunction(function) {
        CpuidFunction::VersionAndFeatures => result[2] &= !ECX1_OSXSAVE,
        CpuidFunction::ExtendedFeatures if index == 0 => result[2] &= !ECX7_OSPKE,
        CpuidFunction::ExtendedStateEnumeration if index <= 1 => result[1] = 0,
        _ => {}
    }
    result
}

/// Returns the effective CPUID record: the results VP 0 sees, from `vp0`,
/// for the maximum basic and extended leaves and for every leaf of the
/// partition's CPUID results `cpuid` (the effective CPUID, and the backend's
/// own results for the leaves that exit), with guest-state bits cleared. The
/// explicit zero leaves are reported as programmed; the time ABI's preflight
/// samples them natively.
pub(crate) fn effective_cpuid<E>(
    cpuid: &CpuidLeafSet,
    mut vp0: impl FnMut(u32, u32) -> Result<[u32; 4], E>,
) -> Result<Vec<CpuidLeaf>, E> {
    let mut leaves = Vec::with_capacity(EFFECTIVE_CPUID_MAX_LEAVES.len() + cpuid.leaves().len());
    for function in EFFECTIVE_CPUID_MAX_LEAVES {
        leaves.push(CpuidLeaf::new(function, vp0(function, 0)?));
    }
    for leaf in cpuid.leaves() {
        let index = leaf.index.unwrap_or(0);
        let result = if is_zero_fill(leaf) {
            leaf.result
        } else {
            normalize_cpuid(leaf.function, index, vp0(leaf.function, index)?)
        };
        let effective = CpuidLeaf::new(leaf.function, result);
        leaves.push(match leaf.index {
            Some(index) => effective.indexed(index),
            None => effective,
        });
    }
    Ok(CpuidLeafSet::new(leaves).into_leaves())
}

/// Checks that the processor feature banks took effect: WHP's own CPUID
/// results, before the effective CPUID applies, must offer neither the
/// TSC-deadline timer, `IA32_TSC_ADJUST`, nor APERF/MPERF, or the guest
/// could use their MSRs. `native` reads WHP's result for a leaf and subleaf.
/// Fails with `E_PROFILE_UNSUPPORTED`.
pub(crate) fn check_feature_banks<E: std::fmt::Display>(
    mut native: impl FnMut(u32, u32) -> Result<[u32; 4], E>,
) -> Result<(), TimeAbiError> {
    const CHECKS: [(u32, usize, u32, &str); 3] = [
        (0x1, 2, 1 << 24, "the TSC-deadline timer"),
        (0x6, 2, 1 << 0, "APERF/MPERF"),
        (0x7, 1, 1 << 1, "IA32_TSC_ADJUST"),
    ];
    for (function, register, bit, feature) in CHECKS {
        let result = native(function, 0).map_err(|err| {
            TimeAbiError::new(
                TimeAbiCode::ProfileUnsupported,
                format!("cannot read CPUID {function:#x}: {err}"),
            )
        })?;
        if result[register] & bit != 0 {
            return Err(TimeAbiError::new(
                TimeAbiCode::ProfileUnsupported,
                format!("the processor feature banks still offer {feature}"),
            ));
        }
    }
    Ok(())
}

/// Serves an MSR access that the CPU profile pins: for a profile of
/// `vendor` AMD, AMD's configuration MSRs
/// ([`AMD_CONFIG_MSRS`](virt::cpu_profile::msr::AMD_CONFIG_MSRS)). Returns
/// `None` for every other MSR, which the time ABI or the backend handles.
pub(crate) fn serve_msr(vendor: CpuVendor, msr: u32, access: MsrAccess) -> Option<MsrOutcome> {
    if vendor != CpuVendor::Amd {
        return None;
    }
    match access {
        MsrAccess::Read => amd_config_msr_read(msr).map(MsrOutcome::Read),
        MsrAccess::Write(value) => amd_config_msr_write(msr, value)
            .map(|result| result.map_or(MsrOutcome::Fault, |()| MsrOutcome::Written)),
    }
}

/// WHP's own CPUID results for VP 0, read on demand and kept for the rest
/// of one check: each read costs about 18 µs.
pub(crate) struct NativeCpuid<'a> {
    partition: &'a whp::Partition,
    results: Vec<((u32, u32), [u32; 4])>,
}

impl<'a> NativeCpuid<'a> {
    pub(crate) fn new(partition: &'a whp::Partition) -> Self {
        Self {
            partition,
            results: Vec::new(),
        }
    }

    pub(crate) fn get(&mut self, function: u32, index: u32) -> Result<[u32; 4], whp::WHvError> {
        if let Some((_, result)) = self
            .results
            .iter()
            .find(|(key, _)| *key == (function, index))
        {
            return Ok(*result);
        }
        let output = self.partition.vp(0).get_cpuid_output(function, index)?;
        let result = [output.Eax, output.Ebx, output.Ecx, output.Edx];
        self.results.push(((function, index), result));
        Ok(result)
    }
}

/// The CPUID that one VP of a time ABI partition observes.
pub(crate) struct VpCpuid<'a> {
    /// The partition's CPUID results, which the exit handler applies.
    pub cpuid: &'a CpuidLeafSet,
    /// The CPUID exit list.
    pub exits: &'a [u32],
    /// The topology behind the per-VP fields.
    pub topology: &'a CpuidTopology,
    /// The VP's APIC ID.
    pub apic_id: u32,
}

impl VpCpuid<'_> {
    /// Returns the result the VP sees for `function` and `index`, given
    /// `native`, which reads WHP's result (including its `CpuidResultList2`
    /// result). A leaf that exits gets the partition's CPUID results over
    /// WHP's result, with the VP's APIC identity, as the exit handler
    /// computes them; any other leaf gets WHP's result. WHP's result is read
    /// only if a bit of it shows through.
    pub fn result<E>(
        &self,
        function: u32,
        index: u32,
        native: impl FnOnce() -> Result<[u32; 4], E>,
    ) -> Result<[u32; 4], E> {
        if self.exits.binary_search(&function).is_err() {
            return native();
        }
        let programmed = self
            .cpuid
            .leaves()
            .iter()
            .find(|leaf| leaf.matches(function, index));
        let base = match programmed {
            Some(leaf) if leaf.mask == [!0; 4] => [0; 4],
            _ => native()?,
        };
        let mut result = self.cpuid.result(function, index, &base);
        fixup_vp_topology_cpuid(self.topology, self.apic_id, function, index, &mut result);
        Ok(result)
    }
}

impl WhpPartitionInner {
    /// Returns the CPU profile state (`E_REFTIME_UNSUPPORTED` for a partition
    /// built without a CPU profile).
    pub(crate) fn cpu_profile_state(&self) -> Result<&WhpCpuProfile, TimeAbiError> {
        self.cpu_profile.as_ref().ok_or_else(|| {
            TimeAbiError::new(
                TimeAbiCode::ReftimeUnsupported,
                "the partition was built without a CPU profile",
            )
        })
    }

    /// Returns the effective CPUID record, computing it on first use: VP 0's
    /// view of the effective CPUID, and of the host entries outside the
    /// profile ([`unlisted_cpuid`]).
    pub(crate) fn effective_record(
        &self,
        state: &WhpCpuProfile,
        native: &mut NativeCpuid<'_>,
    ) -> Result<Vec<CpuidLeaf>, TimeAbiError> {
        if let Some(record) = state.effective.get() {
            return Ok(record.clone());
        }
        let started = std::time::Instant::now();
        let vp0 = VpCpuid {
            cpuid: &self.cpuid,
            exits: &state.cpuid_exits,
            topology: &self.cpuid_topology,
            apic_id: self.vps.first().map_or(0, |vp| vp.vp_info.apic_id),
        };
        let mut read = |function, index| {
            vp0.result(function, index, || native.get(function, index))
                .map_err(|err| {
                    TimeAbiError::new(
                        TimeAbiCode::CpuSurface,
                        format!("cannot read CPUID {function:#x}/{index:#x} of VP 0: {err}"),
                    )
                })
        };
        let mut record = effective_cpuid(&self.cpuid, &mut read)?;
        let unlisted = unlisted_cpuid(&state.profile, host_cpuid(), &mut read)?;
        tracing::info!(
            results = record.len(),
            unlisted = unlisted.len(),
            native_reads = native.results.len(),
            elapsed_us = started.elapsed().as_micros() as u64,
            "CPU profile: WHP effective CPUID record"
        );
        record.extend(unlisted);
        Ok(state.effective.get_or_init(|| record).clone())
    }
}

impl CpuProfileBackend for WhpPartitionInner {
    fn effective_cpuid(&self) -> Result<Vec<CpuidLeaf>, TimeAbiError> {
        let state = self.cpu_profile_state()?;
        self.effective_record(state, &mut NativeCpuid::new(&self.vtl0.whp))
    }

    fn supported_cpu_surface(&self) -> Result<Option<SupportedCpuSurface>, TimeAbiError> {
        let started = std::time::Instant::now();
        let unsupported = |what: &str, err: whp::WHvError| {
            TimeAbiError::new(
                TimeAbiCode::ProfileUnsupported,
                format!("cannot query {what}: {err}"),
            )
        };
        let banks = whp::capabilities::processor_features()
            .map_err(|err| unsupported("the processor features", err))?;
        let xsave = whp::capabilities::processor_xsave_features()
            .map_err(|err| unsupported("the XSAVE features", err))?;
        let physical_address_width = self
            .vtl0
            .whp
            .physical_address_width()
            .map_err(|err| unsupported("the physical address width", err))?;
        let surface = supported_surface(
            host_cpuid(),
            WhpFeatures {
                banks: [banks.bank0.0, banks.bank1.0],
                xsave: xsave.0,
            },
            physical_address_width.try_into().unwrap_or(u8::MAX),
        );
        tracing::info!(
            cpuid = surface.cpuid.len(),
            physical_address_width = surface.physical_address_width,
            elapsed_us = started.elapsed().as_micros() as u64,
            "CPU profile: WHP supported CPU surface"
        );
        Ok(Some(surface))
    }
}

impl WhpProcessor<'_> {
    /// Serves an MSR exit that the CPU profile pins ([`serve_msr`]), ahead of
    /// the backend's own MSR handlers. Returns `false` on a partition without
    /// a CPU profile and for every other MSR.
    pub(crate) fn handle_cpu_profile_msr(
        &self,
        info: &whp::abi::WHV_X64_MSR_ACCESS_CONTEXT,
        exit: whp::Exit<'_>,
    ) -> Result<bool, crate::Error> {
        let Some(cpu_profile) = &self.vp.partition.cpu_profile else {
            return Ok(false);
        };
        let access = MsrAccess::of(info);
        let Some(outcome) = serve_msr(cpu_profile.profile.cpu_vendor(), info.MsrNumber, access)
        else {
            return Ok(false);
        };
        tracing::trace!(
            vp = self.vp.index.index(),
            msr = info.MsrNumber,
            ?access,
            ?outcome,
            "CPU profile MSR access"
        );
        self.complete_msr_access(exit, outcome)?;
        Ok(true)
    }
}

/// Test support: topologies of the pinned CPU profiles, core's check of the
/// CPUID that VP 0 presents, WHP's own CPUID, and partitions on WHP itself.
/// `virt::cpu_profile::cpuid` builds the effective CPUID and the
/// [`CpuProfileConfig::cpuid`] table.
#[cfg(test)]
pub(crate) mod test_cpuid {
    use cpu_profile::CpuProfile;
    use cpu_profile::CpuVendor;
    use cpu_profile::EffectiveCpuid;
    use cpu_profile::PartitionProfile;
    use std::sync::Arc;
    use virt::CpuidLeaf;
    use virt::CpuidLeafSet;
    use virt::cpu_profile::CpuProfileConfig;
    use vm_topology::processor::ProcessorTopology;
    use vm_topology::processor::TopologyBuilder;
    use vm_topology::processor::x86::ApicMode;
    use vm_topology::processor::x86::X2ApicState;

    /// Pinned CPU profiles of each vendor, and Granite Rapids', the first to
    /// reach the V2 extended topology leaf `0x1F`.
    pub const PROFILES: [&str; 9] = [
        "intel.skylake-sp.v1",
        "intel.icelake-sp.v1",
        "intel.emeraldrapids.v1",
        "intel.graniterapids.v1",
        "amd.milan.v1",
        "amd.genoa.v1",
        "amd.genoa.v2",
        "amd.turin.v1",
        "amd.turin.v2",
    ];

    /// Returns the topology of a VM with `vp_count` VPs in one socket.
    pub fn topology(vp_count: u32, x2apic: X2ApicState) -> ProcessorTopology {
        TopologyBuilder::new_x86()
            .vps_per_socket(vp_count)
            .x2apic(x2apic)
            .build(vp_count)
            .unwrap()
    }

    /// Returns the effective CPUID of `profile` on `topology`, completed with
    /// the time ABI's hypervisor leaves, as core builds it.
    pub fn build_effective_cpuid(
        profile: &CpuProfile,
        topology: &ProcessorTopology,
    ) -> EffectiveCpuid {
        virt::cpu_profile::cpuid::effective_cpuid(
            profile,
            topology,
            &virt::time_abi::reftime::hypervisor_cpuid_leaves(topology.vp_count()),
        )
        .unwrap()
    }

    /// Returns whether `effective` lists `function`/`index` as an extended
    /// topology subleaf past the core level: the subleaf that ends the
    /// enumeration, which the profile programming of `de39f6aab` left zero.
    pub fn is_listed_terminator(effective: &EffectiveCpuid, function: u32, index: u32) -> bool {
        matches!(function, 0xb | 0x1f)
            && index >= 2
            && effective
                .results()
                .any(|result| result.function == function && result.index == Some(index))
    }

    /// Returns the number of `profile`'s entries with a nonzero value, each
    /// of which VP 0 of a partition of `profile` presents nonzero. The
    /// profile's explicit zero entries, whose number grows with its maximum
    /// leaves, present zero.
    pub fn nonzero_entries(profile: &CpuProfile) -> usize {
        profile
            .cpuid()
            .iter()
            .filter(|entry| entry.values() != [0; 4])
            .count()
    }

    /// Returns `value`, a result of `function` that VP 0 of a partition of
    /// `profile` presents, without the bits in which core's table and the
    /// profile programming of `de39f6aab` deliberately differ: that
    /// programming predates AMD profiles, so it presents AMD's core count
    /// (`0x80000008` ECX) and cache sharing (`0x8000001D` EAX) as zero.
    pub fn without_amd_topology(profile: &CpuProfile, function: u32, value: [u32; 4]) -> [u32; 4] {
        let ignored = match function {
            0x8000_0008 | 0x8000_001d if profile.cpu_vendor() == CpuVendor::Amd => {
                cpu_profile::vm_owned_bits(CpuVendor::Amd, function, value)
            }
            _ => [0; 4],
        };
        [0, 1, 2, 3].map(|register| value[register] & !ignored[register])
    }

    /// Lists every result of `effective` that `presented` does not match
    /// under the result's masks, as core's `check_presented_cpuid` does.
    pub fn differences(presented: &CpuidLeafSet, effective: &EffectiveCpuid) -> Vec<String> {
        effective
            .results()
            .filter_map(|expected| {
                let actual =
                    presented.result(expected.function, expected.index.unwrap_or(0), &[0; 4]);
                let registers: Vec<String> = (0..4)
                    .filter(|&register| {
                        (actual[register] ^ expected.result[register]) & expected.mask[register]
                            != 0
                    })
                    .map(|register| {
                        format!(
                            "register {register} is {:#010x}, not {:#010x} under mask {:#010x}",
                            actual[register], expected.result[register], expected.mask[register]
                        )
                    })
                    .collect();
                (!registers.is_empty()).then(|| {
                    format!(
                        "CPUID {:#x}/{:?}: {}",
                        expected.function,
                        expected.index,
                        registers.join(", ")
                    )
                })
            })
            .collect()
    }

    /// Returns the backend's own CPUID results, as the partition composes
    /// them before [`super::WhpCpuProfile::partition_cpuid`]: the x2APIC bit and
    /// OpenVMM's topology leaves, computed over `native`.
    pub fn own_cpuid(
        topology: &ProcessorTopology,
        native: &dyn Fn(u32, u32) -> [u32; 4],
    ) -> Vec<CpuidLeaf> {
        let mask = [0, 0, 1 << 21, 0];
        let value = match topology.apic_mode() {
            ApicMode::XApic => [0; 4],
            ApicMode::X2ApicSupported | ApicMode::X2ApicEnabled => mask,
        };
        let mut own = vec![CpuidLeaf::new(1, value).masked(mask)];
        virt::x86::topology::topology_cpuid(topology, native, &mut own).unwrap();
        own
    }

    /// The CPUID programming of `de39f6aab`, before core's complete table:
    /// the profile's leaves other than the VM-owned topology leaves as
    /// `CpuidResultList2` results with the profile's masks, and exits for the
    /// topology leaves and for every leaf of the identity and time-bit
    /// overlay, which the exit handler applied last, here with the time ABI's
    /// identity leaves.
    pub struct ProfileProgramming {
        /// The `CpuidResultList2` results.
        pub results: Vec<super::WHV_X64_CPUID_RESULT2>,
        /// The CPUID exit list.
        pub exits: Vec<u32>,
        /// The overlay that the exit handler applied.
        pub overlay: CpuidLeafSet,
    }

    /// Returns [`ProfileProgramming`] for `profile` and `vp_count` VPs.
    pub fn profile_programming(profile: &CpuProfile, vp_count: u32) -> ProfileProgramming {
        let mut leaves = virt::cpu_profile::time_bits::time_bits_cpuid_leaves(true);
        leaves.extend(virt::time_abi::reftime::hypervisor_cpuid_leaves(vp_count));
        let overlay = CpuidLeafSet::new(leaves);
        let mut exits = vec![1, 4, 0xb, 0x1f];
        exits.extend(
            overlay
                .leaves()
                .iter()
                .filter(|leaf| !super::is_zero_fill(leaf))
                .map(|leaf| leaf.function),
        );
        exits.sort_unstable();
        exits.dedup();
        let leaves = profile
            .cpuid()
            .iter()
            .filter(|entry| !cpu_profile::VM_OWNED_LEAVES.contains(&entry.key().0))
            .map(|entry| {
                let (function, index) = entry.key();
                CpuidLeaf {
                    function,
                    index,
                    result: entry.values(),
                    mask: entry.masks(),
                }
            })
            .collect();
        ProfileProgramming {
            results: super::cpuid_results(&CpuidLeafSet::new(leaves)),
            exits,
            overlay,
        }
    }

    /// Returns the leaves and subleaves on which to compare two CPUID views:
    /// every result of `effective` and of `profile`, subleaves 0 to 63 of
    /// every indexed leaf, and the four leaves past each maximum leaf.
    pub fn probes(effective: &EffectiveCpuid, profile: &CpuProfile) -> Vec<(u32, u32)> {
        let mut probes: Vec<(u32, u32)> = effective
            .results()
            .map(|result| (result.function, result.index.unwrap_or(0)))
            .chain(profile.cpuid().iter().map(|entry| {
                let (leaf, subleaf) = entry.key();
                (leaf, subleaf.unwrap_or(0))
            }))
            .collect();
        let indexed: Vec<u32> = effective
            .results()
            .filter(|result| result.index.is_some())
            .map(|result| result.function)
            .collect();
        for function in indexed {
            probes.extend((0..64).map(|index| (function, index)));
        }
        let max_basic = effective.lookup(0, 0)[0];
        let max_extended = effective.lookup(0x8000_0000, 0)[0];
        probes.extend((max_basic + 1..=max_basic + 4).map(|function| (function, 0)));
        probes.extend((max_extended + 1..=max_extended + 4).map(|function| (function, 0)));
        probes.sort_unstable();
        probes.dedup();
        probes
    }

    /// WHP's own results on an Intel host without synthetic features: no
    /// hypervisor leaves, and every time bit wrong.
    pub fn whp_cpuid(function: u32, index: u32) -> [u32; 4] {
        match (function, index) {
            (0, _) => [0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
            (1, _) => [
                0x0005_0654,
                0x0010_0800,
                0x7ffa_fbff | (1 << 24) | super::ECX1_OSXSAVE,
                0xbfeb_fbff,
            ],
            (6, _) => [0x77, 2, 9, 0],
            (7, 0) => [0, 0xd19f_4fbb, super::ECX7_OSPKE, 0],
            (0xa, _) => [0x0740_4f04, 0, 0, 0x603],
            (0x15, _) => [2, 0xd4, 0x017d_7840, 0],
            (0x16, _) => [0x0bb8, 0x0e74, 0x64, 0],
            (0x8000_0000, _) => [0x8000_0008, 0, 0, 0],
            (0x8000_0001, _) => [0, 0, 0x121, 0x2c10_0800],
            _ => [0; 4],
        }
    }

    /// A partition on WHP with the time ABI and a CPU profile, the CPU
    /// profile's state, and its effective CPUID.
    pub struct WhpPartition {
        pub partition: whp::Partition,
        pub cpu_profile: super::WhpCpuProfile,
        pub topology: ProcessorTopology,
        pub effective: EffectiveCpuid,
    }

    /// Returns a time ABI partition with `vp_count` VPs and this host's CPU
    /// profile, configured as `VtlPartition::new` configures one, or `None`
    /// on a host outside the pinned generations, where the tests skip.
    pub fn whp_partition(vp_count: u32) -> Option<WhpPartition> {
        let profile = match cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current()) {
            Ok(profile) => PartitionProfile::pinned(profile.id()).unwrap(),
            Err(err) => {
                println!("skipped: no profile for this host: {err}");
                return None;
            }
        };
        let topology = topology(vp_count, X2ApicState::Supported);
        let effective = build_effective_cpuid(&profile, &topology);
        let cpu_profile_config = CpuProfileConfig {
            cpuid: Arc::new(virt::cpu_profile::cpuid::backend_cpuid(&effective)),
            profile,
        };
        let mut whp_config = whp::PartitionConfig::new().unwrap();
        whp_config
            .set_property(whp::PartitionProperty::ProcessorCount(vp_count))
            .unwrap();
        let mut exits = super::WHV_EXTENDED_VM_EXITS(0);
        let cpu_profile = super::WhpCpuProfile::configure(
            &cpu_profile_config,
            &mut whp_config,
            &mut exits,
            false,
        )
        .unwrap();
        crate::reftime::configure(&mut whp_config, &mut exits).unwrap();
        whp_config
            .set_property(whp::PartitionProperty::LocalApicEmulationMode(
                whp::abi::WHvX64LocalApicEmulationModeXApic,
            ))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::ExtendedVmExits(exits))
            .unwrap();
        let partition = whp_config.create().unwrap();
        for vp in 0..vp_count {
            partition.create_vp(vp).create().unwrap();
        }
        Some(WhpPartition {
            partition,
            cpu_profile,
            topology,
            effective,
        })
    }

    pub fn native_vp(
        partition: &whp::Partition,
        vp: u32,
        function: u32,
        index: u32,
    ) -> Result<[u32; 4], whp::WHvError> {
        let output = partition.vp(vp).get_cpuid_output(function, index)?;
        Ok([output.Eax, output.Ebx, output.Ecx, output.Edx])
    }

    pub fn native(
        partition: &whp::Partition,
        function: u32,
        index: u32,
    ) -> Result<[u32; 4], whp::WHvError> {
        native_vp(partition, 0, function, index)
    }
}

#[cfg(test)]
mod tests {
    use super::test_cpuid;
    use super::test_cpuid::whp_cpuid;
    use super::*;
    use hvdef::HV_X64_MSR_VP_INDEX as MSR_VP_INDEX;
    use virt::cpu_profile::msr::MSR_AMD_DE_CFG;
    use virt::cpu_profile::msr::MSR_AMD_HWCR;
    use vm_topology::processor::x86::X2ApicState;

    const VP_COUNT: u32 = 8;

    /// A simulated WHP partition: noise in every bit of every leaf, with the
    /// `CpuidResultList2` results applied, as the CPUID output and the
    /// default result of a CPUID exit report it. Only programmed bits can
    /// match the effective CPUID.
    struct FakeWhp {
        results: Vec<WHV_X64_CPUID_RESULT2>,
        /// Whether unprogrammed bits read noise rather than zero.
        noise: bool,
    }

    impl FakeWhp {
        fn new(config: &CpuidLeafSet) -> Self {
            Self {
                results: cpuid_results(config),
                noise: true,
            }
        }

        fn native(&self, function: u32, index: u32) -> [u32; 4] {
            let seed = function.wrapping_mul(0x9e37_79b9) ^ index.wrapping_mul(0x85eb_ca6b);
            let mut result = if self.noise {
                [
                    seed,
                    seed.rotate_left(8) ^ 0xa5a5_a5a5,
                    seed.rotate_left(16) ^ 0x5a5a_5a5a,
                    !seed,
                ]
            } else {
                [0; 4]
            };
            for programmed in self.results.iter().filter(|result| {
                result.Function == function
                    && (!result.Flags.is_set(WHvX64CpuidResult2FlagSubleafSpecific)
                        || result.Index == index)
            }) {
                let output = programmed.Output;
                let mask = programmed.Mask;
                let output = [output.Eax, output.Ebx, output.Ecx, output.Edx];
                let mask = [mask.Eax, mask.Ebx, mask.Ecx, mask.Edx];
                for register in 0..4 {
                    result[register] =
                        (result[register] & !mask[register]) | (output[register] & mask[register]);
                }
            }
            result
        }
    }

    /// A time ABI partition's CPUID, as `configure` and the partition build
    /// compose it for `profile` and `vp_count` VPs.
    struct Partition {
        topology: vm_topology::processor::ProcessorTopology,
        effective: cpu_profile::EffectiveCpuid,
        config: CpuidLeafSet,
        exits: Vec<u32>,
        whp: FakeWhp,
        cpuid: CpuidLeafSet,
        cpuid_topology: CpuidTopology,
    }

    impl Partition {
        fn new(profile: &str, vp_count: u32, x2apic: X2ApicState) -> Self {
            let topology = test_cpuid::topology(vp_count, x2apic);
            let effective =
                test_cpuid::build_effective_cpuid(cpu_profile::pinned(profile).unwrap(), &topology);
            let config = virt::cpu_profile::cpuid::backend_cpuid(&effective);
            let exits = cpuid_exits(&config, false);
            let whp = FakeWhp::new(&config);
            let own =
                test_cpuid::own_cpuid(&topology, &|function, index| whp.native(function, index));
            let cpuid = partition_cpuid(own, &config, &exits).unwrap();
            check_cpuid_delivery(&cpuid, &exits, false).unwrap();
            let cpuid_topology =
                CpuidTopology::new(&topology).with_listed_extended_topology(&config);
            Self {
                topology,
                effective,
                config,
                exits,
                whp,
                cpuid,
                cpuid_topology,
            }
        }

        /// A partition with the profile programming of `de39f6aab`
        /// ([`test_cpuid::profile_programming`]) on a WHP whose unprogrammed
        /// bits read zero if `noise` is false.
        fn profile_programmed(profile: &str, vp_count: u32, noise: bool) -> Self {
            let topology = test_cpuid::topology(vp_count, X2ApicState::Supported);
            let pinned = cpu_profile::pinned(profile).unwrap();
            let effective = test_cpuid::build_effective_cpuid(pinned, &topology);
            let programming = test_cpuid::profile_programming(pinned, vp_count);
            let whp = FakeWhp {
                results: programming.results,
                noise,
            };
            let own =
                test_cpuid::own_cpuid(&topology, &|function, index| whp.native(function, index));
            let cpuid = partition_cpuid(own, &programming.overlay, &programming.exits).unwrap();
            let cpuid_topology = CpuidTopology::new(&topology);
            Self {
                topology,
                effective,
                config: programming.overlay,
                exits: programming.exits,
                whp,
                cpuid,
                cpuid_topology,
            }
        }

        fn vp(&self, apic_id: u32) -> VpCpuid<'_> {
            VpCpuid {
                cpuid: &self.cpuid,
                exits: &self.exits,
                topology: &self.cpuid_topology,
                apic_id,
            }
        }

        /// The CPUID that the VP with `apic_id` observes.
        fn observe(&self, apic_id: u32, function: u32, index: u32) -> [u32; 4] {
            self.vp(apic_id)
                .result(function, index, || {
                    Ok::<_, std::convert::Infallible>(self.whp.native(function, index))
                })
                .unwrap()
        }

        /// VP 0's effective CPUID record, as the backend reports it.
        fn record(&self) -> Vec<CpuidLeaf> {
            effective_cpuid(&self.cpuid, |function, index| {
                Ok::<_, std::convert::Infallible>(self.observe(0, function, index))
            })
            .unwrap()
        }
    }

    fn key(leaf: &CpuidLeaf) -> (u32, Option<u32>, [u32; 4], [u32; 4]) {
        (leaf.function, leaf.index, leaf.result, leaf.mask)
    }

    #[test]
    fn exit_list_covers_the_per_vp_and_identity_leaves() {
        for profile in test_cpuid::PROFILES {
            let partition = Partition::new(profile, VP_COUNT, X2ApicState::Supported);
            let mut expected = vec![1, 0xb];
            if partition
                .config
                .leaves()
                .iter()
                .any(|leaf| leaf.function == 0x1f)
            {
                expected.push(0x1f);
            }
            expected.extend(0x4000_0000..=0x4000_0005);
            // AMD's processor topology leaf carries each VP's APIC identity.
            if partition
                .config
                .leaves()
                .iter()
                .any(|leaf| leaf.function == 0x8000_001e)
            {
                expected.push(0x8000_001e);
            }
            // WHP answers the explicit zero leaves natively, and every other
            // leaf through CpuidResultList2.
            assert_eq!(partition.exits, expected, "{profile}");
        }
    }

    #[test]
    fn cpuid_results_present_every_leaf_outside_the_hypervisor_range() {
        for profile in test_cpuid::PROFILES {
            let partition = Partition::new(profile, VP_COUNT, X2ApicState::Supported);
            let results = &partition.whp.results;
            let leaves: Vec<_> = partition
                .config
                .leaves()
                .iter()
                .filter(|leaf| {
                    !HYPERVISOR_CPUID_RANGE.contains(&leaf.function) && leaf.mask != [0; 4]
                })
                .collect();
            assert_eq!(results.len(), leaves.len(), "{profile}");
            for (result, leaf) in results.iter().zip(leaves) {
                let output = [
                    result.Output.Eax,
                    result.Output.Ebx,
                    result.Output.Ecx,
                    result.Output.Edx,
                ];
                let mask = [
                    result.Mask.Eax,
                    result.Mask.Ebx,
                    result.Mask.Ecx,
                    result.Mask.Edx,
                ];
                assert_eq!(
                    (
                        result.Function,
                        result.Index,
                        result.Flags.is_set(WHvX64CpuidResult2FlagSubleafSpecific)
                    ),
                    (leaf.function, leaf.index.unwrap_or(0), leaf.index.is_some()),
                    "{profile}"
                );
                assert_eq!(mask, leaf.mask, "{profile} {:#x}", leaf.function);
                assert_eq!(
                    output,
                    [0, 1, 2, 3].map(|register| leaf.result[register] & leaf.mask[register]),
                    "{profile} {:#x}",
                    leaf.function
                );
            }
            // The per-VP APIC identity and the runtime state (OSXSAVE) keep
            // WHP's value for each VP.
            let leaf = |function, index| {
                results
                    .iter()
                    .find(|result| result.Function == function && result.Index == index)
                    .unwrap()
            };
            assert_eq!(leaf(1, 0).Mask.Ebx & 0xff00_0000, 0, "{profile}");
            assert_eq!(leaf(1, 0).Mask.Ecx & ECX1_OSXSAVE, 0, "{profile}");
            assert_eq!(leaf(0xb, 0).Mask.Edx, 0, "{profile}");
            // The brand string is the profile's generic one, not the host's.
            let generation = &cpu_profile::pinned(profile).unwrap().generation().name;
            let generic = cpu_profile::derive::known_generation(generation)
                .unwrap()
                .brand;
            let brand: String = [0x8000_0002, 0x8000_0003, 0x8000_0004]
                .iter()
                .flat_map(|&function| {
                    let result = leaf(function, 0);
                    [
                        result.Output.Eax,
                        result.Output.Ebx,
                        result.Output.Ecx,
                        result.Output.Edx,
                    ]
                })
                .flat_map(u32::to_le_bytes)
                .take_while(|&byte| byte != 0)
                .map(char::from)
                .collect();
            assert_eq!(brand, generic, "{profile}");
        }
    }

    #[test]
    fn feature_banks_hide_exactly_the_time_bits() {
        let mut available = whp::ProcessorFeatures::default();
        available.bank0 = WHV_PROCESSOR_FEATURES(0x1001_f9ff_e7f7_859f);
        available.bank1 = WHV_PROCESSOR_FEATURES1(!0);
        let features = processor_features(available);
        assert_eq!(features.bank0, available.bank0);
        assert_eq!(features.bank1.0, !((1 << 0) | (1 << 17) | (1 << 18)));
        assert!(
            features
                .bank1
                .is_set(WHV_PROCESSOR_FEATURES1::TscInvariantSupport)
        );
        // Azure's 8573C runners offer no invariant TSC; the banks add none.
        available.bank1 = WHV_PROCESSOR_FEATURES1(0xc_0000_0051);
        assert_eq!(processor_features(available).bank1.0, 0xc_0000_0050);
    }

    /// The check core runs before any VP runs (`E_CPU_SURFACE`): VP 0's
    /// record equals the effective CPUID under its masks, on every pinned
    /// profile, VP count, and APIC mode.
    #[test]
    fn vp0_presents_the_effective_cpuid() {
        for profile in test_cpuid::PROFILES {
            for vp_count in [1, 2, 4, 8, 64] {
                for x2apic in [
                    X2ApicState::Supported,
                    X2ApicState::Enabled,
                    X2ApicState::Unsupported,
                ] {
                    if x2apic == X2ApicState::Unsupported && vp_count > 8 {
                        continue;
                    }
                    let partition = Partition::new(profile, vp_count, x2apic);
                    let record = CpuidLeafSet::new(partition.record());
                    let differences = test_cpuid::differences(&record, &partition.effective);
                    assert!(
                        differences.is_empty(),
                        "{profile}, {vp_count} VPs, {x2apic:?}: {differences:#?}"
                    );
                    let mut lookup = |function, index| record.result(function, index, &[0; 4]);
                    virt::time_abi::reftime::check_identity(&mut lookup, vp_count).unwrap();
                    virt::cpu_profile::time_bits::check_time_bits(&mut lookup, true).unwrap();
                }
            }
        }
    }

    /// Every VP observes the effective CPUID with its own APIC identity in
    /// the per-VP fields.
    #[test]
    fn each_vp_observes_its_own_apic_identity() {
        for profile in test_cpuid::PROFILES {
            let partition = Partition::new(profile, VP_COUNT, X2ApicState::Supported);
            for vp in partition.topology.vps_arch() {
                let apic_id = vp.apic_id;
                assert_eq!(
                    partition.observe(apic_id, 1, 0)[1] >> 24,
                    apic_id,
                    "{profile}"
                );
                for index in [0, 1] {
                    assert_eq!(partition.observe(apic_id, 0xb, index)[3], apic_id);
                }
                for leaf in partition.config.leaves() {
                    let index = leaf.index.unwrap_or(0);
                    let mut theirs = partition.observe(apic_id, leaf.function, index);
                    let mut ours = partition.observe(0, leaf.function, index);
                    let per_vp = per_vp_cpuid_bits(leaf.function);
                    for register in 0..4 {
                        theirs[register] &= !per_vp[register];
                        ours[register] &= !per_vp[register];
                    }
                    assert_eq!(theirs, ours, "{profile} VP {apic_id} {:#x}", leaf.function);
                }
            }
        }
    }

    /// Since step B, WHP programs core's complete table as the single source
    /// of the CPUID. VP 0 observes exactly the CPUID of the profile
    /// programming of `de39f6aab` on every leaf and subleaf that either
    /// lists, on their unlisted subleaves, and past the maximum leaves, on a
    /// WHP whose unprogrammed bits read zero. The deliberate changes are the
    /// subleaf that ends each extended topology leaf: core's table lists it,
    /// and VP 0 presents it as listed, where the profile programming read
    /// zero; and AMD's topology fields, which that programming predates
    /// ([`test_cpuid::without_amd_topology`]).
    #[test]
    fn core_table_presents_what_the_profile_programming_did() {
        for profile in test_cpuid::PROFILES {
            let pinned = cpu_profile::pinned(profile).unwrap();
            for vp_count in [1, 8] {
                let mut new = Partition::new(profile, vp_count, X2ApicState::Supported);
                new.whp.noise = false;
                let old = Partition::profile_programmed(profile, vp_count, false);
                let probes = test_cpuid::probes(&new.effective, pinned);
                let differences: Vec<String> = probes
                    .iter()
                    .filter_map(|&(function, index)| {
                        let ours = normalize_cpuid(function, index, new.observe(0, function, index));
                        if test_cpuid::is_listed_terminator(&new.effective, function, index) {
                            let expected = new.effective.lookup(function, index);
                            return (ours != expected).then(|| {
                                format!("{function:#x}.{index}: terminator {ours:08x?}, not {expected:08x?}")
                            });
                        }
                        let ours = test_cpuid::without_amd_topology(pinned, function, ours);
                        let theirs = test_cpuid::without_amd_topology(
                            pinned,
                            function,
                            normalize_cpuid(function, index, old.observe(0, function, index)),
                        );
                        (ours != theirs).then(|| {
                            format!("{function:#x}.{index}: core table {ours:08x?}, profile {theirs:08x?}")
                        })
                    })
                    .collect();
                assert!(
                    differences.is_empty(),
                    "{profile}, {vp_count} VPs, {} probes: {differences:#?}",
                    probes.len()
                );
                // The views carry the profile: the comparison is not vacuous.
                let populated = probes
                    .iter()
                    .filter(|&&(function, index)| new.observe(0, function, index) != [0; 4])
                    .count();
                let nonzero = test_cpuid::nonzero_entries(pinned);
                assert!(
                    populated >= nonzero,
                    "{profile}: {populated} populated results of {nonzero} nonzero profile entries"
                );
            }
        }
    }

    /// Core's table lists the subleaf that ends leaf 0Bh, with VP 0's x2APIC
    /// ID and `EDX` unmasked: every VP presents it with its own ID, and the
    /// subleaves past it still read zero. Before core listed it, the exit
    /// handler zeroed it, and VP 0's report failed `E_CPU_SURFACE`.
    #[test]
    fn extended_topology_terminator_carries_each_vps_x2apic_id() {
        for profile in test_cpuid::PROFILES {
            for vp_count in [1, 2, 8] {
                let partition = Partition::new(profile, vp_count, X2ApicState::Supported);
                assert!(test_cpuid::is_listed_terminator(
                    &partition.effective,
                    0xb,
                    2
                ));
                for vp in partition.topology.vps_arch() {
                    assert_eq!(
                        partition.observe(vp.apic_id, 0xb, 2),
                        [0, 0, 2, vp.apic_id],
                        "{profile}, {vp_count} VPs"
                    );
                    assert_eq!(partition.observe(vp.apic_id, 0xb, 3), [0; 4]);
                }
                let presented = CpuidLeafSet::new(partition.record());
                let differences = test_cpuid::differences(&presented, &partition.effective);
                assert!(differences.is_empty(), "{profile}: {differences:#?}");
            }
        }
    }

    /// The report holds VP 0's view at the host's entries outside the
    /// profile, which core requires to read zero (`E_CPU_UNLISTED`): zeros
    /// pass, and a WHP that showed its own values there fails.
    #[test]
    fn report_reads_vp0_at_host_entries_outside_the_profile() {
        for profile_id in test_cpuid::PROFILES {
            let profile = cpu_profile::pinned(profile_id).unwrap();
            let past_max = profile.lookup(0, 0)[0] + 1;
            let mut host: Vec<_> = profile
                .cpuid()
                .iter()
                .map(|entry| {
                    let (leaf, subleaf) = entry.key();
                    cpu_profile::cpuid::CpuidEntry::new(leaf, subleaf, entry.values())
                })
                .collect();
            let unlisted = [(0xf, Some(1)), (0x14, Some(1)), (past_max, None)];
            host.extend(unlisted.iter().map(|&(leaf, subleaf)| {
                cpu_profile::cpuid::CpuidEntry::new(leaf, subleaf, [1, 2, 3, 4])
            }));
            for noise in [false, true] {
                let mut partition = Partition::new(profile_id, 2, X2ApicState::Supported);
                partition.whp.noise = noise;
                let report = unlisted_cpuid(profile, &host, |function, index| {
                    Ok::<_, std::convert::Infallible>(partition.observe(0, function, index))
                })
                .unwrap();
                let keys: Vec<_> = report
                    .iter()
                    .map(|leaf| (leaf.function, leaf.index))
                    .collect();
                assert_eq!(keys, unlisted, "{profile_id}");
                let entries: Vec<_> = report
                    .iter()
                    .map(|leaf| {
                        cpu_profile::cpuid::CpuidEntry::new(leaf.function, leaf.index, leaf.result)
                    })
                    .collect();
                match cpu_profile::check_unlisted_cpuid(profile, &entries) {
                    Ok(()) => assert!(!noise, "{profile_id}: noise passed"),
                    Err(err) => {
                        assert!(noise, "{profile_id}: {err}");
                        assert!(matches!(
                            err.code,
                            cpu_profile::ProfileErrorCode::CpuUnlisted
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn partition_cpuid_keeps_own_results_only_for_exiting_leaves() {
        let partition = Partition::new(test_cpuid::PROFILES[0], VP_COUNT, X2ApicState::Supported);
        let own = vec![
            CpuidLeaf::new(4, [0x1c00_4121, 0, 0, 0]).indexed(0),
            CpuidLeaf::new(0x4000_0100, [0x4000_0101, 0x4b4d_564b, 0x564b_4d56, 0x4d]),
            CpuidLeaf::new(1, [0, 0x0008_0000, 0, 0]).masked([0, 0x00ff_0000, 0, 0]),
        ];
        let cpuid = partition_cpuid(own, &partition.config, &partition.exits).unwrap();
        for leaf in cpuid.leaves() {
            let programmed = partition
                .config
                .leaves()
                .iter()
                .find(|c| (c.function, c.index) == (leaf.function, leaf.index));
            match programmed {
                // Leaves that do not exit come from the effective CPUID alone.
                Some(c) if partition.exits.binary_search(&c.function).is_err() => {
                    assert_eq!(key(leaf), key(c), "{:#x}", leaf.function);
                }
                Some(_) => {}
                None => assert!(
                    partition.exits.binary_search(&leaf.function).is_ok(),
                    "{:#x}",
                    leaf.function
                ),
            }
        }
        assert!(
            !cpuid
                .leaves()
                .iter()
                .any(|leaf| leaf.function == 0x4000_0100)
        );
    }

    #[test]
    fn partition_cpuid_rejects_shadowed_subleaves() {
        let partition = Partition::new(test_cpuid::PROFILES[0], VP_COUNT, X2ApicState::Supported);
        // A subleaf-less leaf 0xB would hide the effective CPUID's 0xB.0.
        let own = vec![CpuidLeaf::new(0xb, [0; 4]).masked([0, !0, 0, 0])];
        assert_eq!(
            partition_cpuid(own, &partition.config, &partition.exits)
                .unwrap_err()
                .code,
            TimeAbiCode::IdentityRouting
        );
    }

    #[test]
    fn hypervisor_leaves_must_exit() {
        let partition = Partition::new(test_cpuid::PROFILES[0], VP_COUNT, X2ApicState::Supported);
        let without: Vec<u32> = partition
            .exits
            .iter()
            .copied()
            .filter(|&leaf| leaf != 0x4000_0003)
            .collect();
        let error = check_cpuid_delivery(&partition.cpuid, &without, false).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::IdentityRouting);
        assert!(error.message.contains("0x40000003"), "{error}");
        // A leaf outside the hypervisor range reaches the guest through
        // CpuidResultList2 without an exit.
        let only_identity: Vec<u32> = partition
            .exits
            .iter()
            .copied()
            .filter(|leaf| HYPERVISOR_CPUID_RANGE.contains(leaf))
            .collect();
        check_cpuid_delivery(&partition.config, &only_identity, false).unwrap();
    }

    /// With synthetic processor features, WHP answers the hypervisor range
    /// with Hyper-V leaves of its own, so a reference-time partition's
    /// explicit zero leaves exit too, and OpenVMM answers them from the
    /// effective CPUID.
    #[test]
    fn reference_time_partitions_exit_on_every_hypervisor_leaf() {
        let topology = test_cpuid::topology(VP_COUNT, X2ApicState::Supported);
        let effective = virt::cpu_profile::cpuid::effective_cpuid(
            cpu_profile::pinned(test_cpuid::PROFILES[0]).unwrap(),
            &topology,
            &virt::time_abi::reftime::hypervisor_cpuid_leaves(VP_COUNT),
        )
        .unwrap();
        let config = virt::cpu_profile::cpuid::backend_cpuid(&effective);
        let hypervisor: Vec<u32> = config
            .leaves()
            .iter()
            .map(|leaf| leaf.function)
            .filter(|function| HYPERVISOR_CPUID_RANGE.contains(function))
            .collect();
        assert!(hypervisor.contains(&0x4000_0006), "{hypervisor:#x?}");
        assert!(hypervisor.contains(&0x4000_0081), "{hypervisor:#x?}");

        let exits = cpuid_exits(&config, true);
        for function in &hypervisor {
            assert!(exits.binary_search(function).is_ok(), "{function:#x}");
        }
        check_cpuid_delivery(&config, &exits, true).unwrap();
        // The exits of a partition without the Hyper-V interface, without the
        // explicit zero leaves, would leave them to WHP.
        let error = check_cpuid_delivery(&config, &cpuid_exits(&config, false), true).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::IdentityRouting);
        assert!(error.message.contains("0x40000006"), "{error}");
    }

    #[test]
    fn effective_cpuid_ignores_guest_cr4_state() {
        let partition = Partition::new(test_cpuid::PROFILES[1], VP_COUNT, X2ApicState::Supported);
        let record = |cr4_bits: bool| {
            effective_cpuid(&partition.cpuid, |function, index| {
                let mut result = partition.observe(0, function, index);
                let (register, bit) = match (function, index) {
                    (1, _) => (2, ECX1_OSXSAVE),
                    (7, 0) => (2, ECX7_OSPKE),
                    _ => (0, 0),
                };
                if cr4_bits {
                    result[register] |= bit;
                } else {
                    result[register] &= !bit;
                }
                Ok::<_, std::convert::Infallible>(result)
            })
            .unwrap()
            .iter()
            .map(key)
            .collect::<Vec<_>>()
        };
        assert_eq!(record(true), record(false));
    }

    #[test]
    fn normalization_clears_only_runtime_state() {
        let all = [!0; 4];
        assert_eq!(normalize_cpuid(1, 0, all), [!0, !0, !ECX1_OSXSAVE, !0]);
        assert_eq!(normalize_cpuid(7, 0, all), [!0, !0, !ECX7_OSPKE, !0]);
        assert_eq!(normalize_cpuid(7, 1, all), all);
        assert_eq!(normalize_cpuid(0xd, 0, all), [!0, 0, !0, !0]);
        assert_eq!(normalize_cpuid(0xd, 1, all), [!0, 0, !0, !0]);
        assert_eq!(normalize_cpuid(0xd, 2, all), all);
        assert_eq!(normalize_cpuid(0x8000_0001, 0, all), all);
    }

    #[test]
    fn effective_cpuid_reports_read_failures() {
        let partition = Partition::new(test_cpuid::PROFILES[0], VP_COUNT, X2ApicState::Supported);
        let error = effective_cpuid(&partition.cpuid, |function, _| {
            if function == 0x8000_0007 {
                Err(function)
            } else {
                Ok(whp_cpuid(function, 0))
            }
        })
        .unwrap_err();
        assert_eq!(error, 0x8000_0007);
    }

    #[test]
    fn feature_banks_must_hide_the_timer_msrs() {
        assert_eq!(
            check_feature_banks(|function, index| Ok::<_, String>(whp_cpuid(function, index)))
                .unwrap_err()
                .code,
            TimeAbiCode::ProfileUnsupported
        );
        let hidden = |function, index| {
            let mut result = whp_cpuid(function, index);
            match function {
                1 => result[2] &= !(1 << 24),
                6 => result[2] &= !1,
                7 => result[1] &= !(1 << 1),
                _ => {}
            }
            Ok::<_, String>(result)
        };
        check_feature_banks(hidden).unwrap();
        for (leaf, register, bit) in [(1, 2, 1 << 24), (6, 2, 1), (7, 1, 1 << 1)] {
            let error = check_feature_banks(|function, index| {
                let mut result = hidden(function, index)?;
                if function == leaf {
                    result[register] |= bit;
                }
                Ok::<_, String>(result)
            })
            .unwrap_err();
            assert_eq!(error.code, TimeAbiCode::ProfileUnsupported, "{leaf:#x}");
        }
    }

    /// Under an AMD profile, OpenVMM serves HWCR and DE_CFG with the
    /// profile's fixed values, before the backend's legacy stubs, which read
    /// HWCR as 0. Under an Intel profile, they keep the backend's handling.
    #[test]
    fn msr_exits_serve_amd_config_msrs_under_an_amd_profile() {
        let amd = CpuVendor::Amd;
        let read = |vendor, msr| serve_msr(vendor, msr, MsrAccess::Read);
        let write = |vendor, msr, value| serve_msr(vendor, msr, MsrAccess::Write(value));
        assert_eq!(read(amd, MSR_AMD_HWCR), Some(MsrOutcome::Read(1 << 24)));
        assert_eq!(read(amd, MSR_AMD_DE_CFG), Some(MsrOutcome::Read(1 << 1)));
        assert_eq!(write(amd, MSR_AMD_HWCR, 1 << 24), Some(MsrOutcome::Written));
        assert_eq!(write(amd, MSR_AMD_HWCR, 1 << 30), Some(MsrOutcome::Fault));
        assert_eq!(write(amd, MSR_AMD_DE_CFG, 0), Some(MsrOutcome::Fault));
        // The time ABI serves the identity and the hidden MSRs, and other AMD
        // MSRs keep the backend's handling.
        for msr in [MSR_VP_INDEX, 0x3b, 0xc001_0010, 0xc001_0114, 0xc001_0140] {
            assert_eq!(read(amd, msr), None, "{msr:#x}");
        }
        for msr in [MSR_AMD_HWCR, MSR_AMD_DE_CFG] {
            assert_eq!(read(CpuVendor::Intel, msr), None, "{msr:#x}");
            assert_eq!(write(CpuVendor::Intel, msr, 0), None, "{msr:#x}");
        }
    }

    /// The capabilities of a time ABI partition, which derive from the CPUID
    /// that VP 0 observes, include the Hyper-V interface with its reference
    /// TSC page, which the identity leaves grant, and no TSC-deadline timer.
    #[test]
    fn capabilities_include_the_reference_tsc_page() {
        for profile in test_cpuid::PROFILES {
            let partition = Partition::new(profile, 1, X2ApicState::Supported);
            let mut lookup = |function, index| partition.observe(0, function, index);
            let caps =
                virt::x86::X86PartitionCapabilities::from_cpuid(&partition.topology, &mut lookup)
                    .unwrap();
            assert!(caps.hv1 && caps.hv1_reference_tsc_page, "{profile}");
            assert!(!caps.tsc_deadline, "{profile}");
        }
    }
}

/// Tests against WHP itself. Run them with `--ignored` on a host with the
/// Windows Hypervisor Platform.
#[cfg(test)]
mod whp_tests {
    use super::test_cpuid;
    use super::test_cpuid::WhpPartition;
    use super::test_cpuid::native;
    use super::test_cpuid::native_vp;
    use super::test_cpuid::whp_partition;
    use super::*;
    use crate::reftime::PREFLIGHT_SENTINEL_LEAVES;
    use virt::cpu_profile::time_bits::check_time_bits;
    use virt::time_abi::reftime::check_identity;

    /// Configures a partition from this host's CPU profile and runs the
    /// check core runs before any VP runs (`E_CPU_SURFACE`) on every VP: the
    /// CPUID it observes, through `CpuidResultList2` or the exit handler,
    /// equals the effective CPUID under its masks, with its own APIC
    /// identity in the per-VP fields.
    #[test]
    #[ignore = "requires WHP"]
    fn host_profile_configures_the_partition() {
        const VP_COUNT: u32 = 4;
        let Some(WhpPartition {
            partition,
            cpu_profile,
            topology,
            effective,
        }) = whp_partition(VP_COUNT)
        else {
            return;
        };
        // Without synthetic processor features, WHP answers the hypervisor
        // range with zeros.
        for function in PREFLIGHT_SENTINEL_LEAVES {
            assert_eq!(
                native(&partition, function, 0).unwrap(),
                [0; 4],
                "{function:#x}"
            );
        }
        check_feature_banks(|function, index| native(&partition, function, index)).unwrap();

        // The backend's own results, as the partition build composes them.
        let own = test_cpuid::own_cpuid(&topology, &|function, index| {
            native(&partition, function, index).unwrap()
        });
        let cpuid = cpu_profile.partition_cpuid(own).unwrap();
        let cpuid_topology = cpu_profile.cpuid_topology(&topology);
        let started = std::time::Instant::now();
        let mut reads = 0;
        for vp in topology.vps_arch() {
            let index = vp.base.vp_index.index();
            let view = VpCpuid {
                cpuid: &cpuid,
                exits: &cpu_profile.cpuid_exits,
                topology: &cpuid_topology,
                apic_id: vp.apic_id,
            };
            let record = effective_cpuid(&cpuid, |function, subleaf| {
                view.result(function, subleaf, || {
                    reads += 1;
                    native_vp(&partition, index, function, subleaf)
                })
            })
            .unwrap();
            let record = CpuidLeafSet::new(record);
            // Each VP ends leaf 0Bh with the listed terminator and its own
            // x2APIC ID.
            assert_eq!(
                record.result(0xb, 2, &[0; 4]),
                [0, 0, 2, vp.apic_id],
                "VP {index}"
            );
            if index == 0 {
                println!(
                    "VP 0 record: {} results, {reads} native reads in {} us",
                    record.leaves().len(),
                    started.elapsed().as_micros()
                );
                let mut lookup = |function, index| record.result(function, index, &[0; 4]);
                check_identity(&mut lookup, VP_COUNT).unwrap();
                check_time_bits(&mut lookup, true).unwrap();
                let differences = test_cpuid::differences(&record, &effective);
                assert!(differences.is_empty(), "VP 0: {differences:#?}");
            } else {
                // Each VP observes VP 0's CPUID outside the per-VP fields,
                // and its own APIC ID in them.
                assert_eq!(record.result(1, 0, &[0; 4])[1] >> 24, vp.apic_id);
                assert_eq!(record.result(0xb, 0, &[0; 4])[3], vp.apic_id);
                for leaf in effective.results() {
                    let subleaf = leaf.index.unwrap_or(0);
                    let per_vp = per_vp_cpuid_bits(leaf.function);
                    let actual = record.result(leaf.function, subleaf, &[0; 4]);
                    for register in 0..4 {
                        let mask = leaf.mask[register] & !per_vp[register];
                        assert_eq!(
                            (actual[register] ^ leaf.result[register]) & mask,
                            0,
                            "VP {index} CPUID {:#x}/{subleaf} register {register}",
                            leaf.function
                        );
                    }
                }
            }
        }
        println!(
            "{}: exits {:#x?} results {} bank0 {:#x} bank1 {:#x} xsave {:#x}",
            cpu_profile.profile.id(),
            cpu_profile.cpuid_exits,
            cpu_profile.cpuid_results,
            cpu_profile.features_bank0,
            cpu_profile.features_bank1,
            cpu_profile.features_xsave
        );
    }

    /// Sweeps subleaves 0 to 63 of every indexed leaf of the effective CPUID,
    /// and the four leaves past the maximum basic and extended leaves, and
    /// checks that VP 0 observes the effective CPUID there. Listed results
    /// must match under their masks, as `host_profile_configures_the_partition`
    /// checks too. The time ABI reserves the unlisted entries: a backend may
    /// return zeros or the hypervisor's own values there, and WHP serves its
    /// own value for anything not programmed. WHP reads zero there on
    /// bare-metal, 8370C, and 8573C hosts, which the fingerprint verification of
    /// pass-through backends (`E_CPU_UNLISTED`) expects, so the backend
    /// programs no explicit zero results.
    #[test]
    #[ignore = "requires WHP"]
    fn unlisted_subleaves_read_zero() {
        let Some(WhpPartition {
            partition,
            cpu_profile,
            topology,
            effective,
        }) = whp_partition(1)
        else {
            return;
        };
        let own = test_cpuid::own_cpuid(&topology, &|function, index| {
            native(&partition, function, index).unwrap()
        });
        let cpuid = cpu_profile.partition_cpuid(own).unwrap();
        let cpuid_topology = cpu_profile.cpuid_topology(&topology);
        let vp0 = VpCpuid {
            cpuid: &cpuid,
            exits: &cpu_profile.cpuid_exits,
            topology: &cpuid_topology,
            apic_id: 0,
        };
        let mut indexed: Vec<u32> = effective
            .results()
            .filter(|result| result.index.is_some())
            .map(|result| result.function)
            .collect();
        indexed.dedup();
        let max_basic = effective.lookup(0, 0)[0];
        let max_extended = effective.lookup(0x8000_0000, 0)[0];
        let probes = indexed
            .iter()
            .flat_map(|&function| (0..64).map(move |index| (function, index)))
            .chain((max_basic + 1..=max_basic + 4).map(|function| (function, 0)))
            .chain((max_extended + 1..=max_extended + 4).map(|function| (function, 0)));
        let (mut count, mut listed_failures, mut unlisted) = (0, Vec::new(), Vec::new());
        for (function, index) in probes {
            count += 1;
            let listed = effective.results().find(|result| {
                result.function == function && result.index.is_none_or(|i| i == index)
            });
            let (expected, mask) =
                listed.map_or(([0; 4], [!0; 4]), |result| (result.result, result.mask));
            let actual = normalize_cpuid(
                function,
                index,
                vp0.result(function, index, || native(&partition, function, index))
                    .unwrap(),
            );
            if (0..4).all(|register| (actual[register] ^ expected[register]) & mask[register] == 0)
            {
                continue;
            }
            let line = format!("{function:#x}.{index}: {actual:08x?}");
            if listed.is_some() {
                listed_failures.push(format!("{line} expected {expected:08x?} mask {mask:08x?}"));
            } else {
                unlisted.push(line);
            }
        }
        println!(
            "{}: {count} probes of {} indexed leaves (max basic {max_basic:#x}, max extended {max_extended:#x}); {} unlisted results are not zero:",
            cpu_profile.profile.id(),
            indexed.len(),
            unlisted.len()
        );
        for line in &unlisted {
            println!("  {line}");
        }
        assert!(listed_failures.is_empty(), "{listed_failures:#?}");
        assert!(unlisted.is_empty(), "{unlisted:#?}");
    }

    /// Reads VP 0's view at every entry this host's CPUID enumerates outside
    /// the profile's tables, as the backend's report does, and checks core's
    /// verdict on them (`E_CPU_UNLISTED`): each must read zero.
    #[test]
    #[ignore = "requires WHP"]
    fn host_entries_outside_the_profile_read_zero() {
        let Some(WhpPartition {
            partition,
            cpu_profile,
            topology,
            ..
        }) = whp_partition(1)
        else {
            return;
        };
        let own = test_cpuid::own_cpuid(&topology, &|function, index| {
            native(&partition, function, index).unwrap()
        });
        let cpuid = cpu_profile.partition_cpuid(own).unwrap();
        let cpuid_topology = cpu_profile.cpuid_topology(&topology);
        let vp0 = VpCpuid {
            cpuid: &cpuid,
            exits: &cpu_profile.cpuid_exits,
            topology: &cpuid_topology,
            apic_id: 0,
        };
        let profile = &*cpu_profile.profile;
        let host = host_cpuid();
        let started = std::time::Instant::now();
        let report = unlisted_cpuid(profile, host, |function, index| {
            vp0.result(function, index, || native(&partition, function, index))
        })
        .unwrap();
        let elapsed = started.elapsed();
        let keys: Vec<String> = report
            .iter()
            .map(|leaf| match leaf.index {
                Some(index) => format!("{:#x}.{index}", leaf.function),
                None => format!("{:#x}", leaf.function),
            })
            .collect();
        println!(
            "{}: {} host entries, {} outside the profile, read in {} us: {}",
            profile.id(),
            host.len(),
            report.len(),
            elapsed.as_micros(),
            keys.join(" ")
        );
        let entries: Vec<_> = report
            .iter()
            .map(|leaf| cpu_profile::cpuid::CpuidEntry::new(leaf.function, leaf.index, leaf.result))
            .collect();
        cpu_profile::check_unlisted_cpuid(profile, &entries).unwrap();
    }

    /// The comparison of `tests::core_table_presents_what_the_profile_programming_did`
    /// on WHP: two partitions with this host's profile and the same features,
    /// one programmed from core's complete table and one with the profile
    /// programming of `de39f6aab`, present the same CPUID to VP 0, except the
    /// listed subleaf that ends leaf 0Bh, which the profile programming left
    /// zero, and AMD's topology fields, which it predates.
    #[test]
    #[ignore = "requires WHP"]
    fn core_table_presents_what_the_profile_programming_did_on_whp() {
        const VP_COUNT: u32 = 2;
        let Some(new) = whp_partition(VP_COUNT) else {
            return;
        };
        let profile = &*new.cpu_profile.profile;
        let programming = test_cpuid::profile_programming(profile, VP_COUNT);
        let mut whp_config = whp::PartitionConfig::new().unwrap();
        whp_config
            .set_property(whp::PartitionProperty::ProcessorCount(VP_COUNT))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::CpuidExitList(&programming.exits))
            .unwrap();
        let mut features = whp::capabilities::processor_features().unwrap();
        features.bank0 = WHV_PROCESSOR_FEATURES(new.cpu_profile.features_bank0);
        features.bank1 = WHV_PROCESSOR_FEATURES1(new.cpu_profile.features_bank1);
        whp_config
            .set_property(whp::PartitionProperty::ProcessorFeaturesBanks(features))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::ProcessorXsaveFeatures(
                WHV_PROCESSOR_XSAVE_FEATURES(new.cpu_profile.features_xsave),
            ))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::CpuidResultList2(
                &programming.results,
            ))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::LocalApicEmulationMode(
                whp::abi::WHvX64LocalApicEmulationModeXApic,
            ))
            .unwrap();
        whp_config
            .set_property(whp::PartitionProperty::ExtendedVmExits(
                WHV_EXTENDED_VM_EXITS::X64CpuidExit | WHV_EXTENDED_VM_EXITS::X64MsrExit,
            ))
            .unwrap();
        let old = whp_config.create().unwrap();
        for vp in 0..VP_COUNT {
            old.create_vp(vp).create().unwrap();
        }

        let new_topology = new.cpu_profile.cpuid_topology(&new.topology);
        let old_topology = CpuidTopology::new(&new.topology);
        let new_cpuid = new
            .cpu_profile
            .partition_cpuid(test_cpuid::own_cpuid(&new.topology, &|function, index| {
                native(&new.partition, function, index).unwrap()
            }))
            .unwrap();
        let old_cpuid = partition_cpuid(
            test_cpuid::own_cpuid(&new.topology, &|function, index| {
                native(&old, function, index).unwrap()
            }),
            &programming.overlay,
            &programming.exits,
        )
        .unwrap();
        let view = |partition: &whp::Partition,
                    cpuid: &CpuidLeafSet,
                    exits: &[u32],
                    topology: &CpuidTopology,
                    function,
                    index| {
            let vp0 = VpCpuid {
                cpuid,
                exits,
                topology,
                apic_id: 0,
            };
            let result = vp0
                .result(function, index, || native(partition, function, index))
                .unwrap();
            normalize_cpuid(function, index, result)
        };
        let probes = test_cpuid::probes(&new.effective, profile);
        let mut populated = 0;
        let mut differences = Vec::new();
        for &(function, index) in &probes {
            let ours = view(
                &new.partition,
                &new_cpuid,
                &new.cpu_profile.cpuid_exits,
                &new_topology,
                function,
                index,
            );
            populated += usize::from(ours != [0; 4]);
            if test_cpuid::is_listed_terminator(&new.effective, function, index) {
                let expected = new.effective.lookup(function, index);
                if ours != expected {
                    differences.push(format!(
                        "{function:#x}.{index}: terminator {ours:08x?}, not {expected:08x?}"
                    ));
                }
                continue;
            }
            let theirs = view(
                &old,
                &old_cpuid,
                &programming.exits,
                &old_topology,
                function,
                index,
            );
            let ours = test_cpuid::without_amd_topology(profile, function, ours);
            let theirs = test_cpuid::without_amd_topology(profile, function, theirs);
            if ours != theirs {
                differences.push(format!(
                    "{function:#x}.{index}: core table {ours:08x?}, profile {theirs:08x?}"
                ));
            }
        }
        println!(
            "{}: {} probes, {populated} populated, {} differences; exits {} against {}, results {} against {}",
            profile.id(),
            probes.len(),
            differences.len(),
            new.cpu_profile.cpuid_exits.len(),
            programming.exits.len(),
            new.cpu_profile.cpuid_results,
            programming.results.len()
        );
        assert!(differences.is_empty(), "{differences:#?}");
        assert!(populated >= test_cpuid::nonzero_entries(profile));
    }

    /// A guest whose CPU profile enumerates a control of IA32_SPEC_CTRL can
    /// write the MSR, which the VP's saved state then holds. Checks, with the
    /// processor features of this host's profile, that WHP presents the
    /// profile's controls to the guest and takes the register that the
    /// backend reads and writes for that state. Only the Skylake-SP and Alder
    /// Lake profiles enumerate a control, so the test skips on other hosts.
    #[test]
    #[ignore = "requires WHP"]
    fn host_profile_partition_takes_spec_ctrl_where_it_enumerates_a_control() {
        let Some(WhpPartition {
            partition,
            cpu_profile,
            effective,
            ..
        }) = whp_partition(1)
        else {
            return;
        };
        let enumerates = |lookup: &dyn Fn(u32, u32) -> [u32; 4]| {
            virt::x86::enumerates_spec_ctrl(lookup(7, 0), lookup(0x8000_0008, 0))
        };
        let profile = enumerates(&|function, index| effective.lookup(function, index));
        let presented = enumerates(&|function, index| native(&partition, function, index).unwrap());
        assert_eq!(
            presented, profile,
            "WHP does not present the profile's controls"
        );
        if !profile {
            println!(
                "skipped: the {} profile hides the SPEC_CTRL controls",
                cpu_profile.profile.id()
            );
            return;
        }
        let vp = partition.vp(0);
        assert_eq!(vp.get_register(whp::Register64::SpecCtrl).unwrap(), 0);
        // IBRS, STIBP, and SSBD, each alone and together, and cleared again.
        for value in [1, 2, 4, 7, 0] {
            vp.set_register(whp::Register64::SpecCtrl, value).unwrap();
            assert_eq!(vp.get_register(whp::Register64::SpecCtrl).unwrap(), value);
        }
        println!(
            "{}: the guest's IA32_SPEC_CTRL takes IBRS, STIBP, and SSBD",
            cpu_profile.profile.id()
        );
    }
}
