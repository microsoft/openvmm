// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CPU profile of a KVM partition.
//!
//! Active only for partitions built with
//! [`ProtoPartitionConfig::cpu_profile`](virt::ProtoPartitionConfig::cpu_profile),
//! which have the time ABI too ([`super::time_abi`]). It programs the profile
//! with these KVM mechanisms:
//!
//! - **CPUID.** The partition's CPUID is the CPU profile's complete effective
//!   CPUID, programmed verbatim with `KVM_SET_CPUID2` (each vCPU gets its own
//!   APIC identity), so no KVM leaf remains and the guest sees the Hyper-V
//!   frequency identity instead of KVM's signature. KVM's supported CPUID and
//!   `IA32_ARCH_CAPABILITIES` feature MSR form the surface for the profile's
//!   support check.
//! - **`IA32_ARCH_CAPABILITIES`.** Every vCPU presents the profile's value in
//!   the bits the profile pins, and KVM's own value in the others.
//! - **Pinned MSRs.** The time ABI's MSR filter also denies the MSRs that the
//!   profile pins ([`profile_msr_filter`]), so that every guest access to
//!   them exits to OpenVMM. Under an AMD CPU profile, the filter denies HWCR
//!   and DE_CFG, which OpenVMM serves with the profile's fixed values
//!   ([`AMD_CONFIG_MSRS`]) instead of KVM's own (HWCR reading 0), and AMD's
//!   legacy performance counters ([`AMD_LEGACY_PMU_MSRS`]), which raise #GP:
//!   the CPU time bits give the guest no PMU, but a KVM whose virtual PMU is
//!   on serves the counters to any AMD guest whatever its CPUID says, and
//!   keeps their state in the vCPU, which a snapshot does not hold. Under an
//!   Intel CPU profile, the filter denies HWCR, and OpenVMM raises #GP, as an
//!   Intel CPU does: KVM would otherwise accept the guest's writes of HWCR's
//!   `McStatusWrEn` and `TscFreqSel` bits and read them back, although no
//!   element of the saved state holds them. KVM does not know DE_CFG on an
//!   Intel host, so an access to it exits as one to an unknown MSR, which
//!   raises #GP as well.

use super::KvmPartitionInner;
use cpu_profile::CpuProfile;
use cpu_profile::CpuVendor;
use std::ops::RangeInclusive;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::VpIndex;
use virt::cpu_profile::CpuProfileBackend;
use virt::cpu_profile::msr::AMD_CONFIG_MSRS;
use virt::cpu_profile::msr::MSR_AMD_HWCR;
use virt::cpu_profile::msr::amd_config_msr_read;
use virt::cpu_profile::msr::amd_config_msr_write;
use virt::cpu_profile::surface::SupportedCpuSurface;
use virt::cpu_profile::surface::SupportedMsrValue;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::x86::MsrError;
use x86defs::cpuid::CpuidFunction;

/// `IA32_ARCH_CAPABILITIES`, which the CPU profile pins.
pub(crate) const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x10a;

/// AMD's legacy performance counters, which a time ABI partition with an AMD
/// CPU profile hides: `PerfEvtSel0` through `PerfEvtSel3`
/// (`0xc0010000..=0xc0010003`) and `PerfCtr0` through `PerfCtr3`
/// (`0xc0010004..=0xc0010007`).
///
/// A guest has no PMU: the CPU time bits clear CPUID leaf `0xa`, and the
/// profiles clear `PerfCtrExtCore`. A KVM whose virtual PMU is on, as on a
/// bare-metal AMD host, still serves these four counters to every AMD guest,
/// whatever its CPUID says, and keeps their values in the vCPU, where no
/// element of the saved state reaches them, so a restore would drop a guest's
/// programming. Where the virtual PMU is off, KVM reads them as 0 and ignores
/// writes. They raise #GP instead, as an MSR that the guest's CPU lacks does;
/// Linux finds no counter and uses its software events only.
pub(crate) const AMD_LEGACY_PMU_MSRS: RangeInclusive<u32> =
    x86defs::X86X_AMD_MSR_PERF_EVT_SEL0..=x86defs::X86X_AMD_MSR_PERF_CTR3;

/// Returns the MSR filter ranges that a CPU profile of `vendor` adds to the
/// time ABI's ([`identity_msr_filter`](super::time_abi::identity_msr_filter)):
/// for AMD, AMD's configuration MSRs ([`AMD_CONFIG_MSRS`]), which KVM would
/// otherwise serve itself (HWCR reading 0, and DE_CFG reading what the VMM
/// last set), and its legacy performance counters ([`AMD_LEGACY_PMU_MSRS`]).
/// For Intel, which does not define HWCR, the filter denies HWCR, which KVM
/// would otherwise keep for the guest without saving it.
pub(crate) fn profile_msr_filter(vendor: CpuVendor) -> Vec<kvm::MsrFilterRange> {
    match vendor {
        CpuVendor::Amd => AMD_CONFIG_MSRS
            .iter()
            .map(|&(msr, _)| kvm::MsrFilterRange::deny(msr..=msr))
            .chain([kvm::MsrFilterRange::deny(AMD_LEGACY_PMU_MSRS)])
            .collect(),
        CpuVendor::Intel => vec![kvm::MsrFilterRange::deny(MSR_AMD_HWCR..=MSR_AMD_HWCR)],
    }
}

/// Returns the partition CPUID: the configured CPUID verbatim. It is the CPU
/// profile's complete effective CPUID (the profile's leaves, OpenVMM's
/// topology leaves and APIC mode, and the identity and explicit zero leaves),
/// so neither KVM's supported CPUID nor any other source adds a leaf or a
/// bit. `bind` sets each vCPU's own APIC identity in the per-VP fields.
pub(crate) fn partition_cpuid(cpuid: &CpuidLeafSet) -> CpuidLeafSet {
    CpuidLeafSet::new(cpuid.leaves().to_vec())
}

/// Returns the CPU surface KVM supports on this host, for the CPU profile's
/// support check (`E_PROFILE_UNSUPPORTED`): `supported` is
/// `KVM_GET_SUPPORTED_CPUID` as the partition queries it (without permission
/// for dynamically enabled XSAVE features), the physical address width is
/// the one it reports, and `arch_capabilities` is KVM's
/// `IA32_ARCH_CAPABILITIES` feature MSR, any bit of which the VMM may present
/// clear. AMD's PSFD is cleared where KVM advertises it without the
/// SPEC_CTRL access that a guest needs to use it (see `strip_psfd_leaf`), so
/// a profile that sets it fails the check instead of losing it silently.
pub(crate) fn supported_surface(
    supported: &[kvm::kvm_cpuid_entry2],
    arch_capabilities: u64,
) -> SupportedCpuSurface {
    let mut cpuid = cpuid_leaves(supported);
    if let Some(psfd_fixup) = super::strip_psfd_leaf(&CpuidLeafSet::new(cpuid.clone())) {
        for leaf in cpuid
            .iter_mut()
            .filter(|leaf| leaf.function == psfd_fixup.function)
        {
            psfd_fixup.apply(&mut leaf.result);
        }
    }
    let physical_address_width = cpuid
        .iter()
        .find(|leaf| leaf.function == CpuidFunction::ExtendedAddressSpaceSizes.0)
        .map_or(0, |leaf| leaf.result[0] as u8);
    SupportedCpuSurface {
        cpuid,
        physical_address_width,
        msrs: vec![SupportedMsrValue {
            index: MSR_IA32_ARCH_CAPABILITIES,
            supported: arch_capabilities,
            controllable: !0,
        }],
    }
}

/// Returns the `IA32_ARCH_CAPABILITIES` value that every vCPU presents under
/// `profile`: the profile's pinned bits, and KVM's own value (`supported`) in
/// the bits it leaves to the backend. `None` when the profile pins no value
/// or its CPUID (`cpuid`) does not enumerate the MSR, which then raises #GP
/// and keeps KVM's default.
pub(crate) fn profile_arch_capabilities(
    profile: &CpuProfile,
    supported: u64,
    cpuid: &CpuidLeafSet,
) -> Option<u64> {
    let (value, mask) = profile.msr(MSR_IA32_ARCH_CAPABILITIES)?;
    let leaf7_edx = cpuid.result(CpuidFunction::ExtendedFeatures.0, 0, &[0; 4])[3];
    let enumerated =
        x86defs::cpuid::ExtendedFeatureSubleaf0Edx::from(leaf7_edx).arch_capabilities();
    enumerated.then_some((value & mask) | (supported & !mask))
}

/// Converts the KVM CPUID entries programmed for a VP to CPUID leaves.
pub(crate) fn cpuid_leaves(entries: &[kvm::kvm_cpuid_entry2]) -> Vec<CpuidLeaf> {
    entries
        .iter()
        .map(|entry| {
            let leaf = CpuidLeaf::new(entry.function, [entry.eax, entry.ebx, entry.ecx, entry.edx]);
            if entry.flags & kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0 {
                leaf.indexed(entry.index)
            } else {
                leaf
            }
        })
        .collect()
}

/// The CPU profile state of a KVM partition.
#[derive(Debug)]
pub(crate) struct KvmCpuProfile {
    /// The CPU surface KVM supports, taken when the partition was created.
    surface: SupportedCpuSurface,
    /// The `IA32_ARCH_CAPABILITIES` value of every vCPU, from the CPU
    /// profile ([`profile_arch_capabilities`]).
    arch_capabilities: Option<u64>,
    /// Whether the CPU profile is AMD's, so that OpenVMM serves AMD's
    /// configuration MSRs, which [`profile_msr_filter`] routes to it, and
    /// raises #GP for AMD's legacy performance counters, which it routes
    /// there too. Under another vendor's, HWCR raises #GP instead.
    amd_config_msrs: bool,
}

impl KvmCpuProfile {
    /// Returns the CPU profile state of a new partition: `surface`,
    /// `arch_capabilities`, and `vendor` come from the partition's CPU
    /// profile.
    pub(crate) fn new(
        surface: SupportedCpuSurface,
        arch_capabilities: Option<u64>,
        vendor: CpuVendor,
    ) -> Self {
        Self {
            surface,
            arch_capabilities,
            amd_config_msrs: vendor == CpuVendor::Amd,
        }
    }

    /// Presents the CPU profile's `IA32_ARCH_CAPABILITIES` on `vp`, with a
    /// host-initiated write after its CPUID is set: KVM accepts the MSR only
    /// for a vCPU whose CPUID enumerates it, and keeps the value across
    /// resets.
    pub(crate) fn set_arch_capabilities(
        &self,
        vp: &kvm::Processor<'_>,
    ) -> Result<(), TimeAbiError> {
        let Some(value) = self.arch_capabilities else {
            return Ok(());
        };
        vp.set_msrs(&[(MSR_IA32_ARCH_CAPABILITIES, value)])
            .map_err(|err| {
                TimeAbiError::new(
                    TimeAbiCode::ProfileUnsupported,
                    format!(
                        "KVM cannot present the CPU profile's IA32_ARCH_CAPABILITIES {value:#x}: \
                         {err:#}"
                    ),
                )
            })
    }

    /// Whether a guest access to `msr` raises #GP: AMD's legacy performance
    /// counters under an AMD CPU profile, or HWCR under another vendor's,
    /// whose CPU does not define it.
    fn hides_msr(&self, msr: u32) -> bool {
        (self.amd_config_msrs && AMD_LEGACY_PMU_MSRS.contains(&msr))
            || (!self.amd_config_msrs && msr == MSR_AMD_HWCR)
    }

    /// Handles a guest read of `msr` that exited to user space. `None` means
    /// the CPU profile does not pin the MSR.
    pub(crate) fn read_msr(&self, vp: VpIndex, msr: u32) -> Option<Result<u64, MsrError>> {
        if self.hides_msr(msr) {
            tracelimit::info_ratelimited!(vp = vp.index(), msr, "hidden MSR read raises #GP");
            return Some(Err(MsrError::InvalidAccess));
        }
        if self.amd_config_msrs {
            return amd_config_msr_read(msr).map(Ok);
        }
        None
    }

    /// Handles a guest write of `value` to `msr` that exited to user space.
    /// `None` means the CPU profile does not pin the MSR.
    pub(crate) fn write_msr(
        &self,
        vp: VpIndex,
        msr: u32,
        value: u64,
    ) -> Option<Result<(), MsrError>> {
        if self.hides_msr(msr) {
            tracelimit::info_ratelimited!(
                vp = vp.index(),
                msr,
                value,
                "hidden MSR write raises #GP"
            );
            return Some(Err(MsrError::InvalidAccess));
        }
        if self.amd_config_msrs {
            return amd_config_msr_write(msr, value);
        }
        None
    }
}

impl CpuProfileBackend for KvmPartitionInner {
    fn effective_cpuid(&self) -> Result<Vec<CpuidLeaf>, TimeAbiError> {
        Ok(cpuid_leaves(&self.bsp_cpuid))
    }

    fn supported_cpu_surface(&self) -> Result<Option<SupportedCpuSurface>, TimeAbiError> {
        Ok(self
            .cpu_profile
            .as_ref()
            .map(|cpu_profile| cpu_profile.surface.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::time_abi::check_capabilities;
    use virt::time_abi::identity::HYPERVISOR_CPUID_RANGE;
    use virt::time_abi::identity::time_abi_cpuid;
    use virt::time_abi::msr::MSR_VP_INDEX;

    fn kvm_entry(function: u32, index: Option<u32>, result: [u32; 4]) -> kvm::kvm_cpuid_entry2 {
        kvm::kvm_cpuid_entry2 {
            function,
            index: index.unwrap_or(0),
            flags: if index.is_some() {
                kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX
            } else {
                0
            },
            eax: result[0],
            ebx: result[1],
            ecx: result[2],
            edx: result[3],
            ..Default::default()
        }
    }

    #[test]
    fn filter_denies_exactly_the_pinned_msrs() {
        let amd = [
            (0xc001_0015, 0xc001_0015),
            (0xc001_1029, 0xc001_1029),
            (0xc001_0000, 0xc001_0007),
        ];
        for (vendor, owned) in [
            // HWCR is the first of AMD's ranges.
            (CpuVendor::Intel, &amd[..1]),
            (CpuVendor::Amd, &amd[..]),
        ] {
            let filter = profile_msr_filter(vendor);
            assert_eq!(filter.len(), owned.len(), "{vendor}");
            for (range, &(first, last)) in filter.iter().zip(owned) {
                assert_eq!(range.base, first, "{vendor}");
                assert_eq!(range.base + range.nmsrs - 1, last, "{vendor}");
                assert!(range.read && range.write, "{vendor}");
                assert!(range.bitmap.iter().all(|&byte| byte == 0), "{vendor}");
            }
        }
    }

    #[test]
    fn supported_surface_is_kvms_cpuid_width_and_arch_capabilities() {
        let supported = [
            kvm_entry(0, None, [0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
            kvm_entry(7, Some(0), [0, 0xd19f_4fbb, 0, 0xbc00_0400]),
            // A 46-bit physical address width.
            kvm_entry(0x8000_0008, None, [0x302e, 0, 0, 0]),
        ];
        let surface = supported_surface(&supported, 0x4000_0000_0c00_00eb);
        let leaves: Vec<_> = surface
            .cpuid
            .iter()
            .map(|leaf| (leaf.function, leaf.index, leaf.result))
            .collect();
        assert_eq!(
            leaves,
            [
                (0, None, [0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
                (7, Some(0), [0, 0xd19f_4fbb, 0, 0xbc00_0400]),
                (0x8000_0008, None, [0x302e, 0, 0, 0]),
            ]
        );
        assert_eq!(surface.physical_address_width, 46);
        let msrs: Vec<_> = surface
            .msrs
            .iter()
            .map(|msr| (msr.index, msr.supported, msr.controllable))
            .collect();
        assert_eq!(msrs, [(0x10a, 0x4000_0000_0c00_00eb, !0)]);
    }

    #[test]
    fn supported_surface_clears_psfd_without_spec_ctrl() {
        // AMD's PSFD (0x80000008 EBX[28]) without IBRS, STIBP, or SSBD: KVM
        // would not let the guest write SPEC_CTRL to use it.
        let psfd = 1 << 28;
        let lone = [kvm_entry(0x8000_0008, None, [0x30, psfd, 0, 0])];
        assert_eq!(supported_surface(&lone, 0).cpuid[0].result[1], 0);
        // With SSBD (bit 24), SPEC_CTRL is the guest's, and PSFD stays.
        let ssbd = 1 << 24;
        let with_ssbd = [kvm_entry(0x8000_0008, None, [0x30, psfd | ssbd, 0, 0])];
        assert_eq!(
            supported_surface(&with_ssbd, 0).cpuid[0].result[1],
            psfd | ssbd
        );
    }

    #[test]
    fn arch_capabilities_follow_the_profile() {
        // KVM 7.0 on a Skylake-SP host presents ITS_NO (bit 62), RFDS_NO
        // (27), SKIP_L1DFL_VMENTRY (3), and IF_PSCHANGE_MC_NO (6).
        let supported = (1 << 62) | (1 << 27) | (1 << 3) | (1 << 6);
        let enumerated = CpuidLeafSet::new(vec![CpuidLeaf::new(7, [0, 0, 0, 1 << 29]).indexed(0)]);
        // The Skylake profile pins its whole mask clear, ITS_NO included;
        // outside it, KVM's own value stays.
        let skylake = cpu_profile::pinned("intel.skylake-sp.v1").unwrap();
        assert_eq!(
            profile_arch_capabilities(skylake, supported, &enumerated),
            Some(1 << 6)
        );
        // The Ice Lake profile pins RDCL_NO, MDS_NO, TAA_NO, and RFDS_NO set.
        let icelake = cpu_profile::pinned("intel.icelake-sp.v1").unwrap();
        assert_eq!(
            profile_arch_capabilities(icelake, supported, &enumerated),
            Some(0x0800_0121 | (1 << 6))
        );
        // Without the CPUID enumeration the guest's reads raise #GP, and KVM
        // would refuse the write: nothing is presented.
        assert_eq!(
            profile_arch_capabilities(skylake, supported, &CpuidLeafSet::new(Vec::new())),
            None
        );
    }

    fn kvm_like_base() -> Vec<CpuidLeaf> {
        vec![
            CpuidLeaf::new(0, [0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
            CpuidLeaf::new(
                1,
                [
                    0x0005_0654,
                    0x0010_0800,
                    0xfffa_3203 | (1 << 24),
                    0x0f8b_fbff,
                ],
            ),
            CpuidLeaf::new(6, [0x4, 0, 0, 0]),
            CpuidLeaf::new(7, [0, 0xd19f_4fbb | (1 << 1), 0, 0]).indexed(0),
            CpuidLeaf::new(0xa, [0x0740_4f04, 0, 0, 0x603]),
            CpuidLeaf::new(0x15, [2, 0xd4, 0x017d_7840, 0]),
            // KVM's signature and features, and a stray leaf at another
            // hypervisor base.
            CpuidLeaf::new(0x4000_0000, [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d]),
            CpuidLeaf::new(0x4000_0001, [0x0100_8efb, 0, 0, 0]),
            CpuidLeaf::new(0x4000_0100, [0x4000_0101, 0x4b4d_564b, 0x564b_4d56, 0x4d]),
            CpuidLeaf::new(0x8000_0000, [0x8000_0008, 0, 0, 0]),
            CpuidLeaf::new(0x8000_0001, [0, 0, 0x121, 0x2c10_0800]),
            CpuidLeaf::new(0x8000_0007, [0, 0, 0, 0x100]),
        ]
    }

    /// An effective CPUID shaped like a CPU profile's: the CPU's leaves
    /// without a hypervisor leaf, and the time ABI's identity, zero, and time
    /// leaves.
    fn effective_like(vp_count: u32) -> CpuidLeafSet {
        let mut leaves: Vec<_> = kvm_like_base()
            .into_iter()
            .filter(|leaf| !HYPERVISOR_CPUID_RANGE.contains(&leaf.function))
            .collect();
        leaves.extend(time_abi_cpuid(vp_count, true).leaves().iter().copied());
        CpuidLeafSet::new(leaves)
    }

    #[test]
    fn partition_cpuid_is_the_time_abi_cpuid_verbatim() {
        let time_abi = effective_like(4);
        let cpuid = partition_cpuid(&time_abi);
        let leaves = |set: &CpuidLeafSet| -> Vec<_> {
            set.leaves()
                .iter()
                .map(|leaf| (leaf.function, leaf.index, leaf.result, leaf.mask))
                .collect()
        };
        assert_eq!(leaves(&cpuid), leaves(&time_abi));
        let mut lookup = |leaf, subleaf| cpuid.result(leaf, subleaf, &[0; 4]);
        virt::time_abi::identity::check_identity(&mut lookup, 4).unwrap();
        virt::cpu_profile::time_bits::check_time_bits(&mut lookup, true).unwrap();
        // No KVM signature at any base, and a leaf the table does not list
        // reads zero.
        assert_eq!(cpuid.result(0x4000_0100, 0, &[0; 4]), [0; 4]);
        assert_eq!(cpuid.result(0x8000_001f, 0, &[0; 4]), [0; 4]);
    }

    #[test]
    fn capabilities_of_the_partition_cpuid_exclude_hv1() {
        let topology = vm_topology::processor::TopologyBuilder::new_x86()
            .build(2)
            .unwrap();
        let cpuid = partition_cpuid(&effective_like(2));
        let mut lookup = |leaf, subleaf| {
            let mut result = cpuid.result(leaf, subleaf, &[0; 4]);
            if leaf == 1 {
                // Match the topology's APIC mode and drop XSAVE, which the
                // fake CPUID does not describe.
                result[2] &= !((1 << 21) | (1 << 26) | (1 << 27));
                if topology.apic_mode() != vm_topology::processor::x86::ApicMode::XApic {
                    result[2] |= 1 << 21;
                }
            }
            result
        };
        let caps = virt::PartitionCapabilities::from_cpuid(
            &topology,
            &mut virt::time_abi::identity::capabilities_cpuid(&mut lookup),
        )
        .unwrap();
        check_capabilities(&caps).unwrap();
        let unmasked = virt::PartitionCapabilities::from_cpuid(&topology, &mut lookup).unwrap();
        assert!(check_capabilities(&unmasked).is_err());
    }

    #[test]
    fn cpuid_leaves_keep_significant_indices() {
        let entries = [
            kvm::kvm_cpuid_entry2 {
                function: 7,
                index: 0,
                flags: kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
                ebx: 0x1234,
                ..Default::default()
            },
            kvm::kvm_cpuid_entry2 {
                function: 0x4000_0001,
                index: 0,
                flags: 0,
                eax: 0x3123_7648,
                ..Default::default()
            },
        ];
        let leaves = cpuid_leaves(&entries);
        assert_eq!(
            (leaves[0].function, leaves[0].index, leaves[0].result),
            (7, Some(0), [0, 0x1234, 0, 0])
        );
        assert_eq!(
            (leaves[1].function, leaves[1].index, leaves[1].result),
            (0x4000_0001, None, [0x3123_7648, 0, 0, 0])
        );
    }

    fn cpu_profile(vendor: CpuVendor) -> KvmCpuProfile {
        KvmCpuProfile::new(SupportedCpuSurface::default(), None, vendor)
    }

    /// Maps an MSR exit result to `Some(Ok(value))`, `Some(Err(()))` for #GP,
    /// or `None` when the CPU profile does not pin the MSR.
    fn outcome<T>(result: Option<Result<T, MsrError>>) -> Option<Result<T, ()>> {
        result.map(|result| {
            result.map_err(|err| assert!(matches!(err, MsrError::InvalidAccess), "{err:?}"))
        })
    }

    /// Under an Intel profile, HWCR, which an Intel CPU does not define,
    /// raises #GP: KVM would otherwise keep what the guest writes to it,
    /// which no element of the saved state holds.
    #[test]
    fn msr_exits_reject_hwcr_under_an_intel_profile() {
        let cpu_profile = cpu_profile(CpuVendor::Intel);
        let vp = VpIndex::new(0);
        assert_eq!(outcome(cpu_profile.read_msr(vp, MSR_AMD_HWCR)), Some(Err(())));
        for value in [0, 1 << 24, 1 << 24 | 1 << 18, u64::MAX] {
            assert_eq!(
                outcome(cpu_profile.write_msr(vp, MSR_AMD_HWCR, value)),
                Some(Err(())),
                "{value:#x}"
            );
        }
    }

    /// Under an AMD profile, the filter routes HWCR and DE_CFG to OpenVMM,
    /// which serves the profile's fixed values.
    #[test]
    fn msr_exits_serve_amd_config_msrs_under_an_amd_profile() {
        let cpu_profile = cpu_profile(CpuVendor::Amd);
        let vp = VpIndex::new(1);
        let read = |msr| outcome(cpu_profile.read_msr(vp, msr));
        let write = |msr, value| outcome(cpu_profile.write_msr(vp, msr, value));
        assert_eq!(read(0xc001_0015), Some(Ok(1 << 24)));
        assert_eq!(read(0xc001_1029), Some(Ok(1 << 1)));
        assert_eq!(write(0xc001_0015, 1 << 24), Some(Ok(())));
        assert_eq!(write(0xc001_0015, 1 << 24 | 1 << 30), Some(Err(())));
        assert_eq!(write(0xc001_1029, 0), Some(Err(())));
        // The time ABI serves the identity and the hidden MSRs.
        assert_eq!(read(MSR_VP_INDEX), None);
        assert_eq!(read(0x3b), None);
        assert_eq!(read(0xc001_0010), None);
    }

    /// Under an AMD profile, the filter routes AMD's legacy performance
    /// counters to OpenVMM, which raises #GP, and nothing around them.
    #[test]
    fn msr_exits_hide_the_legacy_pmu_under_an_amd_profile() {
        let cpu_profile = cpu_profile(CpuVendor::Amd);
        let vp = VpIndex::new(0);
        let read = |msr| outcome(cpu_profile.read_msr(vp, msr));
        let write = |msr, value| outcome(cpu_profile.write_msr(vp, msr, value));
        // PerfEvtSel0-3 and PerfCtr0-3, whatever a guest writes.
        for msr in 0xc001_0000..=0xc001_0007 {
            assert_eq!(read(msr), Some(Err(())), "{msr:#x}");
            assert_eq!(write(msr, 0), Some(Err(())), "{msr:#x}");
            assert_eq!(write(msr, 0x0053_0076), Some(Err(())), "{msr:#x}");
        }
        // The registers on both sides of them are not hidden: PERF_CTL0, the
        // first of the extended core counters, and the system configuration.
        for msr in [
            0xbfff_ffff,
            0xc000_ffff,
            0xc001_0008,
            0xc001_0010,
            0xc001_0200,
        ] {
            assert_eq!(read(msr), None, "{msr:#x}");
            assert_eq!(write(msr, 0), None, "{msr:#x}");
        }
    }
}

/// Tests against the host's KVM.
#[cfg(test)]
mod kvm_tests {
    use super::*;
    use crate::arch::x86_64::test_guest::GuestRam;
    use super::super::time_abi::KvmTimeAbi;
    use super::super::time_abi::install_identity_msr_filter;
    use kvm::Exit;
    use std::sync::Arc;
    use test_with_tracing::test;
    use virt::cpu_profile::msr::MSR_AMD_DE_CFG;
    use virt::time_abi::TimeAbiMsrs;

    fn partition(vp_count: u32) -> kvm::Partition {
        let kvm = kvm::Kvm::new().unwrap();
        let mut vm = kvm.new_vm(kvm::VmType::Default).unwrap();
        for vcpu in 0..vp_count {
            vm.add_vp(vcpu).unwrap();
        }
        vm
    }

    const CODE_GPA: u64 = 0x1000;
    const HANDLER_GPA: u64 = 0x2000;
    /// The guest's data: the MSR that it accesses, the value that it writes,
    /// and the value that its read returns.
    const MSR_GPA: u64 = 0x3000;
    const WRITE_GPA: u64 = 0x3008;
    const READ_GPA: u64 = 0x3010;
    /// The ports that the guest reports to: its #GP handler ran, its WRMSR
    /// finished, with a fault or without one, and the guest is done.
    const FAULT_PORT: u8 = 0x82;
    const WROTE_PORT: u8 = 0x81;
    const DONE_PORT: u8 = 0x80;
    const GP_VECTOR: u64 = 13;
    /// The bits of HWCR that KVM accepts: `McStatusWrEn` and `TscFreqSel`.
    const HWCR_KVM_BITS: u64 = (1 << 18) | (1 << 24);

    /// What a real-mode guest saw when it wrote a value to an MSR and read it.
    struct MsrAccess {
        /// What the guest reported, in order.
        reports: Vec<u8>,
        /// The accesses that exited to OpenVMM, writes as `true`.
        exits: Vec<(bool, u32)>,
        /// What its RDMSR returned: 0 if it faulted.
        read: u64,
        /// The MSR as KVM itself holds it, which no element of a VP's saved
        /// state holds, or `None` if KVM does not know the MSR.
        kvm_value: Option<u64>,
    }

    /// Runs a real-mode guest in a VM with the MSR filter and the MSR exit
    /// handling of a time ABI partition with a CPU profile of `vendor`. The
    /// guest writes `value` to `msr` and reads `msr`, and its #GP handler
    /// skips the two-byte WRMSR or RDMSR that faulted.
    fn access_msr(vendor: CpuVendor, msr: u32, value: u64) -> MsrAccess {
        kvm::init();
        let vm = partition(1);
        install_identity_msr_filter(&vm, &profile_msr_filter(vendor)).unwrap();
        let time_abi = KvmTimeAbi::new(&vm, &[0], Arc::new(TimeAbiMsrs::new())).unwrap();
        let cpu_profile = KvmCpuProfile::new(SupportedCpuSurface::default(), None, vendor);

        let ram = GuestRam::new(&vm, 0x10000);
        ram.write(
            GP_VECTOR * 4,
            &[HANDLER_GPA as u8, (HANDLER_GPA >> 8) as u8, 0, 0],
        );
        ram.write(
            CODE_GPA,
            &[
                0x66, 0x8b, 0x0e, 0x00, 0x30, // mov ecx, [MSR_GPA]
                0x66, 0xa1, 0x08, 0x30, // mov eax, [WRITE_GPA]
                0x66, 0x8b, 0x16, 0x0c, 0x30, // mov edx, [WRITE_GPA + 4]
                0x0f, 0x30, // wrmsr
                0xe6, WROTE_PORT, // out WROTE_PORT, al
                0x66, 0x8b, 0x0e, 0x00, 0x30, // mov ecx, [MSR_GPA]
                0x66, 0x31, 0xc0, // xor eax, eax
                0x66, 0x31, 0xd2, // xor edx, edx
                0x0f, 0x32, // rdmsr
                0x66, 0xa3, 0x10, 0x30, // mov [READ_GPA], eax
                0x66, 0x89, 0x16, 0x14, 0x30, // mov [READ_GPA + 4], edx
                0xe6, DONE_PORT, // out DONE_PORT, al
                0xeb, 0xfe, // jmp $
            ],
        );
        ram.write(
            HANDLER_GPA,
            &[
                0xe6, FAULT_PORT, // out FAULT_PORT, al
                0x89, 0xe5, // mov bp, sp
                0x83, 0x46, 0x00, 0x02, // add word [bp], 2
                0xcf, // iret
            ],
        );
        ram.write(MSR_GPA, &u64::from(msr).to_le_bytes());
        ram.write(WRITE_GPA, &value.to_le_bytes());

        let vp = vm.vp(0);
        let mut sregs = vp.get_sregs().unwrap();
        sregs.cs.selector = 0;
        sregs.cs.base = 0;
        vp.set_sregs(&sregs).unwrap();
        vp.set_regs(&kvm::kvm_regs {
            rip: CODE_GPA,
            rsp: 0x8000,
            rflags: 2,
            ..Default::default()
        })
        .unwrap();

        let mut reports = Vec::new();
        let mut exits = Vec::new();
        let mut runner = vp.runner();
        while reports.last() != Some(&DONE_PORT) {
            assert!(reports.len() < 16, "the guest runs away: {reports:x?}");
            // As the VP's run loop handles the exits: an MSR that neither the
            // time ABI nor the CPU profile handles is unrecognized, and raises
            // #GP.
            match runner.run().unwrap() {
                Exit::IoOut { port, .. } => reports.push(port.try_into().unwrap()),
                Exit::MsrRead { index, data, error } => {
                    exits.push((false, index));
                    match time_abi
                        .read_msr(VpIndex::BSP, index)
                        .or_else(|| cpu_profile.read_msr(VpIndex::BSP, index))
                    {
                        Some(Ok(value)) => *data = value,
                        _ => *error = 1,
                    }
                }
                Exit::MsrWrite { index, data, error } => {
                    exits.push((true, index));
                    let result = time_abi
                        .write_msr(VpIndex::BSP, index, data)
                        .or_else(|| cpu_profile.write_msr(VpIndex::BSP, index, data));
                    if !matches!(result, Some(Ok(()))) {
                        *error = 1;
                    }
                }
                exit => panic!("unexpected exit: {exit:?}"),
            }
        }
        let mut held = [0];
        let kvm_value = vp.get_msrs(&[msr], &mut held).ok().map(|()| held[0]);
        MsrAccess {
            reports,
            exits,
            read: ram.read_u64(READ_GPA),
            kvm_value,
        }
    }

    /// An Intel CPU does not define HWCR, so its access raises #GP, rather
    /// than reach KVM, which keeps the McStatusWrEn and TscFreqSel bits that
    /// the guest writes for it to read, although a save does not hold them.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn hwcr_raises_gp_under_an_intel_profile() {
        let access = access_msr(CpuVendor::Intel, MSR_AMD_HWCR, HWCR_KVM_BITS);
        assert_eq!(
            access.reports,
            [FAULT_PORT, WROTE_PORT, FAULT_PORT, DONE_PORT]
        );
        assert_eq!(access.exits, [(true, MSR_AMD_HWCR), (false, MSR_AMD_HWCR)]);
        assert_eq!(access.read, 0);
        assert_eq!(access.kvm_value, Some(0), "KVM holds the guest's write");
    }

    /// DE_CFG is SVM's on KVM, so on an Intel host it is unknown to KVM, and
    /// its access exits as one to an unknown MSR, which raises #GP.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn de_cfg_raises_gp_under_an_intel_profile() {
        let leaf = safe_intrinsics::cpuid(0, 0);
        if [leaf.ebx, leaf.edx, leaf.ecx] != [0x756e_6547, 0x4965_6e69, 0x6c65_746e] {
            tracing::info!("the host is not Intel's, so KVM serves DE_CFG itself");
            return;
        }
        let access = access_msr(CpuVendor::Intel, MSR_AMD_DE_CFG, 1 << 1);
        assert_eq!(
            access.reports,
            [FAULT_PORT, WROTE_PORT, FAULT_PORT, DONE_PORT]
        );
        assert_eq!(access.read, 0);
    }

    /// An AMD profile keeps the profile's fixed values, whatever KVM would
    /// hold: a write of the value that a read returns changes nothing, and any
    /// other value raises #GP.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn amd_config_msrs_read_their_fixed_values_under_an_amd_profile() {
        for (msr, fixed) in AMD_CONFIG_MSRS {
            for (value, reports) in [
                (fixed, vec![WROTE_PORT, DONE_PORT]),
                (fixed ^ (1 << 18), vec![FAULT_PORT, WROTE_PORT, DONE_PORT]),
            ] {
                let access = access_msr(CpuVendor::Amd, msr, value);
                assert_eq!(access.reports, reports, "{msr:#x} {value:#x}");
                assert_eq!(
                    access.exits,
                    [(true, msr), (false, msr)],
                    "{msr:#x} {value:#x}"
                );
                assert_eq!(access.read, fixed, "{msr:#x} {value:#x}");
            }
        }
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn profile_arch_capabilities_reach_the_vcpu() {
        let kvm = kvm::Kvm::new().unwrap();
        let surface = supported_surface(
            &kvm.supported_cpuid().unwrap(),
            kvm.feature_msr(MSR_IA32_ARCH_CAPABILITIES).unwrap(),
        );
        assert!(surface.physical_address_width >= 36);
        let supported = surface.msrs[0].supported;
        tracing::info!(
            supported = format_args!("{supported:#x}"),
            "KVM's ARCH_CAPABILITIES"
        );
        let vm = partition(1);
        // KVM accepts the MSR once the vCPU's CPUID enumerates it.
        let enumerated = CpuidLeafSet::new(vec![CpuidLeaf::new(7, [0, 0, 0, 1 << 29]).indexed(0)]);
        vm.vp(0)
            .set_cpuid(&[kvm::kvm_cpuid_entry2 {
                function: 7,
                flags: kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
                edx: 1 << 29,
                ..Default::default()
            }])
            .unwrap();
        let profile = cpu_profile::pinned("intel.skylake-sp.v1").unwrap();
        let value = profile_arch_capabilities(profile, supported, &enumerated).unwrap();
        let cpu_profile = KvmCpuProfile::new(surface, Some(value), profile.cpu_vendor());
        cpu_profile.set_arch_capabilities(&vm.vp(0)).unwrap();
        let mut read = [0];
        vm.vp(0)
            .get_msrs(&[MSR_IA32_ARCH_CAPABILITIES], &mut read)
            .unwrap();
        assert_eq!(read[0], value);
        assert_eq!(read[0] & (1 << 62), 0, "ITS_NO is pinned clear");
    }
}
