// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! This module implements support for KVM on x86_64.

mod cpu_contract;
mod cpu_profile;
mod extint;
mod fingerprint;
mod gif;
mod init_sipi;
mod lapic_timer;
mod machine_check;
mod msr_state;
mod pkru;
mod reftime;
mod regs;
mod shadow;
mod smm;
pub(crate) mod snp;
#[cfg(test)]
mod test_guest;
mod time_abi;
mod vm_state;
mod vp_state;
mod xsave;

pub(crate) use cpu_profile::KvmCpuProfile;
pub(crate) use reftime::KvmReferenceTime;
pub(crate) use time_abi::KvmTimeAbi;
pub(crate) use vp_state::seg_reg;
pub(crate) use vp_state::table_reg;

use crate::KvmError;
use crate::KvmPartition;
use crate::KvmPartitionInner;
use crate::KvmProcessorBinder;
use crate::KvmRunVpError;
use crate::SnpError;
use crate::SnpLaunchState;
use crate::gsi::GsiRouting;
use crate::gsi::KvmIrqFdState;
use crate::gsi::MsiRouteBuilder;
use crate::memory::KvmMemoryBackingMode;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use hv1_emulator::message_queues::MessageQueues;
use hv1_emulator::pages::OverlayPage;
use hvdef::HV_PAGE_SIZE;
use hvdef::HvError;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvSynicScontrol;
use hvdef::HvSynicSimpSiefp;
use hvdef::HypercallCode;
use hvdef::Vtl;
use hvdef::hypercall::Control;
use inspect::Inspect;
use inspect::InspectMut;
use kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
use kvm::kvm_ioeventfd_flag_nr_datamatch;
use kvm::kvm_ioeventfd_flag_nr_deassign;
use pal_event::Event;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::fs::OpenOptions;
use std::future::poll_fn;
use std::io;
use std::os::unix::prelude::*;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;
use thiserror::Error;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::Hv1;
use virt::NeedsYield;
use virt::Partition;
use virt::PartitionAccessState;
use virt::PartitionConfig;
use virt::Processor;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::ResetPartition;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::ApicInterrupt;
use virt::irqcon::DeliveryMode;
use virt::irqcon::IoApicRouting;
use virt::state::StateElement;
use virt::time_abi::msr::MSR_TSC_INVARIANT_CONTROL;
use virt::vm::AccessVmState;
use virt::x86::HardwareBreakpoint;
use virt::x86::max_physical_address_size_from_cpuid;
use virt::x86::vp::AccessVpState;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::x86::ApicMode;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::interrupt::Interrupt;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::synic::GuestEventPort;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use vp_state::KvmVpStateAccess;
use x86defs::cpuid::CpuidFunction;
use x86defs::msi::MsiAddress;
use x86defs::msi::MsiData;
use zerocopy::IntoBytes;

// HACK: on certain machines, pcat spams these MSRs during boot.
//
// As a workaround, avoid injecting a GFP on these mystery MSRs until we can get
// to the bottom of what's going on here.
const MYSTERY_MSRS: &[u32] = &[0x88, 0x89, 0x8a, 0x116, 0x118, 0x119, 0x11a, 0x11b, 0x11e];

#[derive(Debug)]
pub struct Kvm {
    kvm: kvm::Kvm,
}

impl Kvm {
    /// Creates a new KVM hypervisor instance.
    pub fn new() -> Result<Self, KvmError> {
        Ok(Self {
            kvm: kvm::Kvm::new()?,
        })
    }

    /// Creates a KVM hypervisor instance from a pre-opened `/dev/kvm` fd.
    pub fn from_kvm(file: std::fs::File) -> Result<Self, KvmError> {
        let kvm = kvm::Kvm::from(file);
        Ok(Self { kvm })
    }
}

/// CPUID leaf and flag for GB page support.
const GB_PAGE_LEAF: u32 = 0x80000001;
const GB_PAGE_FLAG: u32 = 1 << 26;

/// Returns whether the host supports GB pages in the page table.
fn gb_pages_supported() -> bool {
    safe_intrinsics::cpuid(0x80000000, 0).eax >= GB_PAGE_LEAF
        && safe_intrinsics::cpuid(GB_PAGE_LEAF, 0).edx & GB_PAGE_FLAG != 0
}

/// Checks KVM's Hyper-V CPUID leaves for the `use_apic_msrs` recommendation.
///
/// Missing or unrelated leaves are treated as no recommendation.
fn kvm_recommends_hyperv_apic_msrs(cpuid: &[kvm::kvm_cpuid_entry2]) -> bool {
    cpuid.iter().any(|leaf| {
        leaf.function == hvdef::HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION
            && hvdef::HvEnlightenmentInformation::from(u128::from(leaf.eax)).use_apic_msrs()
    })
}

/// Returns the CPUID leaves of a partition with the Hyper-V guest interface:
/// the Hyper-V leaves, KVM's nested virtualization leaf from `kvm_hv_cpuid`
/// when `nested_virt`, and the hypervisor bit of leaf 1. A guest reads the
/// Hyper-V leaves only when that bit says that a hypervisor is present, and
/// `KVM_GET_SUPPORTED_CPUID` leaves it clear on some hosts, such as Azure's
/// Linux 6.6.
fn hyperv_cpuid_leaves(
    kvm_hv_cpuid: &[kvm::kvm_cpuid_entry2],
    nested_virt: bool,
) -> Vec<CpuidLeaf> {
    let split_u128 = |x: u128| -> [u32; 4] {
        let bytes = x.to_le_bytes();
        [
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
            u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        ]
    };

    use hvdef::*;
    let privileges = HvPartitionPrivilege::new()
        .with_access_partition_reference_counter(true)
        .with_access_partition_reference_tsc(true)
        .with_access_hypercall_msrs(true)
        .with_access_vp_index(true)
        .with_access_frequency_msrs(true)
        .with_access_synic_msrs(true)
        .with_access_synthetic_timer_msrs(true)
        .with_access_vp_runtime_msr(true)
        .with_access_apic_msrs(true);

    // Find the nested virtualization features leaf (0x4000000A) in KVM's
    // supported Hyper-V CPUID leaves, but only expose it when nested
    // virtualization is enabled.
    let nested_leaf = if nested_virt {
        kvm_hv_cpuid
            .iter()
            .find(|e| e.function == HV_CPUID_FUNCTION_MS_HV_NESTED_FEATURES)
    } else {
        None
    };

    let max_function = if nested_leaf.is_some() {
        HV_CPUID_FUNCTION_MS_HV_NESTED_FEATURES
    } else {
        HV_CPUID_FUNCTION_MS_HV_IMPLEMENTATION_LIMITS
    };

    let hypervisor_present = u32::from(
        x86defs::cpuid::VersionAndFeaturesEcx::new().with_hypervisor_present(true),
    );
    let mut leaves = vec![
        CpuidLeaf::new(
            CpuidFunction::VersionAndFeatures.0,
            [0, 0, hypervisor_present, 0],
        )
        .masked([0, 0, hypervisor_present, 0]),
        CpuidLeaf::new(
            HV_CPUID_FUNCTION_HV_VENDOR_AND_MAX_FUNCTION,
            [
                max_function,
                u32::from_le_bytes(*b"Micr"),
                u32::from_le_bytes(*b"osof"),
                u32::from_le_bytes(*b"t Hv"),
            ],
        ),
        CpuidLeaf::new(
            HV_CPUID_FUNCTION_HV_INTERFACE,
            [u32::from_le_bytes(*b"Hv#1"), 0, 0, 0],
        ),
        CpuidLeaf::new(HV_CPUID_FUNCTION_MS_HV_VERSION, [0, 0, 0, 0]),
        CpuidLeaf::new(
            HV_CPUID_FUNCTION_MS_HV_FEATURES,
            split_u128(u128::from(
                HvFeatures::new()
                    .with_privileges(privileges)
                    .with_frequency_regs_available(true),
            )),
        ),
        CpuidLeaf::new(
            HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
            split_u128(
                HvEnlightenmentInformation::new()
                    // Advertise enlightened APIC access only when KVM recommends it.
                    .with_use_apic_msrs(kvm_recommends_hyperv_apic_msrs(kvm_hv_cpuid))
                    .with_deprecate_auto_eoi(true)
                    .with_long_spin_wait_count(0xffffffff) // no spin wait notifications
                    .into(),
            ),
        ),
    ];

    // Pass through KVM's nested virtualization features so that a guest
    // hypervisor (e.g., Hyper-V) can launch.
    if let Some(leaf) = nested_leaf {
        leaves.push(CpuidLeaf::new(
            HV_CPUID_FUNCTION_MS_HV_NESTED_FEATURES,
            [leaf.eax, leaf.ebx, leaf.ecx, leaf.edx],
        ));
    }
    leaves
}

impl virt::Hypervisor for Kvm {
    type ProtoPartition<'a> = KvmProtoPartition<'a>;
    type Partition = KvmPartition;
    type Error = KvmError;

    fn platform_info(&self) -> virt::PlatformInfo {
        virt::PlatformInfo {}
    }

    fn recognizes_nested_virt(&self) -> bool {
        true
    }

    fn new_partition<'a>(
        &mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<Self::ProtoPartition<'a>, Self::Error> {
        match config.isolation.isolation_type() {
            virt::IsolationType::None => {}
            virt::IsolationType::Snp => {
                if config.hv_config.is_some() {
                    return Err(KvmError::UnsupportedIsolationConfiguration(
                        "SNP does not support Hyper-V enlightenments or VTL2",
                    ));
                }
            }
            virt::IsolationType::Vbs | virt::IsolationType::Tdx | virt::IsolationType::Cca => {
                return Err(KvmError::IsolationNotSupported);
            }
        }

        let nested_virt = config.nested_virt;
        if let Some(time_abi) = &config.time_abi {
            match time_abi {
                virt::time_abi::TimeAbiConfig::RawTsc { .. } => {
                    if config.hv_config.is_some() {
                        return Err(KvmError::TimeAbiUnsupported("Hyper-V enlightenments"));
                    }
                }
                virt::time_abi::TimeAbiConfig::ReferenceTime => {
                    reftime::validate_partition(&self.kvm, config.hv_config.as_ref())?;
                }
            }
            if !matches!(config.isolation.isolation_type(), virt::IsolationType::None) {
                return Err(KvmError::TimeAbiUnsupported("isolation"));
            }
        }
        let supported_cpuid = self.kvm.supported_cpuid()?;
        // The CPU surface for the profile's support check: this supported
        // CPUID and KVM's IA32_ARCH_CAPABILITIES.
        let cpu_surface = match &config.cpu_profile {
            Some(_) => {
                let arch_capabilities = self
                    .kvm
                    .feature_msr(cpu_profile::MSR_IA32_ARCH_CAPABILITIES)
                    .map_err(|err| {
                        virt::time_abi::TimeAbiError::new(
                            virt::time_abi::TimeAbiCode::ProfileUnsupported,
                            format!(
                                "cannot read KVM's IA32_ARCH_CAPABILITIES feature MSR: {err:#}"
                            ),
                        )
                    })?;
                Some(cpu_profile::supported_surface(
                    &supported_cpuid,
                    arch_capabilities,
                ))
            }
            None => None,
        };

        // KVM's in-kernel LAPIC only exposes the CMCI LVT register (APIC
        // offset 0x2F0) when the guest's IA32_MCG_CAP advertises MCG_CMCI_P.
        // Query which MCE capability bits this host allows us to set so that
        // bind() can advertise CMCI to the guest where supported (Intel).
        let supported_mce_cap = self.kvm.supported_mce_cap()?;
        // The MSRs that KVM can save and restore for a vCPU, which are the
        // ones that the host has.
        let msr_index_list = self.kvm.msr_index_list()?;
        // Determine the CPU vendor from CPUID leaf 0.
        let vendor = supported_cpuid
            .iter()
            .find(|e| e.function == CpuidFunction::VendorAndMaxFunction.0)
            .map(|e| x86defs::cpuid::Vendor::from_ebx_ecx_edx(e.ebx, e.ecx, e.edx))
            .unwrap_or(x86defs::cpuid::Vendor([0; 12]));

        if !vendor.is_intel_compatible() && !vendor.is_amd_compatible() {
            return Err(KvmError::UnsupportedCpuVendor);
        }

        let mut cpuid_entries = supported_cpuid
            .into_iter()
            .filter_map(|entry| {
                // Filter out KVM CPUID entries.
                if entry.function & 0xf0000000 == 0x40000000 {
                    return None;
                }
                let mut leaf =
                    CpuidLeaf::new(entry.function, [entry.eax, entry.ebx, entry.ecx, entry.edx]);
                if entry.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0 {
                    leaf = leaf.indexed(entry.index);
                }

                Some(leaf)
            })
            .collect::<Vec<_>>();

        // When nested virt is disabled, strip the virtualization
        // CPUID bit for the host's vendor.
        if !nested_virt {
            let (function, ecx_mask) = if vendor.is_intel_compatible() {
                (
                    CpuidFunction::VersionAndFeatures.0,
                    x86defs::cpuid::VersionAndFeaturesEcx::new()
                        .with_vmx(true)
                        .into(),
                )
            } else {
                (
                    CpuidFunction::ExtendedVersionAndFeatures.0,
                    x86defs::cpuid::ExtendedVersionAndFeaturesEcx::new()
                        .with_svm(true)
                        .into(),
                )
            };
            cpuid_entries.push(CpuidLeaf::new(function, [0, 0, 0, 0]).masked([0, 0, ecx_mask, 0]));
        }

        // Add in GB page support based on the host's capabilities. This bit
        // is incorrectly stripped by some versions of KVM (but is important
        // to have for our UEFI implementation).
        if gb_pages_supported()
            && cpuid_entries
                .iter()
                .any(|x| x.function == CpuidFunction::ExtendedVersionAndFeatures.0)
        {
            cpuid_entries.push(
                CpuidLeaf::new(
                    CpuidFunction::ExtendedVersionAndFeatures.0,
                    [0, 0, 0, GB_PAGE_FLAG],
                )
                .masked([0, 0, 0, GB_PAGE_FLAG]),
            );
        }

        match config.processor_topology.apic_mode() {
            ApicMode::XApic => {
                // Disable X2APIC.
                cpuid_entries.push(
                    CpuidLeaf::new(CpuidFunction::VersionAndFeatures.0, [0, 0, 0, 0]).masked([
                        0,
                        0,
                        1 << 21,
                        0,
                    ]),
                );
            }
            ApicMode::X2ApicSupported | ApicMode::X2ApicEnabled => {}
        }

        // SGX is not supported on KVM.
        cpuid_entries.push(
            CpuidLeaf::new(CpuidFunction::SgxEnumeration.0, [0; 4]).indexed(2), // SGX enumeration is subleaf 2
        );

        cpuid_entries.push(cpu_contract::hide_cet_ss());

        if let Some(hv_config) = &config.hv_config {
            if hv_config.vtl2.is_some() {
                return Err(KvmError::Vtl2NotSupported);
            }

            // `build` claims a SynIC route for each VP in the routing table,
            // which must hold them all: refuse more VPs here, before creating
            // the VM, rather than panic there after creating every VP.
            let vp_count = config.processor_topology.vp_count();
            if vp_count > MAX_SYNIC_VPS {
                return Err(KvmError::TooManyVps {
                    vp_count,
                    max: MAX_SYNIC_VPS,
                });
            }

            let kvm_hv_cpuid = self.kvm.supported_hv_cpuid()?;
            cpuid_entries.extend(hyperv_cpuid_leaves(&kvm_hv_cpuid, nested_virt));
        }

        let cpuid_entries = CpuidLeafSet::new(cpuid_entries);

        // If nested virt was requested, verify the host actually
        // supports it (VMX on Intel, SVM on AMD).
        if nested_virt {
            let supported = if vendor.is_intel_compatible() {
                x86defs::cpuid::VersionAndFeaturesEcx::from(
                    cpuid_entries.result(CpuidFunction::VersionAndFeatures.0, 0, &[0; 4])[2],
                )
                .vmx()
            } else {
                x86defs::cpuid::ExtendedVersionAndFeaturesEcx::from(
                    cpuid_entries.result(CpuidFunction::ExtendedVersionAndFeatures.0, 0, &[0; 4])
                        [2],
                )
                .svm()
            };
            if !supported {
                return Err(KvmError::NestedVirtUnsupported);
            }
        }

        let snp_config = match &config.isolation {
            virt::ProtoPartitionIsolation::None => None,
            virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(snp_config)) => {
                Some(crate::snp::prepare_snp_config(
                    snp_config.as_ref().clone(),
                    self.kvm.supported_sev_vmsa_features()?,
                )?)
            }
            virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                restricted_injection: false,
            }) => None,
            virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                restricted_injection: true,
            }) => {
                return Err(SnpError::UnsupportedVmsaFeatures(
                    x86defs::snp::SevFeatures::new()
                        .with_restrict_injection(true)
                        .into_bits(),
                )
                .into());
            }
            virt::ProtoPartitionIsolation::Vbs
            | virt::ProtoPartitionIsolation::Tdx
            | virt::ProtoPartitionIsolation::Cca => {
                return Err(KvmError::IsolationNotSupported);
            }
        };
        let isolation = config.isolation.isolation_type();

        let sev = match isolation {
            virt::IsolationType::Snp => Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/sev")
                    .map_err(SnpError::OpenSev)?,
            ),
            virt::IsolationType::None => None,
            virt::IsolationType::Vbs | virt::IsolationType::Tdx | virt::IsolationType::Cca => {
                unreachable!()
            }
        };

        let vm = match isolation {
            virt::IsolationType::None => self.kvm.new_vm(kvm::VmType::Default)?,
            virt::IsolationType::Snp => {
                let vm = self.kvm.new_vm(kvm::VmType::Snp)?;
                vm.enable_hypercall_exits(1 << kvm::KVM_HC_MAP_GPA_RANGE_UAPI)?;
                vm
            }
            virt::IsolationType::Vbs | virt::IsolationType::Tdx | virt::IsolationType::Cca => {
                unreachable!()
            }
        };
        vm.enable_split_irqchip(virt::irqcon::IRQ_LINES as u32)?;
        vm.enable_x2apic_api()?;
        vm.enable_unknown_msr_exits()?;
        if let Some(time_abi) = &config.time_abi {
            // One MSR filter routes the time ABI's MSRs and those that the CPU
            // profile pins.
            let profile = config
                .cpu_profile
                .as_ref()
                .map_or_else(Vec::new, |profile_config| {
                    cpu_profile::profile_msr_filter(profile_config.profile.cpu_vendor())
                });
            match time_abi {
                virt::time_abi::TimeAbiConfig::RawTsc { .. } => {
                    time_abi::install_identity_msr_filter(&vm, &profile)?;
                }
                virt::time_abi::TimeAbiConfig::ReferenceTime => {
                    reftime::install_reference_time_msr_filter(&vm, &profile)?;
                }
            }
        }

        if let Some(sev) = &sev {
            vm.sev_snp_init(
                sev.as_fd(),
                snp_config.as_ref().map_or(0, |config| config.vmsa_features),
            )?;
        }

        Ok(KvmProtoPartition {
            vm,
            sev,
            snp_config,
            config,
            cpuid: cpuid_entries,
            nested_virt,
            supported_mce_cap,
            msr_index_list,
            cpu_surface,
        })
    }
}

/// A prototype partition.
pub struct KvmProtoPartition<'a> {
    vm: kvm::Partition,
    sev: Option<std::fs::File>,
    snp_config: Option<crate::snp::KvmSnpConfig>,
    config: ProtoPartitionConfig<'a>,
    cpuid: CpuidLeafSet,
    nested_virt: bool,
    /// MCE capability bits (`IA32_MCG_CAP`) the host allows setting, from
    /// `KVM_X86_GET_MCE_CAP_SUPPORTED`.
    supported_mce_cap: u64,
    /// The MSRs that KVM can save and restore for a vCPU, from
    /// `KVM_GET_MSR_INDEX_LIST`.
    msr_index_list: Vec<u32>,
    /// The CPU surface KVM supports, for the CPU profile.
    cpu_surface: Option<virt::cpu_profile::surface::SupportedCpuSurface>,
}

impl ProtoPartition for KvmProtoPartition<'_> {
    type Partition = KvmPartition;
    type Error = KvmError;
    type ProcessorBinder = KvmProcessorBinder;

    fn max_physical_address_size(&self) -> u8 {
        match &self.config.cpu_profile {
            // The guest sees the CPU profile's width.
            Some(cpu_profile) => max_physical_address_size_from_cpuid(&|eax, ecx| {
                cpu_profile.cpuid.result(eax, ecx, &[0; 4])
            }),
            None => max_physical_address_size_from_cpuid(&|eax, ecx| {
                self.cpuid.result(eax, ecx, &[0; 4])
            }),
        }
    }

    fn build(
        mut self,
        config: PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error> {
        if let Some(config) = &self.snp_config
            && config.bsp.gpa != crate::snp::KVM_SNP_VMSA_GPA
        {
            return Err(SnpError::InvalidVmsaGpa(config.bsp.gpa).into());
        }

        // What the host's KVM keeps beyond the MSRs that it lists, as its
        // supported CPUID says: whether it runs on SVM and supports OSVW.
        let kvm_support = msr_state::KvmSupport::from_supported_cpuid(|leaf, subleaf| {
            self.cpuid.result(leaf, subleaf, &[0; 4])
        });

        let cpuid = match &self.config.cpu_profile {
            Some(config) => cpu_profile::partition_cpuid(&config.cpuid),
            None => {
                // Build topology leaves using the base cpuid before consuming
                // it.
                let mut topology_leaves = Vec::new();
                virt::x86::topology::topology_cpuid(
                    self.config.processor_topology,
                    &|eax, ecx| self.cpuid.result(eax, ecx, &[0; 4]),
                    &mut topology_leaves,
                )
                .map_err(KvmError::TopologyCpuid)?;

                // Work around a KVM bug where PSFD is advertised in guest
                // CPUID but the SPEC_CTRL MSR is not accessible. Check the
                // KVM-reported CPUID (before user overrides) since that
                // determines what KVM will allow.
                let psfd_fixup = strip_psfd_leaf(&self.cpuid);

                let mut cpuid = self.cpuid.into_leaves();
                cpuid.extend(config.cpuid);
                cpuid.extend(topology_leaves);
                cpuid.extend(psfd_fixup);
                CpuidLeafSet::new(cpuid)
            }
        };

        let bsp_apic_id = self.config.processor_topology.vp_arch(VpIndex::BSP).apic_id;
        if bsp_apic_id != 0 {
            self.vm.set_bsp(bsp_apic_id)?;
        }

        // Create all VCPUs now so that they are assigned dense, sequential
        // vcpu_idx values (KVM assigns vcpu_idx in creation order).  KVM's
        // Hyper-V enlightenment code has a fast O(1) VP-index-to-vcpu lookup
        // that only works when vp_index == vcpu_idx; if the indices diverge
        // (e.g. because VCPUs were created in arbitrary order from bind()),
        // every synic interrupt delivery and VP-set operation falls back to
        // an O(n) linear scan.  Per-VP initialization (CPUID, MSRs, synic)
        // is deferred to bind().
        for vp_info in self.config.processor_topology.vps_arch() {
            self.vm.add_vp(vp_info.apic_id)?;
        }

        let mut caps = partition_capabilities(
            self.config.processor_topology,
            &cpuid,
            matches!(
                self.config.time_abi,
                Some(virt::time_abi::TimeAbiConfig::RawTsc { .. })
            ),
        )
        .map_err(KvmError::Capabilities)?;
        caps.clock_frequencies =
            self.vm
                .vp(bsp_apic_id)
                .tsc_frequency()?
                .map(|tsc_hz| virt::x86::ClockFrequencies {
                    tsc_hz,
                    // KVM initializes the LAPIC bus cycle to 1 ns. We do not
                    // override it with KVM_CAP_X86_APIC_BUS_CYCLES.
                    apic_hz: 1_000_000_000,
                });
        if caps.clock_frequencies.is_none() {
            tracing::debug!("KVM cannot report guest clocks because the host TSC is unstable");
        }
        let vcpus: Vec<_> = self
            .config
            .processor_topology
            .vps_arch()
            .map(|vp_info| vp_info.apic_id)
            .collect();
        let (time_abi, reference_time) = match &self.config.time_abi {
            Some(virt::time_abi::TimeAbiConfig::RawTsc { msrs }) => {
                time_abi::check_capabilities(&caps)?;
                (
                    Some(KvmTimeAbi::new(&self.vm, &vcpus, msrs.clone())?),
                    None,
                )
            }
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime) => {
                (None, Some(KvmReferenceTime::new(&self.vm, &vcpus)?))
            }
            None => (None, None),
        };
        let cpu_profile = self.config.cpu_profile.as_ref().map(|config| {
            let surface = self.cpu_surface.take().unwrap_or_default();
            let profile = &config.profile;
            let supported = surface
                .msrs
                .iter()
                .find(|msr| msr.index == cpu_profile::MSR_IA32_ARCH_CAPABILITIES)
                .map_or(0, |msr| msr.supported);
            let arch_capabilities =
                cpu_profile::profile_arch_capabilities(profile, supported, &cpuid);
            KvmCpuProfile::new(surface, arch_capabilities, profile.cpu_vendor())
        });

        caps.can_freeze_time = false;
        caps.nested_virt = self.nested_virt;
        caps.normalizes_restored_state = true;
        // KVM can save SPEC_CTRL only if the host has it, and cannot read an
        // SNP guest's from its encrypted VMSA.
        caps.spec_ctrl &=
            self.sev.is_none() && self.msr_index_list.contains(&x86defs::X86X_MSR_SPEC_CTRL);
        msr_state::set_capabilities(
            &mut caps,
            &self.msr_index_list,
            kvm_support,
            self.sev.is_some(),
        );

        let mut gsi_routing = GsiRouting::new();

        // Claim the IOAPIC routes.
        for gsi in 0..virt::irqcon::IRQ_LINES as u32 {
            gsi_routing.claim(gsi);
        }

        if self.config.hv_config.is_some() {
            // Setup GSI routes for signaling the synic. `new_partition`
            // refused more VPs than the table has routes for.
            // TODO: set this up on every SINT, not just the VMBus one.
            for vp in self.config.processor_topology.vps() {
                let index = vp.vp_index.index();
                let gsi = VMBUS_BASE_GSI + index;
                gsi_routing.claim(gsi);
                gsi_routing.set(gsi, Some(kvm::RoutingEntry::HvSint { vp: index, sint: 2 }));
            }
        }

        kvm::init();

        gsi_routing.update_routes(&self.vm);

        let ram_ranges: Vec<_> = config
            .mem_layout
            .ram()
            .iter()
            .map(|range| range.range)
            .chain(config.mem_layout.vtl2_range())
            .collect();
        let memory_backing_mode = match self.config.isolation.isolation_type() {
            virt::IsolationType::None => KvmMemoryBackingMode::Userspace,
            virt::IsolationType::Snp => {
                KvmMemoryBackingMode::guest_memfd(&self.vm, ram_ranges.iter().copied(), true)?
            }
            virt::IsolationType::Vbs | virt::IsolationType::Tdx | virt::IsolationType::Cca => {
                unreachable!()
            }
        };
        let smm_address_space = memory_backing_mode.maps_smm_address_space(&self.vm)?;

        // Have KVM enforce the Hyper-V CPUID of a partition in the time ABI's
        // reference-time mode, which must withhold every Hyper-V MSR and
        // hypercall that its profile does not grant; `validate_partition`
        // requires the capability for it. Other partitions keep KVM's whole
        // Hyper-V interface: a guest hypervisor, for one, relies on
        // enlightenments that their CPUID does not advertise.
        let hyperv_enforce_cpuid = matches!(
            self.config.time_abi,
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime)
        );

        let partition = Arc::new(KvmPartitionInner {
            kvm: self.vm,
            sev: self.sev,
            snp_config: self.snp_config,
            snp_launch_state: Mutex::new(SnpLaunchState::NotStarted),
            memory: Default::default(),
            memory_backing_mode,
            ram_ranges,
            hv1_enabled: self.config.hv_config.is_some(),
            hyperv_enforce_cpuid,
            gm: config.guest_memory.clone(),
            bsp_cpuid: kvm_cpuid_entries(
                &cpuid,
                &self.config.processor_topology.vp_arch(VpIndex::BSP),
                self.config.processor_topology,
            ),
            vps: self
                .config
                .processor_topology
                .vps_arch()
                .map(|vp_info| KvmVpInner {
                    needs_yield: NeedsYield::new(),
                    request_interrupt_window: false.into(),
                    eval: false.into(),
                    vp_info,
                    synic_message_queue: MessageQueues::new(),
                    siefp: Default::default(),
                })
                .collect(),
            gsi_routing: Mutex::new(gsi_routing),
            caps,
            cpuid,
            reserved_vps_per_socket: self.config.processor_topology.reserved_vps_per_socket(),
            mce_cmci_supported: x86defs::McgCap::from(self.supported_mce_cap).cmci_p(),
            host_vmx: !kvm_support.svm,
            lapic_preemption_timer: lapic_timer::kvm_may_use_preemption_timer(),
            smm_address_space,
            synic_ports: Default::default(),
            cpu_profile,
            time_abi,
            reference_time,
        });

        let partition = KvmPartition {
            synic_ports: Arc::new(virt::synic::SynicPorts::new(partition.clone())),
            irqfd_state: Arc::new(KvmIrqFdState::new(partition.clone())),
            inner: partition,
        };

        let vps = self
            .config
            .processor_topology
            .vps()
            .map(|vp| KvmProcessorBinder {
                partition: partition.inner.clone(),
                vpindex: vp.vp_index,
                vmtime: self
                    .config
                    .vmtime
                    .access(format!("vp-{}", vp.vp_index.index())),
            })
            .collect::<Vec<_>>();

        if cfg!(debug_assertions) {
            (&partition).check_reset_all(&partition.inner.bsp().vp_info);
        }

        fn kvm_cpuid_entries(
            cpuid: &CpuidLeafSet,
            vp_info: &X86VpInfo,
            processor_topology: &ProcessorTopology,
        ) -> Vec<kvm::kvm_cpuid_entry2> {
            cpuid
                .leaves()
                .iter()
                .map(|leaf| {
                    let mut entry = kvm::kvm_cpuid_entry2 {
                        function: leaf.function,
                        index: leaf.index.unwrap_or(0),
                        flags: if leaf.index.is_some() {
                            KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                        } else {
                            0
                        },
                        eax: leaf.result[0],
                        ebx: leaf.result[1],
                        ecx: leaf.result[2],
                        edx: leaf.result[3],
                        padding: [0; 3],
                    };
                    match CpuidFunction(leaf.function) {
                        CpuidFunction::VersionAndFeatures => {
                            entry.ebx &= 0x00ffffff;
                            entry.ebx |= vp_info.apic_id << 24;
                        }
                        CpuidFunction::ExtendedTopologyEnumeration => {
                            entry.edx = vp_info.apic_id;
                        }
                        CpuidFunction::V2ExtendedTopologyEnumeration => {
                            entry.edx = vp_info.apic_id;
                        }
                        CpuidFunction::ProcessorTopologyDefinition => {
                            let eax =
                                x86defs::cpuid::ProcessorTopologyDefinitionEax::from(entry.eax);
                            entry.eax = eax.with_extended_apic_id(vp_info.apic_id).into();
                            let ebx =
                                x86defs::cpuid::ProcessorTopologyDefinitionEbx::from(entry.ebx);
                            entry.ebx = ebx
                                .with_compute_unit_id(
                                    (vp_info.apic_id % processor_topology.reserved_vps_per_socket()
                                        / (ebx.threads_per_compute_unit() as u32 + 1))
                                        as u8,
                                )
                                .into();
                            let ecx =
                                x86defs::cpuid::ProcessorTopologyDefinitionEcx::from(entry.ecx);
                            entry.ecx = ecx
                                .with_node_id(
                                    (vp_info.apic_id / processor_topology.reserved_vps_per_socket())
                                        as u8,
                                )
                                .into();
                        }
                        _ => (),
                    }
                    entry
                })
                .collect()
        }

        Ok((partition, vps))
    }
}

/// KVM's `guest_has_spec_ctrl_msr()` decides whether a guest may access
/// the SPEC_CTRL MSR by checking for IBRS, STIBP, and SSBD in CPUID.
/// However, KVM also passes through AMD PSFD without including it in that
/// check. PSFD is architecturally controlled via the SPEC_CTRL MSR, so a
/// guest that sees PSFD and infers SPEC_CTRL MSR support (as Hyper-V
/// does) will #GP when writing the MSR. AMD CPU profiles keep PSFD under
/// the same condition (`::cpu_profile::derive::has_spec_ctrl_control`).
///
/// Returns a leaf that strips PSFD when it should not be advertised.
fn strip_psfd_leaf(cpuid: &CpuidLeafSet) -> Option<CpuidLeaf> {
    use x86defs::cpuid::ExtendedAddressSpaceSizesEbx;

    let leaf7 = cpuid.result(CpuidFunction::ExtendedFeatures.0, 0, &[0; 4]);
    let leaf80000008 = cpuid.result(CpuidFunction::ExtendedAddressSpaceSizes.0, 0, &[0; 4]);

    let ebx = ExtendedAddressSpaceSizesEbx::from(leaf80000008[1]);

    // Mirror KVM's guest_has_spec_ctrl_msr() check.
    let has_spec_ctrl_msr = ::cpu_profile::derive::has_spec_ctrl_control(leaf7[3], leaf80000008[1]);
    if !has_spec_ctrl_msr && ebx.psfd() {
        let psfd_mask = ExtendedAddressSpaceSizesEbx::new().with_psfd(true);
        Some(
            CpuidLeaf::new(CpuidFunction::ExtendedAddressSpaceSizes.0, [0, 0, 0, 0]).masked([
                0,
                u32::from(psfd_mask),
                0,
                0,
            ]),
        )
    } else {
        None
    }
}

/// Returns the capabilities of a partition with `cpuid`, which are those of a
/// partition in the time ABI's raw-TSC mode if `raw_tsc`, or fails if they
/// describe an XSAVE layout that this backend cannot hold.
fn partition_capabilities(
    processor_topology: &ProcessorTopology,
    cpuid: &CpuidLeafSet,
    raw_tsc: bool,
) -> Result<virt::PartitionCapabilities, virt::PartitionCapabilitiesError> {
    let mut lookup = |function, index| cpuid.result(function, index, &[0; 4]);
    let caps = if raw_tsc {
        // The identity leaves must not make the partition model Hyper-V or
        // the KVM clock.
        virt::PartitionCapabilities::from_cpuid(
            processor_topology,
            &mut virt::time_abi::identity::capabilities_cpuid(&mut lookup),
        )
    } else {
        virt::PartitionCapabilities::from_cpuid(processor_topology, &mut lookup)
    }?;
    check_xsave_layout(&caps)?;
    Ok(caps)
}

/// The length of the buffer of `KVM_GET_XSAVE` and `KVM_SET_XSAVE`.
const KVM_XSAVE_LEN: u32 = size_of::<kvm::kvm_xsave>() as u32;

/// Checks that this backend can hold the XSAVE layout that `caps` describes.
/// A host's own CPUID always passes, but a restored CPU profile can describe
/// any layout.
///
/// The backend converts between the compact area of [`virt::x86::vp::Xsave`],
/// which it builds from `compact_len` in whole words, and the standard area of
/// `KVM_GET_XSAVE`, which has [`KVM_XSAVE_LEN`] bytes. So each component must
/// end within the standard area, and the compact area must hold them all in
/// whole words, or the conversion panics.
fn check_xsave_layout(
    caps: &virt::x86::X86PartitionCapabilities,
) -> Result<(), virt::x86::X86PartitionCapabilitiesError> {
    use virt::x86::X86PartitionCapabilitiesError as Error;

    let xsave = &caps.xsave;
    let components = xsave.features | xsave.supervisor_features;
    let standard = xsave.standard_len_for(components);
    if standard > KVM_XSAVE_LEN {
        return Err(Error::XSaveLengthTooLarge {
            required: standard,
            supported: KVM_XSAVE_LEN,
        });
    }
    let advertised = xsave.compact_len;
    let compact = xsave.compact_len_for(components);
    if advertised < compact || !advertised.is_multiple_of(8) {
        return Err(Error::XSaveLengthTooSmall {
            advertised,
            required: compact
                .max(advertised)
                .checked_next_multiple_of(8)
                .unwrap_or(u32::MAX),
        });
    }
    Ok(())
}

const VMBUS_BASE_GSI: u32 = virt::irqcon::IRQ_LINES as u32;

/// The most VPs that a partition with Hyper-V enlightenments can have: the
/// SynIC of each VP has a route of its own, the GSI [`VMBUS_BASE_GSI`] plus
/// its VP index, which must be in the routing table.
const MAX_SYNIC_VPS: u32 = crate::gsi::NUM_GSIS as u32 - VMBUS_BASE_GSI;

#[derive(Debug, Inspect)]
pub struct KvmVpInner {
    #[inspect(skip)]
    needs_yield: NeedsYield,
    request_interrupt_window: AtomicBool,
    eval: AtomicBool,
    vp_info: X86VpInfo,
    synic_message_queue: MessageQueues,
    #[inspect(hex, with = "|x| u64::from(*x.read())")]
    siefp: RwLock<HvSynicSimpSiefp>,
}

impl KvmVpInner {
    pub fn set_eval(&self, value: bool, ordering: Ordering) {
        self.eval.store(value, ordering);
    }

    pub fn vp_info(&self) -> &X86VpInfo {
        &self.vp_info
    }
}

impl ResetPartition for KvmPartition {
    type Error = KvmError;

    fn reset(&self) -> Result<(), Self::Error> {
        let mut this = self;
        this.reset_all(&self.inner.bsp().vp_info)
            .map_err(Box::new)?;
        Ok(())
    }
}

impl Partition for KvmPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        virt::InitialVpStateSource::Registers
    }

    fn time_abi(&self) -> Option<&dyn virt::time_abi::TimeAbiBackend> {
        self.inner
            .time_abi
            .is_some()
            .then_some(&*self.inner as &dyn virt::time_abi::TimeAbiBackend)
    }

    fn reference_time(&self) -> Option<&dyn virt::time_abi::reftime::ReferenceTimeBackend> {
        self.inner
            .reference_time
            .is_some()
            .then_some(&*self.inner as &dyn virt::time_abi::reftime::ReferenceTimeBackend)
    }

    fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend> {
        self.inner
            .cpu_profile
            .is_some()
            .then_some(&*self.inner as &dyn virt::cpu_profile::CpuProfileBackend)
    }

    fn supports_reset(&self) -> Option<&dyn ResetPartition<Error = Self::Error>> {
        // TODO: Support resetting SNP launch state and rebuilding the protected
        // guest before advertising reset support.
        self.inner.sev.is_none().then_some(self)
    }

    fn supports_initial_page_acceptance(
        &self,
    ) -> Option<&dyn virt::AcceptInitialPages<Error = <Self as Hv1>::Error>> {
        self.inner.sev.is_some().then_some(self)
    }

    fn doorbell_registration(
        self: &Arc<Self>,
        _minimum_vtl: Vtl,
    ) -> Option<Arc<dyn DoorbellRegistration>> {
        Some(self.clone())
    }

    fn irqfd(&self) -> Option<Arc<dyn virt::irqfd::IrqFd>> {
        Some(self.irqfd_state.clone())
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn request_yield(&self, vp_index: VpIndex) {
        tracing::trace!(vp_index = vp_index.index(), "request yield");
        let Some(vp) = self.inner.vp(vp_index) else {
            return;
        };
        if vp.needs_yield.request_yield() {
            self.inner.evaluate_vp(vp_index);
        }
    }
}

impl virt::X86Partition for KvmPartition {
    fn request_apic_interrupt(&self, _vtl: Vtl, request: ApicInterrupt) {
        self.inner.request_apic_interrupt(request);
    }

    fn as_signal_apic(&self, _vtl: Vtl) -> Arc<dyn vmcore::apic::SignalApicInterrupt> {
        self.inner.clone()
    }

    fn ioapic_routing(&self) -> Arc<dyn IoApicRouting> {
        self.inner.clone()
    }

    fn pulse_lint(&self, vp_index: VpIndex, _vtl: Vtl, lint: u8) {
        let Some(vp) = self.inner.vp(vp_index) else {
            tracelimit::warn_ratelimited!(?vp_index, "pulse_lint for invalid vp_index");
            return;
        };
        if lint == 0 {
            tracing::trace!(vp_index = vp_index.index(), "request interrupt window");
            vp.request_interrupt_window.store(true, Ordering::Relaxed);
            self.inner.evaluate_vp(vp_index);
        } else {
            // TODO
            tracing::warn!("ignored lint1 pulse");
        }
    }
}

impl PartitionAccessState for KvmPartition {
    type StateAccess<'a> = &'a KvmPartition;

    fn access_state(&self, vtl: Vtl) -> Self::StateAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);

        self
    }
}

impl Hv1 for KvmPartition {
    type Error = KvmError;
    type Device = virt::x86::apic_software_device::ApicSoftwareDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        self.inner
            .hv1_enabled
            .then(|| ReferenceTimeSource::from(self.inner.clone() as Arc<dyn GetReferenceTime>))
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        None
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        Ok(self.synic_ports.clone())
    }
}

impl GetReferenceTime for KvmPartitionInner {
    fn now(&self) -> ReferenceTimeResult {
        // Although we can query the reference time MSR for a VP, we are not
        // running in the context of a VP, and so such a query will hang if the
        // VP is running. Instead, query the KVM clock, which is the backing
        // clock for the reference time counter within KVM.
        //
        // This also gives us the system time, in some configurations.
        let clock = self.kvm.get_clock_ns().unwrap();
        ReferenceTimeResult {
            ref_time: clock.clock / 100,
            system_time: (clock.flags & kvm::KVM_CLOCK_REALTIME != 0)
                .then(|| jiff::Timestamp::from_nanosecond(clock.realtime as i128).unwrap()),
        }
    }
}

impl virt::BindProcessor for KvmProcessorBinder {
    type Processor<'a> = KvmProcessor<'a>;
    type Error = KvmError;

    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error> {
        // Before this thread's first KVM_RUN, give it Linux's default PKRU if its
        // PKRU is 0, so that a save keeps the guest's PKRU; see the `pkru`
        // module. The processor holds a runner, which is not Send, so every
        // later KVM_RUN of the VP runs on this thread.
        pkru::raise_zero_thread_pkru();

        let inner = &self.partition.vps[self.vpindex.index() as usize];
        let vp_info = inner.vp_info;
        let kvm = self.partition.kvm.vp(vp_info.apic_id);

        // Enable synic and set initial MSRs.
        if self.partition.hv1_enabled {
            kvm.enable_synic()?;
            if self.partition.hyperv_enforce_cpuid {
                kvm.enable_hyperv_enforce_cpuid()?;
            }

            // Set the VP index. Also, KVM incorrectly initializes
            // SCONTROL to 0. Set it to 1 on each processor.
            kvm.set_msrs(&[
                (
                    hvdef::HV_X64_MSR_VP_INDEX,
                    vp_info.base.vp_index.index().into(),
                ),
                (hvdef::HV_X64_MSR_SCONTROL, 1),
            ])?;
        }

        // Unlike the Microsoft hypervisor, KVM allows this MSR to be
        // set and defaults it to zero. Hard code the value here to the
        // same as the Microsoft hypervisor.
        kvm.set_msrs(&[(
            x86defs::X86X_IA32_MSR_MISC_ENABLE,
            hv1_emulator::x86::MISC_ENABLE.into(),
        )])?;

        // Set IA32_FEATURE_CONTROL for a guest whose CPUID names Intel. KVM
        // initializes this MSR to 0; set the lock bit (as Hyper-V does) so
        // that the MSR reads as locked, and enable VMX outside SMX if the
        // guest has VMX in CPUID. Only KVM on VMX has the MSR: KVM on SVM, as
        // on an AMD host, refuses the write whatever the guest's vendor,
        // unless `kvm.ignore_msrs` has it ignore the write instead.
        if self.partition.host_vmx && self.partition.caps.vendor.is_intel_compatible() {
            let ecx = x86defs::cpuid::VersionAndFeaturesEcx::from(
                self.partition
                    .cpuid
                    .result(CpuidFunction::VersionAndFeatures.0, 0, &[0; 4])[2],
            );
            kvm.set_msrs(&[(
                x86defs::X86X_IA32_MSR_FEATURE_CONTROL,
                u64::from(
                    x86defs::vmx::Ia32FeatureControl::new()
                        .with_locked(true)
                        .with_vmx_enabled_outside_smx(ecx.vmx()),
                ),
            )])?;
        }

        // Advertise CMCI support (MCG_CMCI_P) in the guest's IA32_MCG_CAP when
        // the host permits it. KVM's in-kernel LAPIC only exposes the CMCI LVT
        // register (APIC offset 0x2F0) when MCG_CMCI_P is set, yet KVM defaults
        // MCG_CAP with it clear; without it, a guest that programs the CMCI LVT
        // via an x2APIC MSR takes a #GP. Preserve the default bank count and
        // other capability bits.
        if self.partition.mce_cmci_supported {
            let mut mcg_cap = [0u64];
            kvm.get_msrs(&[x86defs::X86X_MSR_MCG_CAP], &mut mcg_cap)?;
            let cap = x86defs::McgCap::from(mcg_cap[0]);
            if !cap.cmci_p() {
                kvm.setup_mce(cap.with_cmci_p(true).into())?;
            }
        }

        // Set per-VP CPUID entries, fixing up APIC ID fields.
        //
        // TODO: centralize this code, probably in the topology crate,
        // for use by other hypervisors.
        let reserved_vps_per_socket = self.partition.reserved_vps_per_socket;
        let cpuid_entries = self
            .partition
            .cpuid
            .leaves()
            .iter()
            .map(|leaf| {
                let mut entry = kvm::kvm_cpuid_entry2 {
                    function: leaf.function,
                    index: leaf.index.unwrap_or(0),
                    flags: if leaf.index.is_some() {
                        KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                    } else {
                        0
                    },
                    eax: leaf.result[0],
                    ebx: leaf.result[1],
                    ecx: leaf.result[2],
                    edx: leaf.result[3],
                    padding: [0; 3],
                };
                match CpuidFunction(leaf.function) {
                    CpuidFunction::VersionAndFeatures => {
                        entry.ebx &= 0x00ffffff;
                        entry.ebx |= vp_info.apic_id << 24;
                    }
                    CpuidFunction::ExtendedTopologyEnumeration => {
                        entry.edx = vp_info.apic_id;
                    }
                    CpuidFunction::V2ExtendedTopologyEnumeration => {
                        entry.edx = vp_info.apic_id;
                    }
                    CpuidFunction::ProcessorTopologyDefinition => {
                        let eax = x86defs::cpuid::ProcessorTopologyDefinitionEax::from(entry.eax);
                        entry.eax = eax.with_extended_apic_id(vp_info.apic_id).into();
                        let ebx = x86defs::cpuid::ProcessorTopologyDefinitionEbx::from(entry.ebx);
                        entry.ebx = ebx
                            .with_compute_unit_id(
                                (vp_info.apic_id % reserved_vps_per_socket
                                    / (ebx.threads_per_compute_unit() as u32 + 1))
                                    as u8,
                            )
                            .into();
                        let ecx = x86defs::cpuid::ProcessorTopologyDefinitionEcx::from(entry.ecx);
                        entry.ecx = ecx
                            .with_node_id((vp_info.apic_id / reserved_vps_per_socket) as u8)
                            .into();
                    }
                    _ => (),
                }
                entry
            })
            .collect::<Vec<_>>();

        kvm.set_cpuid(&cpuid_entries)?;
        if let Some(cpu_profile) = &self.partition.cpu_profile {
            cpu_profile.set_arch_capabilities(&kvm)?;
        }

        // KVM gives the vCPU OSVW values that it derives from the host's, and
        // lets them be read only once the vCPU's CPUID enumerates OSVW.
        let osvw_at_bind = self
            .partition
            .caps
            .osvw
            .then(|| msr_state::osvw(&kvm))
            .transpose()?;

        let mut vp = KvmProcessor {
            partition: &self.partition,
            inner,
            runner: kvm.runner(),
            kvm,
            vpindex: self.vpindex,
            guest_debug_db: [0; 4],
            scontrol: HvSynicScontrol::new().with_enabled(true),
            siefp: 0.into(),
            simp: 0.into(),
            simp_overlay: OverlayPage::default(),
            siefp_overlay: OverlayPage::default(),
            vmtime: &mut self.vmtime,
            interrupt_window_stale: true,
            timer_at_stop: None,
            osvw_at_bind,
        };

        // 1. Reset the APIC state to clear the directed EOI bit, which is
        //    set by KVM by default but our IO-APIC does not support.
        // 2. Enable x2apic if the partition needs it.
        // 3. Reset register state since KVM does not have the right
        //    architectural values.
        let mut state = vp.access_state(Vtl::Vtl0);
        state.set_registers(&virt::x86::vp::Registers::at_reset(
            &self.partition.caps,
            &vp_info,
        ))?;
        state.set_apic(&virt::x86::vp::Apic::at_reset(
            &self.partition.caps,
            &vp_info,
        ))?;

        if cfg!(debug_assertions) {
            vp.access_state(Vtl::Vtl0).check_reset_all(&vp_info);
        }

        if self.partition.sev.is_some() && !vp_info.base.is_bsp() {
            // NOTE: SNP APs are started through the guest's GHCB AP creation
            // request. Keep them halted so KVM can wake them to install the
            // guest-provided VMSA instead of blocking in the uninitialized/APIC
            // startup path, which would return -EAGAIN from kvm_run to usermode
            // instead of making forward progress.
            //
            // The flow on KVM + QEMU + OVMF is that QEMU first programs a VMSA
            // for each AP pointing to QEMU's reset vector, then OVMF sends an
            // INIT_SIPI to each AP to then place it into the halted state. We
            // may need to change this depending on the contract with what we
            // expect to load (UEFI vs direct boot).
            vp.kvm.set_mp_state(kvm::KVM_MP_STATE_HALTED)?;
        }

        Ok(vp)
    }
}

#[derive(InspectMut)]
pub struct KvmProcessor<'a> {
    #[inspect(skip)]
    partition: &'a KvmPartitionInner,
    #[inspect(flatten)]
    inner: &'a KvmVpInner,
    #[inspect(skip)]
    runner: kvm::VpRunner<'a>,
    #[inspect(skip)]
    kvm: kvm::Processor<'a>,
    vpindex: VpIndex,
    vmtime: &'a mut VmTimeAccess,
    #[inspect(iter_by_index)]
    guest_debug_db: [u64; 4],
    #[inspect(hex, with = "|&x| u64::from(x)")]
    scontrol: HvSynicScontrol,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    siefp: HvSynicSimpSiefp,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    simp: HvSynicSimpSiefp,
    /// Overlay backing the synic message page (SIMP).
    simp_overlay: OverlayPage,
    /// Overlay backing the synic event flags page (SIEFP).
    siefp_overlay: OverlayPage,
    /// Whether the VP state may have changed since KVM last reported the
    /// interrupt window in `kvm_run`.
    interrupt_window_stale: bool,
    /// The VP's LAPIC timer when the VP last stopped, until it runs again or
    /// its LAPIC state is set.
    #[inspect(skip)]
    timer_at_stop: Option<lapic_timer::TimerAtStop>,
    /// AMD's OSVW MSRs as KVM gave them to the vCPU, deriving them from the
    /// host's, where the partition holds them, which a reset puts back.
    #[inspect(skip)]
    osvw_at_bind: Option<virt::x86::vp::Osvw>,
}

impl KvmProcessor<'_> {
    /// Resets the VP's state to what a new VP holds. The state's reset value
    /// of the OSVW MSRs is 0, a CPU's before its firmware runs, but a new vCPU
    /// holds the values that KVM derives from the host's, which a reboot's
    /// firmware would write again, so the reset puts those back.
    fn reset_state(&mut self) -> Result<(), virt::state::StateError<KvmError>> {
        let vp_info = self.inner.vp_info;
        let osvw_at_bind = self.osvw_at_bind;
        let mut state = self.access_state(Vtl::Vtl0);
        state.reset_all(&vp_info)?;
        if let Some(osvw) = osvw_at_bind {
            state
                .set_osvw(&osvw)
                .map_err(|err| virt::state::StateError::Access {
                    phase: "reset osvw",
                    err,
                })?;
        }
        Ok(())
    }

    /// Delivers any pending PIC interrupt.
    ///
    /// The VP must be known to be stopped and must have an open interrupt
    /// window.
    fn deliver_pic_interrupt(&mut self, dev: &impl CpuIo) -> Result<(), KvmRunVpError> {
        if self.partition.caps.nested_virt {
            // Let KVM decide whether the interrupt must first exit a nested
            // guest. A queued interrupt is missing from the saved state, but
            // KVM partitions cannot save nested state either.
            if let Some(vector) = dev.acknowledge_pic_interrupt() {
                self.runner
                    .queue_extint_interrupt(vector)
                    .map_err(KvmRunVpError::ExtintInterrupt)?;
            }
        } else {
            // Keep the interrupt in the saved VP state until the guest takes
            // it. KVM delivers it without checking whether the guest can take
            // it, so KVM must have reported the open window for the current VP
            // state.
            assert!(
                !self.interrupt_window_stale,
                "extint injected without a current interrupt window"
            );
            // Acknowledge the PIC only once the VP is known to be able to take
            // the interrupt.
            if extint::inject(&self.kvm, || dev.acknowledge_pic_interrupt())? {
                // The VP state changed, so the window that KVM reported no
                // longer applies.
                self.interrupt_window_stale = true;
            }
        }
        Ok(())
    }

    /// Tries to deliver any pending synic messages for a VP.
    fn try_deliver_synic_messages(&mut self) -> Option<VmTime> {
        if !(self.scontrol.enabled() && self.simp.enabled()) {
            return None;
        }
        self.inner
            .synic_message_queue
            .post_pending_messages(!0, |sint, message| {
                match self.write_sint_message(sint, message) {
                    Ok(true) => {
                        self.partition
                            .kvm
                            .irq_line(VMBUS_BASE_GSI + self.vpindex.index(), true)
                            .unwrap();
                        Ok(())
                    }
                    Ok(false) => Err(HvError::ObjectInUse),
                    Err(err) => {
                        tracelimit::error_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            sint,
                            "failed to write message"
                        );
                        Err(HvError::OperationFailed)
                    }
                }
            });

        (self.inner.synic_message_queue.pending_sints() != 0).then(|| {
            // FUTURE: instead, poll on the resample eventfd for the
            // relevant SINTs, or get KVM to add a proper EOM exit
            self.vmtime.now().wrapping_add(Duration::from_millis(1))
        })
    }

    /// Writes a message to a synic message page. It is assumed there are no
    /// competing writers to the page (the VP should be stopped, so neither
    /// the guest nor KVM should be writing to the page), so no special
    /// synchronization is required.
    fn write_sint_message(&mut self, sint: u8, msg: &HvMessage) -> Result<bool, GuestMemoryError> {
        let simp = self.simp.base_gpn() * HV_PAGE_SIZE + sint as u64 * 256;
        let typ: u32 = self.partition.gm.read_plain(simp)?;
        if typ != 0 {
            self.partition.gm.write_at(simp + 5, &[1u8])?;
            let typ: u32 = self.partition.gm.read_plain(simp)?;
            if typ != 0 {
                return Ok(false);
            }
        }
        self.partition.gm.write_at(simp + 4, &msg.as_bytes()[4..])?;
        self.partition.gm.write_plain(simp, &msg.header.typ)?;
        Ok(true)
    }
}

/// Maps, moves, or unmaps a synic overlay page (SIMP or SIEFP) to match `reg`.
///
/// KVM (with `KVM_CAP_HYPERV_SYNIC2`) keeps the live page in guest RAM and does
/// not zero it when the guest enables the overlay. But the overlay is logically
/// separate from guest RAM: it is zeroed once and thereafter follows the
/// overlay. Routing through [`OverlayPage`] preserves that, so a freshly enabled
/// page is zeroed rather than exposing stale guest data that the in-kernel synic
/// would treat as an occupied message slot and refuse to deliver into.
fn sync_synic_overlay(overlay: &mut OverlayPage, reg: HvSynicSimpSiefp, gm: &GuestMemory) {
    let mut prot = KvmNoVtlProtections(gm);
    if let Err(err) = overlay.sync(reg.enabled(), reg.base_gpn(), &mut prot) {
        tracelimit::warn_ratelimited!(
            error = &err as &dyn std::error::Error,
            gpn = reg.base_gpn(),
            "failed to map synic overlay page"
        );
    }
}

/// A no-op [`VtlProtectAccess`] implementation for use without VTL protections,
/// as is the case for KVM. Locking a page simply pins it in guest memory;
/// unlocking is a no-op.
struct KvmNoVtlProtections<'a>(&'a GuestMemory);

impl hv1_emulator::VtlProtectAccess for KvmNoVtlProtections<'_> {
    fn check_modify_and_lock_overlay_page(
        &mut self,
        gpn: u64,
        _check_perms: hvdef::HvMapGpaFlags,
        _new_perms: Option<hvdef::HvMapGpaFlags>,
    ) -> Result<guestmem::UserLockedPages, HvError> {
        // Overlay pages are written through the returned locked pages, so lock
        // them for write.
        self.0
            .lock_user_gpns(guestmem::AccessType::Write, &[gpn])
            .map_err(|_| HvError::OperationDenied)
    }

    fn unlock_overlay_page(&mut self, _gpn: u64) -> Result<(), HvError> {
        Ok(())
    }
}

pub(crate) struct KvmMsi {
    pub(crate) address_lo: u32,
    pub(crate) address_hi: u32,
    pub(crate) data: u32,
}

impl KvmMsi {
    /// Converts `request` to the form that KVM takes, or returns `None` for a
    /// request that KVM must not get: one whose delivery mode does not fit in
    /// an MSI, or is remote read (011), which KVM takes as its paravirtual
    /// kick.
    pub(crate) fn new(request: ApicInterrupt) -> Option<Self> {
        let interrupt = request;
        if interrupt.delivery_mode.0 > 7 {
            return None;
        }

        // Delivery mode 011 (remote read) is reserved for an MSI and for an
        // IO-APIC redirection entry, which a guest or a device can still set.
        // KVM takes it as its paravirtual kick, which sets the target VP's
        // `pv_unhalted`: KVM_GET_MP_STATE then reports a halted VP as
        // runnable, and a running VP's next HLT returns at once. The saved
        // state holds neither, so a restore would lose the wake-up. Drop the
        // request instead of passing it on. The other reserved mode, 110,
        // which KVM takes as a startup IPI, stays: the SIPI that it latches
        // goes at the next read of the MP state, and a capture checks for it.
        if interrupt.delivery_mode == DeliveryMode::REMOTE_READ {
            return None;
        }

        // Although architecturally the destination mode bit is only supposed to
        // be considered when the redirection hint bit is set, KVM always gets
        // the destination mode from this bit instead of from the MSI data.
        let address_lo = MsiAddress::new()
            .with_address(x86defs::msi::MSI_ADDRESS)
            .with_destination(interrupt.destination as u8)
            .with_destination_mode_logical(interrupt.logical)
            .with_redirection_hint(interrupt.delivery_mode == DeliveryMode::LOWEST_PRIORITY)
            .into();

        // High bits of the destination go into the high bits of the address.
        let address_hi = interrupt.destination & !0xff;
        let data = MsiData::new()
            .with_delivery_mode(interrupt.delivery_mode.0)
            .with_assert(interrupt.asserted)
            .with_trigger_mode_level(interrupt.level_triggered)
            .with_vector(interrupt.vector)
            .into();

        Some(Self {
            address_lo,
            address_hi,
            data,
        })
    }
}

impl KvmPartitionInner {
    fn request_apic_interrupt(&self, request: ApicInterrupt) {
        let Some(KvmMsi {
            address_lo,
            address_hi,
            data,
        }) = KvmMsi::new(request)
        else {
            tracelimit::warn_ratelimited!(?request, "invalid interrupt request");
            return;
        };
        if let Err(err) = self.kvm.request_msi(&kvm::kvm_msi {
            address_lo,
            address_hi,
            data,
            flags: 0,
            devid: 0,
            pad: [0; 12],
        }) {
            tracelimit::warn_ratelimited!(
                ?request,
                error = &err as &dyn std::error::Error,
                "failed to request MSI"
            );
        }
    }
}

struct KvmX86MsiRouteBuilder;

impl MsiRouteBuilder for KvmX86MsiRouteBuilder {
    fn routing_entry(
        &self,
        _partition: &KvmPartitionInner,
        address: u64,
        data: u32,
        _devid: Option<u32>,
    ) -> Option<kvm::RoutingEntry> {
        let KvmMsi {
            address_lo,
            address_hi,
            data,
        } = KvmMsi::new((vmcore::msi::MsiMessage { address, data }).decode_x86()?)?;
        Some(kvm::RoutingEntry::Msi {
            address_lo,
            address_hi,
            data,
            devid: None,
        })
    }
}

impl virt::irqfd::IrqFd for KvmIrqFdState {
    fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn virt::irqfd::IrqFdRoute>> {
        Ok(Box::new(self.new_irqfd_route(KvmX86MsiRouteBuilder)?))
    }
}

impl IoApicRouting for KvmPartitionInner {
    fn set_irq_route(&self, irq: u8, request: Option<ApicInterrupt>) {
        let entry = match request {
            Some(request) => match KvmMsi::new(request) {
                Some(KvmMsi {
                    address_lo,
                    address_hi,
                    data,
                }) => Some(kvm::RoutingEntry::Msi {
                    address_lo,
                    address_hi,
                    data,
                    devid: None,
                }),
                None => {
                    tracelimit::warn_ratelimited!(
                        irq,
                        ?request,
                        "invalid interrupt request for IO-APIC route"
                    );
                    None
                }
            },
            None => None,
        };
        let mut gsi_routing = self.gsi_routing.lock();
        if gsi_routing.set(irq as u32, entry) {
            gsi_routing.update_routes(&self.kvm);
        }
    }

    fn assert_irq(&self, irq: u8) {
        if let Err(err) = self.kvm.irq_line(irq as u32, true) {
            tracing::error!(
                irq,
                error = &err as &dyn std::error::Error,
                "failed to assert irq"
            );
        }
    }
}

struct KvmDoorbellEntry {
    partition: Weak<KvmPartitionInner>,
    event: Event,
    guest_address: u64,
    value: u64,
    length: u32,
    flags: u32,
}

impl KvmDoorbellEntry {
    pub fn new(
        partition: &Arc<KvmPartitionInner>,
        guest_address: u64,
        value: Option<u64>,
        length: Option<u32>,
        fd: &Event,
    ) -> io::Result<KvmDoorbellEntry> {
        let flags = if value.is_some() {
            1 << kvm_ioeventfd_flag_nr_datamatch
        } else {
            0
        };
        let value = value.unwrap_or(0);
        let length = length.unwrap_or(0);

        // Dup the fd since it's needed to deassign the ioeventfd later.
        let event = fd.clone();

        if let Err(err) = partition.kvm.ioeventfd(
            value,
            guest_address,
            length,
            event.as_fd().as_raw_fd(),
            flags,
        ) {
            tracing::warn!(
                guest_address,
                error = &err as &dyn std::error::Error,
                "Failed to register doorbell",
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Failed to register doorbell",
            ));
        }

        Ok(Self {
            partition: Arc::downgrade(partition),
            guest_address,
            value,
            length,
            flags,
            event,
        })
    }
}

impl Drop for KvmDoorbellEntry {
    fn drop(&mut self) {
        if let Some(partition) = self.partition.upgrade() {
            let flags: u32 = self.flags | (1 << kvm_ioeventfd_flag_nr_deassign);
            if let Err(err) = partition.kvm.ioeventfd(
                self.value,
                self.guest_address,
                self.length,
                self.event.as_fd().as_raw_fd(),
                flags,
            ) {
                tracing::warn!(
                    guest_address = self.guest_address,
                    error = &err as &dyn std::error::Error,
                    "Failed to unregister doorbell",
                );
            }
        }
    }
}

impl DoorbellRegistration for KvmPartition {
    fn register_doorbell(
        &self,
        guest_address: u64,
        value: Option<u64>,
        length: Option<u32>,
        fd: &Event,
    ) -> io::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(KvmDoorbellEntry::new(
            &self.inner,
            guest_address,
            value,
            length,
            fd,
        )?))
    }
}

struct KvmHypercallExit<'a> {
    partition: &'a KvmPartitionInner,
    registers: KvmHypercallRegisters,
}

struct KvmHypercallRegisters {
    input: u64,
    params: [u64; 2],
    result: u64,
}

impl KvmHypercallExit<'_> {
    const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [hv1_hypercall::HvPostMessage, hv1_hypercall::HvSignalEvent],
    );
}

impl<'a> hv1_hypercall::AsHandler<KvmHypercallExit<'a>> for &mut KvmHypercallExit<'a> {
    fn as_handler(&mut self) -> &mut KvmHypercallExit<'a> {
        self
    }
}

impl hv1_hypercall::HypercallIo for KvmHypercallExit<'_> {
    fn advance_ip(&mut self) {
        // KVM automatically does this.
    }

    fn retry(&mut self, _control: u64) {
        unimplemented!("KVM cannot retry hypercalls");
    }

    fn control(&mut self) -> u64 {
        // KVM automatically converts HvSignalEvent to a fast hypercall,
        // but it does not update the control register accordingly.
        let mut control = Control::from(self.registers.input);
        if control.code() == HypercallCode::HvCallSignalEvent.0 {
            control.set_fast(true);
        }
        control.into()
    }

    fn input_gpa(&mut self) -> u64 {
        self.registers.params[0]
    }

    fn output_gpa(&mut self) -> u64 {
        self.registers.params[1]
    }

    fn fast_register_pair_count(&mut self) -> usize {
        1
    }

    fn extended_fast_hypercalls_ok(&mut self) -> bool {
        false
    }

    fn fast_input(&mut self, buf: &mut [[u64; 2]], _output_register_pairs: usize) -> usize {
        self.fast_regs(0, buf);
        0
    }

    fn fast_output(&mut self, _starting_pair_index: usize, _buf: &[[u64; 2]]) {}

    fn vtl_input(&mut self) -> u64 {
        unimplemented!()
    }

    fn set_result(&mut self, n: u64) {
        self.registers.result = n;
    }

    fn fast_regs(&mut self, _starting_pair_index: usize, buf: &mut [[u64; 2]]) {
        if let [b, ..] = buf {
            *b = self.registers.params;
        }
    }
}

impl hv1_hypercall::PostMessage for KvmHypercallExit<'_> {
    fn post_message(&mut self, connection_id: u32, message: &[u8]) -> hvdef::HvResult<()> {
        self.partition
            .synic_ports
            .handle_post_message(Vtl::Vtl0, connection_id, false, message)
    }
}

impl hv1_hypercall::SignalEvent for KvmHypercallExit<'_> {
    fn signal_event(&mut self, connection_id: u32, flag: u16) -> hvdef::HvResult<()> {
        self.partition
            .synic_ports
            .handle_signal_event(Vtl::Vtl0, connection_id, flag)
    }
}

impl<'p> Processor for KvmProcessor<'p> {
    type StateAccess<'a>
        = KvmVpStateAccess<'a, 'p>
    where
        Self: 'a;

    fn set_debug_state(
        &mut self,
        _vtl: Vtl,
        state: Option<&virt::x86::DebugState>,
    ) -> Result<(), <KvmVpStateAccess<'_, '_> as AccessVpState>::Error> {
        let mut control = 0;
        let mut db = [0; 4];
        let mut dr7 = 0;
        if let Some(state) = state {
            control |= kvm::KVM_GUESTDBG_ENABLE;
            if state.single_step {
                control |= kvm::KVM_GUESTDBG_SINGLESTEP;
            }
            for (i, bp) in state.breakpoints.iter().enumerate() {
                if let Some(bp) = bp {
                    control |= kvm::KVM_GUESTDBG_USE_HW_BP;
                    db[i] = bp.address;
                    dr7 |= bp.dr7_bits(i);
                }
            }
        }
        self.kvm.set_guest_debug(control, db, dr7)?;
        // Remember the debug registers to retrieve the address later.
        self.guest_debug_db = db;
        Ok(())
    }

    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        // The VP state may have changed while the VP was stopped (e.g., by a
        // restore or a debugger), so the interrupt window that KVM last
        // reported is stale.
        self.interrupt_window_stale = true;
        // KVM does not wake a halted VP just to report an open interrupt
        // window, so if a PIC interrupt was still waiting for the window when
        // the VP stopped, check the window again: the new VP state may have
        // opened it.
        if self.runner.interrupt_window_requested() {
            self.inner
                .request_interrupt_window
                .store(true, Ordering::Relaxed);
        }

        if let Some(time_abi) = &self.partition.time_abi {
            // A restore or a reset may have changed the guest-visible value.
            time_abi
                .sync_invariant_control(&self.kvm)
                .map_err(|err| dev.fatal_error(KvmRunVpError::TimeAbi(err).into()))?;
        }
        // Whether KVM may hold interrupts that it has not delivered to the
        // VP's LAPIC since the VP last ran, which it must deliver before the
        // VP stops.
        let mut undelivered = true;
        loop {
            self.inner.needs_yield.maybe_yield().await;
            let stopping = stop.check().is_err();
            if stopping && !undelivered {
                stop.check()?;
            }

            if !stopping {
                if self.partition.hv1_enabled {
                    // Deliver pending synic messages now, while KVM is not
                    // accessing the message page.
                    if let Some(next) = self.try_deliver_synic_messages() {
                        self.vmtime.set_timeout_if_before(next)
                    } else {
                        self.vmtime.cancel_timeout();
                    }
                }

                // Check for pending PIC interrupts, once KVM has reported the
                // interrupt window for the current VP state (see below).
                //
                // Check and clear this with a relaxed ordering since
                // `evaluate_vp` (called when this is set) will force the VP to
                // exit, causing us to re-check.
                if !self.interrupt_window_stale
                    && self.inner.request_interrupt_window.load(Ordering::Relaxed)
                {
                    self.inner
                        .request_interrupt_window
                        .store(false, Ordering::Relaxed);
                    if self.runner.check_or_request_interrupt_window() {
                        self.deliver_pic_interrupt(dev)
                            .map_err(|e| dev.fatal_error(e.into()))?;
                    }
                }

                // Arm the timer. If it has expired, then loop around to scan
                // for synic messages again.
                if poll_fn(|cx| Poll::Ready(self.vmtime.poll_timeout(cx).is_ready())).await {
                    continue;
                }
            }

            // Run the VP and handle exits until `evaluate_vp` is called or the
            // thread is otherwise interrupted.
            //
            // Don't break out of the loop while there is a pending exit so that
            // the register state is up-to-date for save.
            //
            // If a PIC interrupt is waiting but the interrupt window that KVM
            // last reported may be stale, don't run the VP: just complete any
            // pending exit, which makes KVM report the window for the current
            // VP state, and then loop around to check it.
            let refresh_interrupt_window = self.interrupt_window_stale
                && self.inner.request_interrupt_window.load(Ordering::Relaxed);
            let mut pending_exit = false;
            loop {
                let stopping = stop.check().is_err();
                let mut delivering = false;
                let exit = if refresh_interrupt_window
                    || self.inner.eval.load(Ordering::Relaxed)
                    || stopping
                {
                    // Break out of the loop as soon as there is no pending exit
                    // and no pending refresh of the interrupt window.
                    let refresh_pending = refresh_interrupt_window && self.interrupt_window_stale;
                    if stopping && undelivered {
                        // Have KVM deliver the interrupts that it holds, which
                        // also completes any pending exit, but read the LAPIC
                        // timer first, so that the stopped VP's LAPIC state
                        // reports an expired timer exactly (see `lapic_timer`).
                        if self.timer_at_stop.is_none() {
                            self.timer_at_stop = lapic_timer::TimerAtStop::read(&self.kvm);
                        }
                        delivering = true;
                        self.runner.deliver_pending_interrupts()
                    } else if !pending_exit && !refresh_pending {
                        self.inner.eval.store(false, Ordering::Relaxed);
                        break;
                    } else {
                        // Complete the current exit.
                        self.runner.complete_exit()
                    }
                } else {
                    // Run the VP.
                    undelivered = true;
                    self.timer_at_stop = None;
                    self.runner.run()
                };
                // KVM reports the interrupt window for the current VP state
                // when KVM_RUN returns, unless it fails early (e.g., because
                // the VM is dead or the thread is being killed), which leaves
                // the VP unusable anyway.
                self.interrupt_window_stale = false;

                let exit = exit.map_err(|err| dev.fatal_error(KvmRunVpError::Run(err).into()))?;
                pending_exit = true;
                match exit {
                    kvm::Exit::Interrupted => {
                        tracing::trace!("interrupted");
                        pending_exit = false;
                        if delivering {
                            // KVM must deliver again if it may have recorded
                            // an expiry of the LAPIC timer only since.
                            undelivered = self.timer_at_stop.as_mut().is_some_and(|timer| {
                                timer.await_expiry(&self.kvm, self.partition.lapic_preemption_timer)
                            });
                        }
                    }
                    kvm::Exit::InterruptWindow => {
                        self.deliver_pic_interrupt(dev)
                            .map_err(|e| dev.fatal_error(e.into()))?;
                    }
                    kvm::Exit::IoIn { port, data, size } => {
                        for data in data.chunks_mut(size as usize) {
                            dev.read_io(self.vpindex, port, data).await;
                        }
                    }
                    kvm::Exit::IoOut { port, data, size } => {
                        for data in data.chunks(size as usize) {
                            dev.write_io(self.vpindex, port, data).await;
                        }
                    }
                    kvm::Exit::MmioWrite { address, data } => {
                        dev.write_mmio(self.vpindex, address, data).await
                    }
                    kvm::Exit::MmioRead { address, data } => {
                        dev.read_mmio(self.vpindex, address, data).await
                    }
                    kvm::Exit::MsrRead { index, data, error } => {
                        if let Some(result) = self
                            .partition
                            .time_abi
                            .as_ref()
                            .and_then(|time_abi| time_abi.read_msr(self.vpindex, index))
                            .or_else(|| {
                                self.partition
                                    .reference_time
                                    .as_ref()
                                    .and_then(|reference_time| {
                                        reference_time.read_msr(self.vpindex, index)
                                    })
                            })
                            .or_else(|| {
                                self.partition.cpu_profile.as_ref().and_then(|cpu_profile| {
                                    cpu_profile.read_msr(self.vpindex, index)
                                })
                            })
                        {
                            match result {
                                Ok(value) => *data = value,
                                Err(_) => *error = 1,
                            }
                        } else if MYSTERY_MSRS.contains(&index) {
                            tracelimit::warn_ratelimited!(index, "stubbed out mystery MSR read");
                            *data = 0;
                        } else {
                            tracelimit::error_ratelimited!(index, "unrecognized msr read");
                            *error = 1;
                        }
                    }
                    kvm::Exit::MsrWrite { index, data, error } => {
                        if let Some(time_abi) = &self.partition.time_abi
                            && let Some(result) = time_abi.write_msr(self.vpindex, index, data)
                        {
                            match result {
                                Ok(()) if index == MSR_TSC_INVARIANT_CONTROL => {
                                    // KVM hides invariant TSC until its own
                                    // copy is set; mirror it before the guest
                                    // runs on.
                                    time_abi.sync_invariant_control(&self.kvm).map_err(|err| {
                                        dev.fatal_error(KvmRunVpError::TimeAbi(err).into())
                                    })?;
                                }
                                Ok(()) => {}
                                Err(_) => *error = 1,
                            }
                        } else if let Some(result) =
                            self.partition
                                .reference_time
                                .as_ref()
                                .and_then(|reference_time| {
                                    reference_time.write_msr(self.vpindex, index, data)
                                })
                        {
                            if result.is_err() {
                                *error = 1;
                            }
                        } else if let Some(cpu_profile) = &self.partition.cpu_profile
                            && let Some(result) = cpu_profile.write_msr(self.vpindex, index, data)
                        {
                            if result.is_err() {
                                *error = 1;
                            }
                        } else if MYSTERY_MSRS.contains(&index) {
                            tracelimit::warn_ratelimited!(index, "stubbed out mystery MSR write");
                        } else {
                            tracelimit::error_ratelimited!(index, data, "unrecognized msr write");
                            *error = 1;
                        }
                    }
                    kvm::Exit::Shutdown => {
                        return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                    }
                    kvm::Exit::SynicUpdate {
                        msr: _msr,
                        control,
                        siefp,
                        simp,
                    } => {
                        // Bring the overlay pages into agreement with the new
                        // SIMP/SIEFP values the guest just programmed. The
                        // overlays are owned by this processor; the save/restore
                        // path reaches them through the bound processor.
                        sync_synic_overlay(&mut self.simp_overlay, simp.into(), &self.partition.gm);
                        sync_synic_overlay(
                            &mut self.siefp_overlay,
                            siefp.into(),
                            &self.partition.gm,
                        );
                        self.scontrol = control.into();
                        self.siefp = siefp.into();
                        self.simp = simp.into();
                        *self.inner.siefp.write() = if self.scontrol.enabled() {
                            siefp.into()
                        } else {
                            0.into()
                        };
                    }
                    kvm::Exit::HvHypercall {
                        input,
                        result,
                        params,
                    } => {
                        // N.B. this can only be SIGNAL_EVENT or POST_MESSAGE.
                        let mut handler = KvmHypercallExit {
                            partition: self.partition,
                            registers: KvmHypercallRegisters {
                                input,
                                params,
                                result: 0,
                            },
                        };
                        KvmHypercallExit::DISPATCHER.dispatch(&self.partition.gm, &mut handler);
                        *result = handler.registers.result;
                    }
                    kvm::Exit::Hypercall {
                        nr,
                        args,
                        result,
                        flags,
                    } => {
                        if nr == kvm::KVM_HC_MAP_GPA_RANGE_UAPI {
                            let gpa = args[0];
                            let page_count = args[1];
                            let map_attributes = args[2];

                            tracing::debug!(
                                gpa,
                                page_count,
                                map_attributes,
                                flags,
                                "handling KVM_HC_MAP_GPA_RANGE"
                            );
                            match self.partition.set_map_gpa_range_attributes(
                                gpa,
                                page_count,
                                map_attributes,
                            ) {
                                Ok(()) => {
                                    *result = 0;
                                    tracing::debug!(
                                        gpa,
                                        page_count,
                                        map_attributes,
                                        "handled KVM_HC_MAP_GPA_RANGE"
                                    );
                                }
                                Err(err) => {
                                    tracelimit::error_ratelimited!(
                                        error = &err as &dyn std::error::Error,
                                        gpa,
                                        page_count,
                                        map_attributes,
                                        "failed KVM_HC_MAP_GPA_RANGE"
                                    );
                                    *result = 1;
                                }
                            }
                        } else {
                            *result = 1;
                            return Err(dev.fatal_error(
                                KvmRunVpError::UnhandledHypercall { nr, flags }.into(),
                            ));
                        }
                    }
                    kvm::Exit::Debug {
                        exception: _,
                        pc: _,
                        dr6,
                        dr7,
                    } => {
                        let dr6_bits = x86defs::Dr6::from(dr6);
                        if let Some(i) = dr6_bits.breakpoints().lowest_one() {
                            let i = i as usize;
                            let bp = HardwareBreakpoint::from_dr7(dr7, self.guest_debug_db[i], i);
                            return Err(VpHaltReason::HwBreak(bp));
                        } else if dr6_bits.bs() {
                            return Err(VpHaltReason::SingleStep);
                        } else {
                            tracing::warn!(dr6, "debug exit with unknown dr6 condition");
                        }
                    }
                    kvm::Exit::Eoi { irq } => {
                        dev.handle_eoi(irq.into());
                    }
                    kvm::Exit::InternalError { error, .. } => {
                        return Err(dev.fatal_error(KvmRunVpError::InternalError(error).into()));
                    }
                    kvm::Exit::EmulationFailure { instruction_bytes } => {
                        return Err(dev.fatal_error(
                            EmulationError {
                                instruction_bytes: instruction_bytes.to_vec(),
                            }
                            .into(),
                        ));
                    }
                    kvm::Exit::FailEntry {
                        hardware_entry_failure_reason,
                    } => {
                        tracing::error!(hardware_entry_failure_reason, "VP entry failed");
                        return Err(dev.fatal_error(KvmRunVpError::InvalidVpState.into()));
                    }
                    kvm::Exit::SystemEvent {
                        event_type,
                        event_flags,
                    } => {
                        // KVM reports architectural shutdown/reset/crash
                        // notifications here; SNP adds SEV termination handling.
                        tracing::info!(event_type, event_flags, "system event");
                        match event_type {
                            kvm::KVM_SYSTEM_EVENT_SHUTDOWN => {
                                return Err(VpHaltReason::PowerOff);
                            }
                            kvm::KVM_SYSTEM_EVENT_RESET => {
                                return Err(VpHaltReason::Reset);
                            }
                            kvm::KVM_SYSTEM_EVENT_CRASH => {
                                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                            }
                            kvm::KVM_SYSTEM_EVENT_SEV_TERM => {
                                let ghcb_msr = event_flags;
                                return Err(dev.fatal_error(
                                    KvmRunVpError::SevTermination {
                                        ghcb_msr,
                                        reason_set: (ghcb_msr >> 12) & 0xf,
                                        reason: (ghcb_msr >> 16) & 0xff,
                                    }
                                    .into(),
                                ));
                            }
                            _ => {
                                return Err(dev.fatal_error(
                                    KvmRunVpError::UnhandledSystemEvent(event_type).into(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    fn flush_async_requests(&mut self) {}

    fn has_pending_init_sipi(&mut self) -> Result<bool, KvmError> {
        init_sipi::has_pending_init_sipi(&self.kvm)
    }

    fn reset(&mut self) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        self.reset_state()
    }

    fn access_state(&mut self, vtl: Vtl) -> Self::StateAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);
        KvmVpStateAccess::new(self)
    }
}

impl virt::synic::Synic for KvmPartitionInner {
    fn port_map(&self) -> &virt::synic::SynicPortMap {
        &self.synic_ports
    }

    fn post_message(&self, _vtl: Vtl, vp_index: VpIndex, sint: u8, typ: u32, payload: &[u8]) {
        let Some(vp) = self.vp(vp_index) else {
            tracelimit::warn_ratelimited!(?vp_index, "post_message for invalid vp_index");
            return;
        };

        let wake = vp
            .synic_message_queue
            .enqueue_message(sint, &HvMessage::new(HvMessageType(typ), 0, payload));

        if wake {
            self.evaluate_vp(vp_index);
        }
    }

    fn new_guest_event_port(
        self: Arc<Self>,
        _vtl: Vtl,
        vp: u32,
        sint: u8,
        flag: u16,
    ) -> Box<dyn GuestEventPort> {
        Box::new(KvmGuestEventPort {
            partition: Arc::downgrade(&self),
            gm: self.gm.clone(),
            params: Arc::new(Mutex::new(KvmEventPortParams {
                vp: VpIndex::new(vp),
                sint,
                flag,
            })),
        })
    }

    fn prefer_os_events(&self) -> bool {
        false
    }
}

#[derive(Debug, Error)]
#[error("KVM emulation failure: instruction {instruction_bytes:02x?}")]
struct EmulationError {
    instruction_bytes: Vec<u8>,
}

/// `GuestEventPort` implementation for KVM partitions.
#[derive(Debug, Clone)]
struct KvmGuestEventPort {
    partition: Weak<KvmPartitionInner>,
    gm: GuestMemory,
    params: Arc<Mutex<KvmEventPortParams>>,
}

#[derive(Debug, Copy, Clone)]
struct KvmEventPortParams {
    vp: VpIndex,
    sint: u8,
    flag: u16,
}

impl GuestEventPort for KvmGuestEventPort {
    fn interrupt(&self) -> Interrupt {
        let this = self.clone();
        Interrupt::from_fn(move || {
            let KvmEventPortParams {
                vp: vp_index,
                sint,
                flag,
            } = *this.params.lock();
            let Some(partition) = this.partition.upgrade() else {
                return;
            };
            let Some(vp) = partition.vp(vp_index) else {
                tracelimit::warn_ratelimited!(
                    ?vp_index,
                    sint,
                    flag,
                    "signal event for invalid vp_index"
                );
                return;
            };
            let siefp = vp.siefp.read();
            if !siefp.enabled() {
                return;
            }
            let byte_gpa = siefp.base_gpn() * HV_PAGE_SIZE + sint as u64 * 256 + flag as u64 / 8;
            let mut byte = 0;
            let mask = 1 << (flag % 8);
            while byte & mask == 0 {
                match this.gm.compare_exchange(byte_gpa, byte, byte | mask) {
                    Ok(Ok(_)) => {
                        drop(siefp);
                        partition
                            .kvm
                            .irq_line(VMBUS_BASE_GSI + vp_index.index(), true)
                            .unwrap();

                        break;
                    }
                    Ok(Err(b)) => byte = b,
                    Err(err) => {
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "failed to write event flag to guest memory"
                        );
                        break;
                    }
                }
            }
        })
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        self.params.lock().vp = VpIndex::new(vp);
        Ok(())
    }
}

impl vmcore::apic::SignalApicInterrupt for KvmPartitionInner {
    fn signal_apic_interrupt(&self, request: ApicInterrupt) {
        self.request_apic_interrupt(request);
    }
}

#[cfg(test)]
mod tests {
    use super::KvmMsi;
    use super::check_xsave_layout;
    use super::hyperv_cpuid_leaves;
    use super::kvm_recommends_hyperv_apic_msrs;
    use super::partition_capabilities;
    use hvdef::HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION;
    use hvdef::HV_CPUID_FUNCTION_MS_HV_FEATURES;
    use hvdef::HvEnlightenmentInformation;
    use test_with_tracing::test;
    use virt::CpuidLeaf;
    use virt::CpuidLeafSet;
    use virt::irqcon::ApicInterrupt;
    use virt::x86::X86PartitionCapabilities;
    use virt::x86::X86PartitionCapabilitiesError as Error;
    use vm_topology::processor::TopologyBuilder;
    use vm_topology::processor::x86::X2ApicState;
    use x86defs::apic::DeliveryMode;
    use x86defs::msi::MsiAddress;
    use x86defs::msi::MsiData;

    #[test]
    fn kvm_msi_preserves_decoded_destinations_and_delivery_fields() {
        for destination in [0xff, 0x100, 0x7fff, 0x8000, 0x1234_5678, u32::MAX] {
            for logical in [false, true] {
                for level in [false, true] {
                    let request = ApicInterrupt {
                        delivery_mode: DeliveryMode::LOWEST_PRIORITY,
                        destination,
                        logical,
                        vector: 0x71,
                        level_triggered: level,
                        asserted: level,
                    };
                    let msi = KvmMsi::new(request).unwrap();
                    let address = MsiAddress::from(msi.address_lo);
                    let data = MsiData::from(msi.data);
                    assert_eq!(address.address(), x86defs::msi::MSI_ADDRESS);
                    assert_eq!(
                        (msi.address_hi & !0xff) | u32::from(address.destination()),
                        destination
                    );
                    assert_eq!(msi.address_hi & 0xff, 0);
                    assert_eq!(address.destination_mode_logical(), logical);
                    assert!(address.redirection_hint());
                    assert_eq!(data.vector(), 0x71);
                    assert_eq!(data.delivery_mode(), DeliveryMode::LOWEST_PRIORITY.0);
                    assert_eq!(data.assert(), level);
                    assert_eq!(data.trigger_mode_level(), level);
                }
            }
        }
        let address = MsiAddress::new()
            .with_address(x86defs::msi::MSI_ADDRESS)
            .with_virt_destination(0x7fff);
        let data = MsiData::new()
            .with_vector(0x72)
            .with_delivery_mode(DeliveryMode::NMI.0)
            .with_destination_mode_logical(true)
            .with_trigger_mode_level(true);
        let interrupt = vmcore::msi::MsiMessage {
            address: address.into_bits().into(),
            data: data.into_bits(),
        }
        .decode_x86()
        .unwrap();
        let msi = KvmMsi::new(interrupt).unwrap();
        assert_eq!(msi.address_hi, 0x7f00);
        assert_eq!(MsiAddress::from(msi.address_lo).destination(), 0xff);
        assert_eq!(MsiData::from(msi.data).vector(), 0x72);
        assert_eq!(MsiData::from(msi.data).delivery_mode(), DeliveryMode::NMI.0);
        assert!(MsiData::from(msi.data).trigger_mode_level());
        assert!(!MsiAddress::from(msi.address_lo).destination_mode_logical());
        assert!(!MsiData::from(msi.data).destination_mode_logical());
        assert!(
            vmcore::msi::MsiMessage {
                address: 0,
                data: 0x71
            }
            .decode_x86()
            .is_none()
        );
        assert!(
            KvmMsi::new(ApicInterrupt {
                delivery_mode: DeliveryMode(8),
                destination: 0,
                logical: false,
                vector: 0x71,
                level_triggered: false,
                asserted: false
            })
            .is_none()
        );
    }

    /// Returns the CPUID of a CPU with XSAVE whose components from 2 are
    /// `(size, offset)`.
    fn xsave_cpuid(components: &[(u32, u32)]) -> CpuidLeafSet {
        let mut leaves = vec![
            CpuidLeaf::new(0, [0xd, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
            CpuidLeaf::new(1, [0, 0, (1 << 26) | (1 << 21), 0]),
            CpuidLeaf::new(0xd, [(1 << (components.len() + 2)) - 1, 0, u32::MAX, 0]).indexed(0),
        ];
        leaves.extend((2..).zip(components).map(|(index, &(size, offset))| {
            CpuidLeaf::new(0xd, [size, offset, 0, 0]).indexed(index)
        }));
        CpuidLeafSet::new(leaves)
    }

    /// Returns the capabilities that a partition has with the XSAVE layout
    /// `components`, of a partition in the time ABI's raw-TSC mode if
    /// `raw_tsc`.
    fn capabilities(
        components: &[(u32, u32)],
        raw_tsc: bool,
    ) -> Result<X86PartitionCapabilities, Error> {
        let topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(1)
            .unwrap();
        partition_capabilities(&topology, &xsave_cpuid(components), raw_tsc)
    }

    #[test]
    fn partitions_hold_the_xsave_layouts_that_cpus_describe() {
        // No XSAVE components, and a component that ends at the end of KVM's
        // buffer.
        for raw_tsc in [false, true] {
            for components in [&[][..], &[(64, 4096 - 64)][..]] {
                capabilities(components, raw_tsc).unwrap();
            }
        }
    }

    #[test]
    fn partitions_hold_the_xsave_layouts_of_the_pinned_profiles() {
        let topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(1)
            .unwrap();
        for profile in ::cpu_profile::pinned_profiles() {
            let effective = virt::cpu_profile::cpuid::effective_cpuid(
                profile,
                &topology,
                &virt::time_abi::identity::hypervisor_cpuid_leaves(topology.vp_count()),
            )
            .unwrap();
            let cpuid = virt::cpu_profile::cpuid::backend_cpuid(&effective);
            partition_capabilities(&topology, &cpuid, true)
                .unwrap_or_else(|error| panic!("{}: {error}", profile.id()));
        }
    }

    /// A reference-time partition models Hyper-V with its reference TSC page,
    /// which its saved state and KVM's Hyper-V emulation need, from the
    /// identity leaves in its CPUID.
    #[test]
    fn reference_time_partitions_model_hyperv() {
        let topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(2)
            .unwrap();
        for profile in ::cpu_profile::pinned_profiles() {
            let effective = virt::cpu_profile::cpuid::effective_cpuid(
                profile,
                &topology,
                &virt::time_abi::reftime::hypervisor_cpuid_leaves(topology.vp_count()),
            )
            .unwrap();
            let cpuid = virt::cpu_profile::cpuid::backend_cpuid(&effective);
            let caps = partition_capabilities(&topology, &cpuid, false)
                .unwrap_or_else(|error| panic!("{}: {error}", profile.id()));
            assert!(caps.hv1, "{}", profile.id());
            assert!(caps.hv1_reference_tsc_page, "{}", profile.id());
        }
    }

    #[test]
    fn partitions_refuse_the_xsave_layouts_that_kvm_cannot_hold() {
        for raw_tsc in [false, true] {
            // A component that ends past KVM's buffer, or past 2^32 bytes.
            let error = capabilities(&[(64, 4096 - 63)], raw_tsc).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::XSaveLengthTooLarge {
                        required: 4097,
                        supported: 4096
                    }
                ),
                "{error}"
            );
            let error = capabilities(&[(0x100, 0xffff_ff00)], raw_tsc).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::XSaveLengthTooLarge {
                        required: u32::MAX,
                        supported: 4096
                    }
                ),
                "{error}"
            );

            // A compact length that is not in whole words.
            let error = capabilities(&[(4, 576)], raw_tsc).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::XSaveLengthTooSmall {
                        advertised: 580,
                        required: 584
                    }
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn xsave_layout_needs_a_compact_length_that_holds_its_components() {
        // A compact length that is short of the legacy area and the header,
        // not in whole words, or short of the components.
        for (components, compact_len, required) in [
            (&[][..], 0, 576),
            (&[][..], 575, 576),
            (&[][..], 577, 584),
            (&[][..], u32::MAX, u32::MAX),
            (&[(64, 576)][..], 632, 640),
        ] {
            let mut caps = capabilities(components, false).unwrap();
            caps.xsave.compact_len = compact_len;
            let error = check_xsave_layout(&caps).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::XSaveLengthTooSmall { advertised, required: r }
                        if advertised == compact_len && r == required
                ),
                "{error}"
            );
        }
    }

    /// A guest reads the Hyper-V leaves only when leaf 1 says that a
    /// hypervisor is present, which KVM's supported CPUID does not on every
    /// host.
    #[test]
    fn hyperv_partitions_say_that_a_hypervisor_is_present() {
        // KVM's supported leaf 1, without the hypervisor bit.
        let mut leaves = vec![CpuidLeaf::new(1, [0xa0f11, 0x800, 0x7ef8_3203, 0x178b_fbff])];
        leaves.extend(hyperv_cpuid_leaves(&[], false));
        let cpuid = CpuidLeafSet::new(leaves);
        assert_eq!(
            cpuid.result(1, 0, &[0; 4]),
            [0xa0f11, 0x800, 0x7ef8_3203 | (1 << 31), 0x178b_fbff]
        );
        assert_eq!(
            cpuid.result(0x4000_0001, 0, &[0; 4])[0],
            u32::from_le_bytes(*b"Hv#1")
        );
    }

    #[test]
    fn only_recommends_apic_msrs_when_kvm_does() {
        let recommendation =
            u128::from(HvEnlightenmentInformation::new().with_use_apic_msrs(true)) as u32;
        let other_enlightenment =
            u128::from(HvEnlightenmentInformation::new().with_deprecate_auto_eoi(true)) as u32;

        // A missing enlightenment-information leaf is not a recommendation.
        assert!(!kvm_recommends_hyperv_apic_msrs(&[]));

        // test various combinations of CPUID entries
        for (function, eax, expected) in [
            // The correct leaf without the recommendation bit must be rejected.
            (HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION, 0, false),
            // Other enlightenment bits must not be mistaken for this recommendation.
            (
                HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
                other_enlightenment,
                false,
            ),
            // The recommendation bit is meaningful only in the correct leaf.
            (HV_CPUID_FUNCTION_MS_HV_FEATURES, recommendation, false),
            // The correct leaf with the recommendation bit must be accepted.
            (
                HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
                recommendation,
                true,
            ),
        ] {
            assert_eq!(
                kvm_recommends_hyperv_apic_msrs(&[kvm::kvm_cpuid_entry2 {
                    function,
                    eax,
                    ..Default::default()
                }]),
                expected
            );
        }

        // The search must continue when the relevant leaf is not first.
        assert!(kvm_recommends_hyperv_apic_msrs(&[
            kvm::kvm_cpuid_entry2 {
                function: HV_CPUID_FUNCTION_MS_HV_FEATURES,
                eax: recommendation,
                ..Default::default()
            },
            kvm::kvm_cpuid_entry2 {
                function: HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
                eax: recommendation,
                ..Default::default()
            },
        ]));
    }

    /// Returns the interrupt that has the given fields.
    fn interrupt(
        mode: u8,
        level_triggered: bool,
        asserted: bool,
        logical: bool,
        destination: u8,
        vector: u8,
    ) -> ApicInterrupt {
        ApicInterrupt {
            destination: destination.into(),
            logical,
            delivery_mode: DeliveryMode(mode),
            vector,
            level_triggered,
            asserted,
        }
    }

    /// Returns the message address and data of `interrupt` in the layout of
    /// the Intel SDM's message address and data registers (Vol. 3A, 11.11):
    /// the destination ID in bits 19:12 of the address, with the destination
    /// mode in bit 2 and the redirection hint in bit 3, which only lowest
    /// priority sets; and the vector in bits 7:0 of the data, the delivery
    /// mode in bits 10:8, the level in bit 14, and the trigger mode in bit 15.
    fn sdm_message(interrupt: &ApicInterrupt) -> (u32, u32) {
        let address = 0xfee0_0000
            | (interrupt.destination & 0xff) << 12
            | u32::from(interrupt.delivery_mode == DeliveryMode::LOWEST_PRIORITY) << 3
            | u32::from(interrupt.logical) << 2;
        let data = u32::from(interrupt.vector)
            | u32::from(interrupt.delivery_mode.0) << 8
            | u32::from(interrupt.asserted) << 14
            | u32::from(interrupt.level_triggered) << 15;
        (address, data)
    }

    /// Every interrupt in the delivery mode `mode` that has a combination of
    /// the trigger mode, the level, the destination mode, a destination, and a
    /// vector, from the values that the tests cover: both of each flag, and
    /// the lowest, a middle, and the highest destination and vector.
    fn interrupts(mode: u8) -> Vec<ApicInterrupt> {
        let mut interrupts = Vec::new();
        for level_triggered in [false, true] {
            for asserted in [false, true] {
                for logical in [false, true] {
                    for destination in [0, 5, 0xff] {
                        for vector in [0, 0x40, 0xff] {
                            interrupts.push(interrupt(
                                mode,
                                level_triggered,
                                asserted,
                                logical,
                                destination,
                                vector,
                            ));
                        }
                    }
                }
            }
        }
        interrupts
    }

    #[test]
    fn kvm_does_not_get_the_reserved_remote_read_delivery_mode() {
        // KVM takes delivery mode 011 as its paravirtual kick, which sets a
        // wake-up that the saved state cannot hold, so no request in it may
        // reach KVM, by an MSI, an IO-APIC route, or an irqfd route.
        for interrupt in interrupts(3) {
            assert!(
                KvmMsi::new(interrupt).is_none(),
                "{interrupt:x?} reaches KVM"
            );
        }
    }

    #[test]
    fn kvm_gets_every_other_delivery_mode_unchanged() {
        // Every other mode reaches KVM as it did, and the message that KVM
        // takes is the interrupt's own. That includes 110, which the Intel SDM
        // also reserves for an MSI and KVM takes as a startup IPI, which
        // `has_pending_init_sipi` covers and the INIT and SIPI contract tests
        // send as an MSI.
        for mode in [0, 1, 2, 4, 5, 6, 7] {
            for interrupt in interrupts(mode) {
                let msi =
                    KvmMsi::new(interrupt).unwrap_or_else(|| panic!("{interrupt:x?} is dropped"));
                let (address, data) = sdm_message(&interrupt);
                assert_eq!(
                    (msi.address_lo, msi.address_hi, msi.data),
                    (address, 0, data),
                    "{interrupt:x?}"
                );
            }
        }
    }
}

/// Tests against the host's KVM, with a real-mode guest that halts.
#[cfg(test)]
mod kvm_tests {
    use super::KvmMsi;
    use super::test_guest::GuestRam;
    use kvm::Exit;
    use kvm::Kvm;
    use kvm::Partition;
    use kvm::VmType;
    use kvm::kvm_cpuid_entry2;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use test_with_tracing::test;
    use virt::irqcon::ApicInterrupt;
    use virt::irqcon::DeliveryMode;

    const CODE_GPA: u64 = 0x1000;
    const WOKE_PORT: u8 = 0x80;
    /// Enabled, in x2APIC mode, and the BSP flag.
    const APIC_BASE: u64 = 0xfee0_0d00;

    /// Gives KVM an MSI that has this address, high address, and data.
    fn send_msi(partition: &Partition, address_lo: u32, address_hi: u32, data: u32) {
        partition
            .request_msi(&kvm::kvm_msi {
                address_lo,
                address_hi,
                data,
                flags: 0,
                devid: 0,
                pad: [0; 12],
            })
            .unwrap();
    }

    /// Runs a VP at `cli; hlt; out WOKE_PORT, al; jmp hlt` for 300 ms, after
    /// `send` has sent it an interrupt, and returns how many times it got past
    /// its HLT. With IF clear, only a wake-up that KVM keeps outside the
    /// interrupts, such as the paravirtual kick, gets it past an HLT, and KVM
    /// does not report that wake-up in the VP's MP state, which stays runnable.
    fn hlt_wakeups(send: impl FnOnce(&Partition)) -> usize {
        kvm::init();
        let mut partition = Kvm::new().unwrap().new_vm(VmType::Default).unwrap();
        partition.enable_split_irqchip(24).unwrap();
        partition.enable_x2apic_api().unwrap();
        partition.add_vp(0).unwrap();
        let ram = GuestRam::new(&partition, 0x10000);
        ram.write(CODE_GPA, &[0xfa, 0xf4, 0xe6, WOKE_PORT, 0xeb, 0xfb]);

        let vp = partition.vp(0);
        // Enumerate the x2APIC, enable it, and software-enable the LAPIC, so
        // that a fixed interrupt is held for the VP and not dropped.
        vp.set_cpuid(&[kvm_cpuid_entry2 {
            function: 1,
            ecx: 1 << 21,
            ..Default::default()
        }])
        .unwrap();
        vp.set_msrs(&[(x86defs::X86X_MSR_APIC_BASE, APIC_BASE)])
            .unwrap();
        let mut page = [0; 1024];
        vp.get_lapic(&mut page).unwrap();
        page[0xf0..0xf4].copy_from_slice(&0x1ffu32.to_le_bytes());
        vp.set_lapic(&page).unwrap();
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
        send(&partition);

        let stop = AtomicBool::new(false);
        let mut runner = vp.runner();
        let mut wakeups = 0;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::Relaxed);
                partition.vp(0).force_exit();
            });
            while !stop.load(Ordering::Relaxed) {
                match runner.run().unwrap() {
                    Exit::Interrupted => {}
                    Exit::IoOut { port, .. } if port == u16::from(WOKE_PORT) => wakeups += 1,
                    exit => panic!("unexpected exit: {exit:?}"),
                }
            }
        });
        wakeups
    }

    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_remote_read_msi_does_not_make_the_next_hlt_return() {
        // The MSI as the VMM gives it to KVM, if it does.
        let through_the_vmm = |mode| {
            move |partition: &Partition| {
                let request = ApicInterrupt::new(mode, 0, 0x40);
                if let Some(msi) = KvmMsi::new(request) {
                    send_msi(partition, msi.address_lo, msi.address_hi, msi.data);
                }
            }
        };

        // Nothing wakes the VP, and neither does a fixed interrupt, which the
        // clear IF holds off.
        assert_eq!(hlt_wakeups(|_| {}), 0);
        assert_eq!(hlt_wakeups(through_the_vmm(DeliveryMode::FIXED)), 0);

        // KVM gets no remote-read MSI from the VMM, so the VP stays halted.
        assert_eq!(
            hlt_wakeups(through_the_vmm(DeliveryMode::REMOTE_READ)),
            0,
            "the VP got past its HLT after a remote-read MSI"
        );

        // The same message given to KVM as it is does get the VP past one HLT,
        // which shows that the test sees the wake-up.
        assert_eq!(
            hlt_wakeups(|partition| send_msi(partition, 0xfee0_0000, 0, (3 << 8) | 0x40)),
            1
        );
    }
}

/// Tests against the host's KVM, with a partition built as a VMM builds one,
/// whose CPUID can name another vendor than the host's.
#[cfg(test)]
mod vendor_kvm_tests {
    use crate::Kvm;
    use guestmem::GuestMemory;
    use pal_async::DefaultPool;
    use test_with_tracing::test;
    use virt::BindProcessor;
    use virt::CpuidLeaf;
    use virt::Hypervisor;
    use virt::PartitionConfig;
    use virt::ProtoPartition;
    use virt::ProtoPartitionConfig;
    use vm_topology::memory::MemoryLayout;
    use vm_topology::processor::TopologyBuilder;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;
    use x86defs::cpuid::Vendor;
    use x86defs::vmx::Ia32FeatureControl;

    const RAM_LEN: u64 = 0x10_0000;

    /// Returns the vendor of the host's CPU, which KVM's supported CPUID names.
    fn host_vendor() -> Vendor {
        let leaf = kvm::Kvm::new()
            .unwrap()
            .supported_cpuid()
            .unwrap()
            .into_iter()
            .find(|entry| entry.function == 0)
            .unwrap();
        Vendor::from_ebx_ecx_edx(leaf.ebx, leaf.ecx, leaf.edx)
    }

    /// Binds the VP of a partition whose CPUID names `vendor`, as a VMM's
    /// CPUID leaves can, and returns the VP's IA32_FEATURE_CONTROL, or `None`
    /// if KVM has no such MSR.
    fn feature_control_after_bind(vendor: Vendor) -> Option<u64> {
        DefaultPool::run_with(async |driver| {
            let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
            let vmtime = keeper.builder().build(&driver).await.unwrap();
            let topology = TopologyBuilder::new_x86().build(1).unwrap();
            let mem_layout = MemoryLayout::new(RAM_LEN, &[], &[], &[], None).unwrap();
            let guest_memory = GuestMemory::allocate(RAM_LEN as usize);
            let (ebx, ecx, edx) = vendor.to_ebx_ecx_edx();
            let (_partition, mut binders) = Kvm::new()
                .unwrap()
                .new_partition(ProtoPartitionConfig {
                    processor_topology: &topology,
                    hv_config: None,
                    vmtime: &vmtime,
                    isolation: virt::ProtoPartitionIsolation::None,
                    nested_virt: false,
                    user_mode_memory_faults: false,
                    lazy_memory_registration: false,
                    time_abi: None,
                    cpu_profile: None,
                })
                .unwrap()
                .build(PartitionConfig {
                    mem_layout: &mem_layout,
                    guest_memory: &guest_memory,
                    // The vendor of leaf 0, which keeps KVM's highest leaf.
                    cpuid: &[CpuidLeaf::new(0, [0, ebx, ecx, edx]).masked([0, !0, !0, !0])],
                    vtl0_alias_map: None,
                    fault_resolver: None,
                })
                .unwrap();
            let vp = binders[0].bind().unwrap();
            let mut value = [0];
            vp.kvm
                .get_msrs(&[x86defs::X86X_IA32_MSR_FEATURE_CONTROL], &mut value)
                .ok()
                .map(|()| value[0])
        })
    }

    /// A VP whose CPUID names Intel binds on any host. Where KVM runs on VMX,
    /// as on an Intel host, the bind locks its IA32_FEATURE_CONTROL, without
    /// VMX, which a partition without nested virtualization does not give the
    /// guest. KVM on SVM, as on an AMD host, has no such MSR, and refuses a
    /// write of it unless `kvm.ignore_msrs` is set, so the bind leaves it
    /// alone there: it used to set it for every such VP, and failed on an AMD
    /// host whose `kvm.ignore_msrs` is off, as it is by default.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn a_vp_whose_cpuid_names_intel_binds_on_any_host() {
        let feature_control = feature_control_after_bind(Vendor::INTEL);
        if host_vendor().is_amd_compatible() {
            // KVM refuses a read of the MSR, or reads it as 0 where
            // `kvm.ignore_msrs` is set or where it lists the MSR, as under a
            // hypervisor that lets the host read it.
            assert_eq!(feature_control.unwrap_or(0), 0);
        } else {
            assert_eq!(
                feature_control,
                Some(Ia32FeatureControl::new().with_locked(true).into())
            );
        }
    }
}

/// Tests of the Hyper-V CPUID that KVM enforces, against the host's KVM.
#[cfg(test)]
mod hyperv_kvm_tests {
    use super::KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
    use super::hyperv_cpuid_leaves;
    use crate::arch::x86_64::test_guest::GuestRam;
    use kvm::Exit;
    use test_with_tracing::test;
    use virt::CpuidLeaf;
    use virt::CpuidLeafSet;

    const CODE_GPA: u64 = 0x1000;
    const HANDLER_GPA: u64 = 0x2000;
    /// The ports that the guest reports to: its #GP handler ran, and the
    /// guest is done.
    const FAULT_PORT: u8 = 0x82;
    const DONE_PORT: u8 = 0x80;
    const GP_VECTOR: u64 = 13;
    /// The Hyper-V reset MSR, which the Hyper-V leaves do not grant.
    const HV_X64_MSR_RESET: u32 = 0x4000_0003;

    /// Returns whether a real-mode guest's read of `msr` raises #GP on a VP
    /// whose CPUID holds KVM's supported leaves and the Hyper-V leaves of a
    /// partition with the Hyper-V guest interface, with KVM enforcing them if
    /// `enforce`.
    fn read_faults(msr: u32, enforce: bool) -> bool {
        let kvm = kvm::Kvm::new().unwrap();
        let mut leaves: Vec<_> = kvm
            .supported_cpuid()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.function & 0xf000_0000 != 0x4000_0000)
            .map(|entry| {
                let leaf =
                    CpuidLeaf::new(entry.function, [entry.eax, entry.ebx, entry.ecx, entry.edx]);
                if entry.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0 {
                    leaf.indexed(entry.index)
                } else {
                    leaf
                }
            })
            .collect();
        leaves.extend(hyperv_cpuid_leaves(&kvm.supported_hv_cpuid().unwrap(), false));
        let entries: Vec<_> = CpuidLeafSet::new(leaves)
            .leaves()
            .iter()
            .map(|leaf| kvm::kvm_cpuid_entry2 {
                function: leaf.function,
                index: leaf.index.unwrap_or(0),
                flags: if leaf.index.is_some() {
                    KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                } else {
                    0
                },
                eax: leaf.result[0],
                ebx: leaf.result[1],
                ecx: leaf.result[2],
                edx: leaf.result[3],
                padding: [0; 3],
            })
            .collect();

        let mut vm = kvm.new_vm(kvm::VmType::Default).unwrap();
        vm.add_vp(0).unwrap();
        let vp = vm.vp(0);
        if enforce {
            vp.enable_hyperv_enforce_cpuid().unwrap();
        }
        vp.set_cpuid(&entries).unwrap();

        let ram = GuestRam::new(&vm, 0x10000);
        ram.write(
            GP_VECTOR * 4,
            &[HANDLER_GPA as u8, (HANDLER_GPA >> 8) as u8, 0, 0],
        );
        let [m0, m1, m2, m3] = msr.to_le_bytes();
        ram.write(
            CODE_GPA,
            &[
                0x66, 0xb9, m0, m1, m2, m3, // mov ecx, msr
                0x0f, 0x32, // rdmsr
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
        let mut runner = vp.runner();
        while reports.last() != Some(&DONE_PORT) {
            assert!(reports.len() < 4, "the guest runs away: {reports:x?}");
            match runner.run().unwrap() {
                Exit::IoOut { port, .. } => reports.push(u8::try_from(port).unwrap()),
                exit => panic!("unexpected exit: {exit:?}"),
            }
        }
        reports.contains(&FAULT_PORT)
    }

    /// KVM serves the Hyper-V MSRs that the guest's CPUID withholds, such as
    /// the reset MSR, unless it enforces the CPUID, as a partition in the
    /// time ABI's reference-time mode has it do. An MSR that the CPUID
    /// grants, such as the VP index, keeps working.
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn kvm_enforces_the_hyperv_cpuid() {
        assert!(!read_faults(HV_X64_MSR_RESET, false));
        assert!(read_faults(HV_X64_MSR_RESET, true));
        assert!(!read_faults(hvdef::HV_X64_MSR_VP_INDEX, true));
    }
}
