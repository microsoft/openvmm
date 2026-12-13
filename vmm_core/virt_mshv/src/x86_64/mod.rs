// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! x86_64-specific implementation of the mshv hypervisor backend.

pub(crate) mod cpu_profile;
mod extint;
pub(crate) mod finalize;
mod fingerprint;
mod profile_features;
mod reftime;
pub(crate) mod time_abi;
mod tsc;
mod vm_state;
mod vp_state;

use crate::Error;
use crate::ErrorInner;
use crate::LinuxMshv;
use crate::MshvIsolationState;
use crate::MshvPartition;
use crate::MshvPartitionInner;
use crate::MshvProcessor;
use crate::MshvProcessorBinder;
use crate::MshvProtoPartition;
use crate::MshvVpRunner;
use crate::VcpuFdExt;
use crate::common_synthetic_features;
use crate::create_vm_with_retry;
use crate::handle_invalid_vp_register_exit;

use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use headervec::HeaderVec;
use hv1_hypercall::X64RegisterIo;
use hvdef::HvDeliverabilityNotificationsRegister;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvPartitionPropertyCode;
use hvdef::HvProcessorVendor;
use hvdef::HvX64RegisterName;
use hvdef::HvX64RegisterPage;
use hvdef::Vtl;
use hvdef::hypercall::HvRegisterAssoc;
use memory_range::MemoryRange;
use mshv_ioctls::InterruptRequest;
use mshv_ioctls::VcpuFd;
use parking_lot::Mutex;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use virt::Hv1;
use virt::PartitionAccessState;
use virt::PartitionConfig;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::ApicInterrupt;
use virt::state::StateElement as _;
use virt::x86::apic_software_device::ApicSoftwareDevice;
use virt::x86::apic_software_device::ApicSoftwareDevices;
use virt_support_x86emu::emulate::EmuTranslateError;
use virt_support_x86emu::emulate::EmuTranslateResult;
use virt_support_x86emu::emulate::EmulatorSupport;
use virt_support_x86emu::emulate::TranslateGvaSupport;
use virt_support_x86emu::emulate::TranslateMode;
use virt_support_x86emu::emulate::emulate_translate_gva;
use virt_support_x86emu::translate::TranslationRegisters;
use vmcore::reference_time::ReferenceTimeSource;
use x86defs::RFlags;
use x86defs::SegmentRegister;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

mod snp;

pub(crate) use snp::MshvSnpConfig;
pub(super) use snp::SnpError;
pub(crate) use snp::SnpLaunchState;
pub(crate) use snp::SnpPartitionState;
pub(crate) use snp::SnpVpState;
use snp::prepare_snp_config;
use snp::snp_cpuid_overrides;
use snp::snp_hv_cpuid_overrides;
use snp::snp_sev_features;
use snp::snp_start_vp_vmsa_gpa;

// TODO: Matches upcoming kernel header changes to specify SNP interrupt
// injection type. Update this to use new mshv bindings once that crate is
// updated.
const MSHV_PT_SNP_INJECTION_POLICY_SHIFT: u32 = 6;
const MSHV_PT_SNP_RESTRICTED_INJECTION: u64 = 0;
const MSHV_PT_SNP_NORMAL_INJECTION: u64 = 1;

pub(crate) enum MshvProtoPartitionIsolation {
    None,
    Snp {
        config: Option<Box<MshvSnpConfig>>,
        disable_cpuid_offload: bool,
    },
}

impl virt::Hypervisor for LinuxMshv {
    type ProtoPartition<'a> = MshvProtoPartition<'a>;
    type Partition = MshvPartition;
    type Error = Error;

    fn platform_info(&self) -> virt::PlatformInfo {
        virt::PlatformInfo {}
    }

    fn new_partition<'a>(
        &mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<MshvProtoPartition<'a>, Self::Error> {
        let igvm_snp_config = match &config.isolation {
            virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(snp_config)) => {
                Some(snp_config.as_ref())
            }
            _ => None,
        };
        let isolation = config.isolation.isolation_type();
        validate_snp_cpuid_offload_config(isolation, self.snp_disable_cpuid_offload)?;
        validate_nested_virt_config(config.nested_virt, config.hv_config.as_ref())?;
        let reference_time = match &config.time_abi {
            Some(virt::time_abi::TimeAbiConfig::RawTsc { .. }) => {
                time_abi::validate_partition(isolation, config.hv_config.is_some())?;
                false
            }
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime) => {
                reftime::validate_partition(
                    isolation,
                    config.hv_config.is_some(),
                    config.nested_virt,
                )?;
                true
            }
            None => false,
        };
        let snp = isolation == virt::IsolationType::Snp;
        let x2apic = matches!(
            config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicSupported
                | vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );
        let create_args = partition_create_args(
            &config.isolation,
            PartitionCreateOptions {
                x2apic,
                smt: config.processor_topology.smt_enabled(),
                nested: config.nested_virt,
            },
        )?;
        let (create_args, cpu_profile_host) = match &config.cpu_profile {
            Some(profile_config) => {
                let host = profile_features::host_features(&self.mshv)?;
                let features = cpu_profile::partition_features(&profile_config.profile, host)?;
                (cpu_profile::with_features(create_args, features), Some(host))
            }
            None => (tsc::with_features1(create_args), None),
        };

        let vmfd = create_vm_with_retry(&self.mshv, &create_args)?;

        // Set synthetic processor features before initialization when the
        // guest interface is configured. SNP partitions require the smaller
        // early-property feature set accepted by the hypervisor. A raw-TSC
        // time ABI partition has none: OpenVMM serves its identity MSRs. A
        // reference-time partition has exactly those of its profile.
        if config.hv_config.is_some() || snp {
            let synthetic_features_mask = if snp {
                u64::from(snp_synthetic_features())
            } else if reference_time {
                reftime::synthetic_features()?
            } else if config.nested_virt {
                // Limit the mask to features L0 reports as assignable.
                self.mshv.make_default_synthetic_features_mask()
            } else {
                u64::from(
                    common_synthetic_features()
                        .with_access_partition_reference_tsc(true)
                        .with_access_guest_idle_reg(true)
                        .with_access_frequency_regs(true)
                        .with_enable_extended_gva_ranges_for_flush_virtual_address_list(true),
                )
            };

            vmfd.set_partition_property(
                HvPartitionPropertyCode::SyntheticProcFeatures.0,
                synthetic_features_mask,
            )
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        }

        vmfd.initialize()
            .map_err(|e| ErrorInner::CreateVMInitFailed(e.into()))?;

        // Guest hypervisors probe architectural MSRs that L0 may not virtualize.
        if config.nested_virt {
            vmfd.set_partition_property(
                HvPartitionPropertyCode::UnimplementedMsrAction.0,
                mshv_bindings::hv_unimplemented_msr_action_HV_UNIMPLEMENTED_MSR_ACTION_IGNORE_WRITE_READ_ZERO
                    as u64,
            )
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        }

        if matches!(
            config.time_abi,
            Some(virt::time_abi::TimeAbiConfig::RawTsc { .. })
        ) {
            time_abi::route_identity_msrs(&vmfd)?;
        }
        if let Some(profile_config) = &config.cpu_profile {
            cpu_profile::route_profile_msrs(&vmfd, profile_config.profile.cpu_vendor())?;
        }

        if snp {
            let snp_policy = igvm_snp_config.as_ref().map_or_else(
                || {
                    let policy = mshv_bindings::snp::get_default_snp_guest_policy();
                    // SAFETY: This generated C union contains a valid u64 view.
                    unsafe { policy.as_uint64 }
                },
                |config| config.policy,
            );
            let vmgexit_offloads = snp_vmgexit_offloads(self.snp_disable_cpuid_offload);
            // SAFETY: This generated C union contains a valid u64 view.
            let vmgexit_offloads = unsafe { vmgexit_offloads.as_uint64 };

            for (code, value) in [
                (HvPartitionPropertyCode::IsolationPolicy, snp_policy),
                (
                    HvPartitionPropertyCode::SevVmgexitOffloads,
                    vmgexit_offloads,
                ),
                (
                    HvPartitionPropertyCode::UnimplementedMsrAction,
                    mshv_bindings::hv_unimplemented_msr_action_HV_UNIMPLEMENTED_MSR_ACTION_IGNORE_WRITE_READ_ZERO
                        as u64,
                ),
            ] {
                vmfd.set_partition_property(code.0, value)
                    .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
            }
        }

        vmfd.set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 1)
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;

        // Tell the hypervisor how many VPs are in each socket.
        vmfd.set_partition_property(
            HvPartitionPropertyCode::ProcessorsPerSocket.0,
            config.processor_topology.reserved_vps_per_socket() as u64,
        )
        .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;

        let snp_config = if let Some(snp_config) = igvm_snp_config {
            let physical_address_width =
                vmfd.get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
                    .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))? as u8;
            Some(Box::new(prepare_snp_config(
                snp_config,
                physical_address_width,
            )?))
        } else {
            None
        };

        let isolation = if snp {
            MshvProtoPartitionIsolation::Snp {
                config: snp_config,
                disable_cpuid_offload: self.snp_disable_cpuid_offload,
            }
        } else {
            MshvProtoPartitionIsolation::None
        };
        let mut proto = MshvProtoPartition::new(config, vmfd)?;
        proto.isolation = isolation;
        proto.cpu_profile_host = cpu_profile_host;
        Ok(proto)
    }

    fn recognizes_nested_virt(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct PartitionCreateOptions {
    x2apic: bool,
    smt: bool,
    nested: bool,
}

fn partition_create_args(
    isolation: &virt::ProtoPartitionIsolation,
    options: PartitionCreateOptions,
) -> Result<mshv_bindings::mshv_create_partition_v2, Error> {
    let restricted_injection = match isolation {
        virt::ProtoPartitionIsolation::None => None,
        virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
            restricted_injection,
        }) => Some(*restricted_injection),
        virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(config)) => {
            Some(snp_sev_features(config)?.restrict_injection())
        }
        _ => return Err(ErrorInner::IsolationNotSupported.into()),
    };
    let snp = restricted_injection.is_some();
    let mut pt_flags =
        1 << mshv_bindings::MSHV_PT_BIT_LAPIC | 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES;

    if snp || options.x2apic {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_X2APIC;
    }
    if options.smt {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_SMT_ENABLED_GUEST;
    }
    if let Some(restricted_injection) = restricted_injection {
        let injection_policy = if restricted_injection {
            MSHV_PT_SNP_RESTRICTED_INJECTION
        } else {
            MSHV_PT_SNP_NORMAL_INJECTION
        };
        pt_flags |= injection_policy << MSHV_PT_SNP_INJECTION_POLICY_SHIFT;
    }
    if options.nested {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION;
    }

    Ok(mshv_bindings::mshv_create_partition_v2 {
        pt_flags: pt_flags | 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
        pt_isolation: if snp {
            mshv_bindings::MSHV_PT_ISOLATION_SNP as u64
        } else {
            mshv_bindings::MSHV_PT_ISOLATION_NONE as u64
        },
        pt_num_cpu_fbanks: mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16,
        pt_cpu_fbanks: [
            !u64::from(supported_processor_features()),
            !u64::from(supported_processor_features1()),
        ],
        pt_disabled_xsave: !u64::from(supported_xsave_features()),
        ..Default::default()
    })
}

/// Registers `leaf` as the partition-wide result of CPUID intercepts for its
/// leaf (and subleaf, if it has one), applied over the hypervisor's own result
/// under the leaf's mask.
fn register_cpuid_result(vmfd: &mshv_ioctls::VmFd, leaf: &virt::CpuidLeaf) -> Result<(), Error> {
    register_cpuid_result_for(vmfd, hvdef::HV_ANY_VP, leaf)
}

/// Registers `leaf` as the result of CPUID intercepts for its leaf (and
/// subleaf) on VP `vp_index` only, or on every VP for `HV_ANY_VP`.
fn register_cpuid_result_for(
    vmfd: &mshv_ioctls::VmFd,
    vp_index: u32,
    leaf: &virt::CpuidLeaf,
) -> Result<(), Error> {
    let input = hvdef::hypercall::RegisterInterceptResultCpuid {
        partition_id: 0,
        vp_index,
        intercept_type: hvdef::hypercall::HvInterceptType::HvInterceptTypeX64Cpuid,
        parameters: hvdef::hypercall::HvRegisterX64CpuidResultParameters {
            input: hvdef::hypercall::HvRegisterX64CpuidResultParametersInput {
                eax: leaf.function,
                ecx: leaf.index.unwrap_or(0),
                subleaf_specific: u8::from(leaf.index.is_some()),
                always_override: 1,
                padding: 0,
            },
            result: hvdef::hypercall::HvRegisterX64CpuidResultParametersOutput {
                eax: leaf.result[0],
                eax_mask: leaf.mask[0],
                ebx: leaf.result[1],
                ebx_mask: leaf.mask[1],
                ecx: leaf.result[2],
                ecx_mask: leaf.mask[2],
                edx: leaf.result[3],
                edx_mask: leaf.mask[3],
            },
        },
        _reserved: 0,
    };
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallRegisterInterceptResult.0,
        in_sz: size_of_val(&input) as u16,
        in_ptr: (&raw const input) as u64,
        ..Default::default()
    };
    vmfd.hvcall(&mut args)
        .map_err(|e| ErrorInner::RegisterCpuid(e.into()))?;
    Ok(())
}

fn snp_synthetic_features() -> hvdef::HvPartitionSyntheticProcessorFeatures {
    hvdef::HvPartitionSyntheticProcessorFeatures::new()
        .with_hypervisor_present(true)
        .with_hv1(true)
        .with_access_partition_reference_counter(true)
        .with_access_synic_regs(true)
        .with_access_synthetic_timer_regs(true)
        // HACK: Do not advertise AccessPartitionReferenceTsc to SNP guests yet.
        // Physical Hyper-V and Cloud Hypervisor both advertise
        // it, relying on the hypervisor/MSHV rather than userspace to service
        // HV_X64_MSR_REFERENCE_TSC and its page. OpenVMM launch-imports GPA
        // 0x3402000 normally; the guest kernel then shares it as its retained
        // Hyper-V `tsc_pg`. MSHV accepts the initial import but later reports
        // that GPA as unaccepted when device I/O begins. Keeping the guest on the
        // reference counter MSR makes virtio-blk write/readback work.
        // Re-enable this after tracing and fixing MSHV's SNP PSC/host-access
        // handling for the shared reference-TSC page.
        .with_access_frequency_regs(true)
        .with_access_intr_ctrl_regs(true)
        .with_access_vp_index(true)
        .with_access_hypercall_regs(true)
        .with_access_guest_idle_reg(true)
        .with_tb_flush_hypercalls(true)
        .with_synthetic_cluster_ipi(true)
        .with_direct_synthetic_timers(true)
}

fn snp_vmgexit_offloads(disable_cpuid: bool) -> mshv_bindings::hv_sev_vmgexit_offload {
    let mut offloads = mshv_bindings::snp::get_default_vmgexit_offload_features();
    if disable_cpuid {
        // SAFETY: The generated accessors correspond to fields in the active
        // bitfield member of this C union.
        unsafe {
            offloads.__bindgen_anon_1.set_nae_cpuid(0);
            offloads.__bindgen_anon_1.set_msr_cpuid(0);
        }
    }
    offloads
}

fn hv1_reference_tsc_page_supported(
    hv1_enabled: bool,
    isolation: virt::IsolationType,
    advertised: bool,
) -> bool {
    // TODO: Reinvestigate advertising the reference TSC page for MSHV SNP
    // when a newer guest kernel with fixed shared reference-TSC-page handling
    // is available.
    hv1_enabled && isolation != virt::IsolationType::Snp && advertised
}

fn validate_snp_cpuid_offload_config(
    isolation: virt::IsolationType,
    disabled: bool,
) -> Result<(), Error> {
    if disabled && isolation != virt::IsolationType::Snp {
        return Err(ErrorInner::InvalidConfiguration(
            "snp_disable_cpuid_offload requires SNP isolation",
        )
        .into());
    }
    Ok(())
}

fn validate_nested_virt_config(
    nested_virt: bool,
    hv_config: Option<&virt::HvConfig>,
) -> Result<(), Error> {
    if nested_virt && hv_config.is_none() {
        return Err(ErrorInner::InvalidConfiguration("nested_virt requires hv_config").into());
    }
    Ok(())
}

impl MshvPartitionInner {
    /// Build partition capabilities from partition properties instead of
    /// CPUID.
    fn caps_from_properties(
        &self,
        bsp: &VcpuFd,
    ) -> Result<virt::x86::X86PartitionCapabilities, Error> {
        use virt::x86::X86PartitionCapabilities;
        use virt::x86::XsaveCapabilities;
        use x86defs::cpuid::Vendor;
        use x86defs::xsave::XSAVE_VARIABLE_OFFSET;

        let vendor_id = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::ProcessorVendor.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let vendor = match HvProcessorVendor(vendor_id as u32) {
            HvProcessorVendor::AMD => Vendor::AMD,
            HvProcessorVendor::INTEL => Vendor::INTEL,
            HvProcessorVendor::HYGON => Vendor::HYGON,
            v => return Err(ErrorInner::UnsupportedProcessorVendor(v).into()),
        };

        let xsave_states = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::XsaveStates.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let max_xsave_data_size = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::MaxXsaveDataSize.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let reset_rdx = if self.isolation_type() == virt::IsolationType::Snp {
            0
        } else {
            let mut assoc = [HvRegisterAssoc::from((HvX64RegisterName::Rdx, 0u64))];
            bsp.get_hvdef_regs(&mut assoc)
                .map_err(ErrorInner::Register)?;
            assoc[0].value.as_u64()
        };

        let x2apic = matches!(
            self.config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicSupported
                | vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );
        let x2apic_enabled = matches!(
            self.config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );

        let hv1 = self.config.hv_configured;
        Ok(X86PartitionCapabilities {
            vendor,
            hv1,
            hv1_reference_tsc_page: hv1_reference_tsc_page_supported(
                hv1,
                self.isolation_type(),
                true,
            ),
            hv1_reference_tsc_sequence: false,
            clock_frequencies: None,
            xsave: XsaveCapabilities {
                features: xsave_states,
                supervisor_features: 0,
                standard_len: XSAVE_VARIABLE_OFFSET as u32,
                compact_len: max_xsave_data_size as u32,
                feature_info: [Default::default(); 63],
            },
            x2apic,
            x2apic_enabled,
            reset_rdx,
            cet: false,
            cet_ss: false,
            sgx: false,
            tsc_aux: false,
            spec_ctrl: false,
            umwait_control: false,
            bndcfgs: false,
            osvw: false,
            svm_msrs: false,
            debug_ctl: false,
            misc_msrs: false,
            machine_check: false,
            // MSHV does not reliably deliver TSC deadline events to direct-boot
            // guests. Fall back to the LAPIC count-mode clockevent.
            tsc_deadline: false,
            vtom: None,
            physical_address_width: self
                .vmfd
                .get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
                .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?
                as u8,
            snp_c_bit: None,
            can_freeze_time: false,
            xsaves_state_bv_broken: false,
            dr6_tsx_broken: false,
            nxe_forced_on: false,
            nested_virt: self.config.nested_virt,
            normalizes_restored_state: false,
        })
    }
}

impl MshvProtoPartition<'_> {
    fn max_physical_address_size(&self) -> u8 {
        self.vmfd
            .get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
            .expect("failed to get physical address width") as u8
    }
}

impl ProtoPartition for MshvProtoPartition<'_> {
    type Partition = MshvPartition;
    type ProcessorBinder = MshvProcessorBinder;
    type Error = Error;

    fn max_physical_address_size(&self) -> u8 {
        self.max_physical_address_size()
    }

    fn supports_guest_memory_locking(&self) -> bool {
        matches!(self.isolation, MshvProtoPartitionIsolation::None)
    }

    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error> {
        validate_guest_memory_locking(self.supports_guest_memory_locking(), config.guest_memory)?;
        let snp_config = match &self.isolation {
            MshvProtoPartitionIsolation::None => None,
            MshvProtoPartitionIsolation::Snp { config, .. } => config.as_deref(),
        };
        if let Some(snp_config) = snp_config {
            // The IGVM VMSA has separate stable userspace backing. It cannot
            // overlap the normal RAM mapping because that would register two
            // different host mappings for the same GPA with MSHV.
            let vmsa_range =
                MemoryRange::new(snp_config.vmsa_gpa..snp_config.vmsa_gpa + hvdef::HV_PAGE_SIZE);
            if config
                .mem_layout
                .ram()
                .iter()
                .any(|range| range.range.overlaps(&vmsa_range))
            {
                return Err(ErrorInner::SnpVmsaOverlapsRam.into());
            }
        }
        let mut cpuid = config.cpuid.to_vec();
        if matches!(&self.isolation, MshvProtoPartitionIsolation::Snp { .. }) {
            let expose_hypervisor = self.config.hv_config.is_some();
            cpuid.extend(snp_cpuid_overrides(expose_hypervisor));
            if expose_hypervisor {
                let native_max_leaf = finalize::snp_native_hv_max_leaf(&cpuid);
                cpuid.extend(snp_hv_cpuid_overrides(native_max_leaf));
            }
        }
        let cpuid = match &self.config.cpu_profile {
            Some(profile_config) => cpu_profile::partition_cpuid(&profile_config.cpuid),
            None => virt::CpuidLeafSet::new(cpuid),
        };

        // A partition with a CPU profile reads the host's CPUID once, on
        // another thread, which also finds the CPU profile's unlisted
        // candidates in it: its supported CPU surface derives from the table,
        // and its effective CPUID report covers the candidates
        // (`E_CPU_UNLISTED`), both after guest memory registration. Those
        // entries need no results of their own: the hypervisor's guest view
        // reads zero there, as the CPUID sweep hardware test checks.
        let spawned = std::time::Instant::now();
        let host_cpuid = self
            .config
            .cpu_profile
            .as_ref()
            .map(|config| cpu_profile::HostCpuidSource::spawn(&config.profile));
        let host_cpuid_spawn_us = spawned.elapsed().as_micros() as u64;

        // Apply CPUID overrides partition-wide. A partition with a CPU profile
        // registers its results once VP 0 exists, only where VP 0's own view
        // differs (see `MshvCpuProfile::register_cpuid`).
        if self.config.cpu_profile.is_none() {
            let started = std::time::Instant::now();
            for leaf in cpuid.leaves() {
                register_cpuid_result(&self.vmfd, leaf)?;
            }
            tracing::info!(
                leaves = cpuid.leaves().len(),
                elapsed_us = started.elapsed().as_micros() as u64,
                "registered MSHV CPUID results"
            );
        }
        let cpu_profile = self.config.cpu_profile.as_ref().map(|config| {
            cpu_profile::MshvCpuProfile::new(
                config,
                &cpuid,
                self.cpu_profile_host
                    .expect("a partition with a CPU profile reads the host's features"),
                host_cpuid.expect("started for a partition with a CPU profile"),
                host_cpuid_spawn_us,
            )
        });
        let time_abi = match &self.config.time_abi {
            Some(virt::time_abi::TimeAbiConfig::RawTsc { msrs }) => {
                Some(time_abi::MshvTimeAbi::new(msrs.clone()))
            }
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime) | None => None,
        };
        let reference_time = matches!(
            self.config.time_abi,
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime)
        );

        let apic_id_map = self
            .config
            .processor_topology
            .vps_arch()
            .map(|vp| vp.apic_id)
            .collect();

        let isolation = match self.isolation {
            MshvProtoPartitionIsolation::None => MshvIsolationState::None,
            MshvProtoPartitionIsolation::Snp {
                config,
                disable_cpuid_offload,
            } => MshvIsolationState::Snp(SnpPartitionState::with_config(
                disable_cpuid_offload,
                config,
            )),
        };
        let inner = Arc::new(MshvPartitionInner {
            vmfd: self.vmfd,
            finalized: Default::default(),
            memory: Default::default(),
            gm: config.guest_memory.clone(),
            mem_layout: config.mem_layout.clone(),
            vps: self.vps,
            irq_routes: Default::default(),
            gsi_states: Mutex::new(Box::new(
                [crate::irqfd::GsiState::Unallocated; crate::irqfd::NUM_GSIS],
            )),
            synic_ports: Default::default(),
            config: finalize::CreationConfig::new(cpuid, &self.config),
            software_devices: ApicSoftwareDevices::new(apic_id_map),
            isolation,
            time_frozen: Mutex::new(true),
            reset_with_scrub: false.into(),
            cpu_profile,
            time_abi,
            reference_time,
            freeze_date: Default::default(),
        });
        inner.add_snp_vmsa_mapping()?;

        let partition = MshvPartition {
            synic_ports: Arc::new(virt::synic::SynicPorts::new(inner.clone())),
            inner,
        };

        let vps = self
            .config
            .processor_topology
            .vps()
            .map(|vp| MshvProcessorBinder {
                partition: partition.inner.clone(),
                vpindex: vp.vp_index,
                vcpufd: None,
                snp: None,
            })
            .collect();

        Ok((partition, vps))
    }
}

fn validate_guest_memory_locking(
    supports_locking: bool,
    guest_memory: &GuestMemory,
) -> Result<(), Error> {
    if !supports_locking
        && (guest_memory.supports_kernel_lock() || guest_memory.supports_user_lock())
    {
        return Err(ErrorInner::InvalidConfiguration(
            "MSHV requires non-lockable guest memory for this mode",
        )
        .into());
    }
    Ok(())
}

impl virt::Partition for MshvPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        self.inner.isolation.initial_vp_state_source()
    }

    fn supports_time_control(&self) -> Option<&dyn virt::PartitionTimeControl> {
        Some(self)
    }

    fn finalize_memory(&self) -> Result<(), Self::Error> {
        self.inner.finalize_memory()
    }

    fn time_abi(&self) -> Option<&dyn virt::time_abi::TimeAbiBackend> {
        self.inner.time_abi.as_ref().map(|_| self as _)
    }

    fn reference_time(&self) -> Option<&dyn virt::time_abi::reftime::ReferenceTimeBackend> {
        self.inner.reference_time.then_some(self as _)
    }

    fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend> {
        self.inner.cpu_profile.as_ref().map(|_| self as _)
    }

    fn supports_initial_page_acceptance(
        &self,
    ) -> Option<&dyn virt::AcceptInitialPages<Error = Error>> {
        self.inner.isolation.snp().is_some().then_some(self)
    }

    fn supports_reset(&self) -> Option<&dyn virt::ResetPartition<Error = Error>> {
        // TODO: Support resetting SNP launch state and rebuilding the protected
        // guest before advertising reset support.
        self.inner.isolation.snp().is_none().then_some(self)
    }

    fn doorbell_registration(
        self: &Arc<Self>,
        _minimum_vtl: Vtl,
    ) -> Option<Arc<dyn DoorbellRegistration>> {
        Some(self.clone())
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        self.inner.caps()
    }

    fn irqfd(&self) -> Option<Arc<dyn virt::irqfd::IrqFd>> {
        Some(Arc::new(crate::irqfd::MshvIrqFd::new(self.inner.clone())))
    }

    fn request_yield(&self, vp_index: VpIndex) {
        let vp = self.inner.vp(vp_index);
        if vp.needs_yield.request_yield() {
            let thread = vp.thread.read();
            if let Some(thread) = *thread {
                crate::run_vp::cancel(thread).expect("thread cancel signal failed");
            }
        }
    }
}

impl virt::X86Partition for MshvPartition {
    fn request_apic_interrupt(&self, _vtl: Vtl, request: ApicInterrupt) {
        self.inner.request_apic_interrupt(request)
    }

    fn as_signal_apic(&self, _vtl: Vtl) -> Arc<dyn vmcore::apic::SignalApicInterrupt> {
        self.inner.clone()
    }

    fn ioapic_routing(&self) -> Arc<dyn virt::irqcon::IoApicRouting> {
        self.inner.clone()
    }

    fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8) {
        self.inner.pulse_lint(vp_index, vtl, lint)
    }
}

impl MshvPartition {
    pub(super) fn reset_arch_state(&self, scrubbed: bool) -> Result<(), Error> {
        use virt::x86::vm::AccessVmState;

        let bsp_vp_info = &self.inner.vps[0].vp_info;
        if scrubbed {
            if cfg!(debug_assertions) {
                self.access_state(Vtl::Vtl0).check_reset_all(bsp_vp_info);
            }
        } else {
            self.access_state(Vtl::Vtl0)
                .reset_all(bsp_vp_info)
                .map_err(|e| ErrorInner::ResetState(Box::new(e)))?;
        }

        Ok(())
    }
}

impl Hv1 for MshvPartition {
    type Error = Error;
    type Device = ApicSoftwareDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        Some(ReferenceTimeSource::from(self.inner.clone() as Arc<_>))
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        Some(self)
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        if self.inner.nested_virt() {
            anyhow::bail!("synic ports are not supported with nested virtualization on MSHV");
        }
        Ok(self.synic_ports.clone())
    }
}

impl virt::DeviceBuilder for MshvPartition {
    fn build(&self, _vtl: Vtl, device_id: u64) -> Result<Self::Device, Self::Error> {
        Ok(self
            .inner
            .software_devices
            .new_device(self.inner.clone(), device_id)
            .map_err(ErrorInner::NewDevice)?)
    }
}

impl MshvPartitionInner {
    fn request_apic_interrupt(&self, request: ApicInterrupt) {
        let interrupt = request;
        let control = virt::irqcon::hv_interrupt_control(interrupt);
        let mshv_req = InterruptRequest {
            interrupt_type: control.interrupt_type().0,
            apic_id: interrupt.destination.into(),
            vector: interrupt.vector.into(),
            level_triggered: control.x86_level_triggered(),
            logical_destination_mode: control.x86_logical_destination_mode(),
            long_mode: false,
        };

        if let Err(err) = self.vmfd.request_virtual_interrupt(&mshv_req) {
            tracelimit::warn_ratelimited!(
                ?request,
                error = &err as &dyn std::error::Error,
                "failed to request msi"
            );
        }
    }
}

impl vmcore::apic::SignalApicInterrupt for MshvPartitionInner {
    fn signal_apic_interrupt(&self, request: ApicInterrupt) {
        self.request_apic_interrupt(request);
    }
}

impl virt::irqcon::IoApicRouting for MshvPartitionInner {
    fn set_irq_route(&self, irq: u8, request: Option<ApicInterrupt>) {
        self.irq_routes.set_irq_route(irq, request)
    }

    fn assert_irq(&self, irq: u8) {
        self.irq_routes
            .assert_irq(irq, |request| self.request_apic_interrupt(request))
    }
}

// ---------------------------------------------------------------------------
// Processor binding and run loop
// ---------------------------------------------------------------------------

impl MshvPartitionInner {
    /// Creates the hypervisor VP and records that it exists. Every VP is
    /// created here, so the time ABI's synchronized TSC set sees exactly the
    /// created VPs.
    ///
    /// A time ABI partition's per-VP topology leaves (`0xB`, `0x1F`, and
    /// AMD's `0x8000001E`) get this VP's own results here, with its APIC
    /// identity: the hypervisor does not provide it for these partitions,
    /// and accepts a per-VP result only once the VP exists.
    fn create_vp(&self, vp_index: VpIndex) -> Result<VcpuFd, Error> {
        if let Some(time_abi) = &self.time_abi {
            time_abi.check_vp_creation(vp_index)?;
        }
        let vcpufd = self
            .vmfd
            .create_vcpu(
                u8::try_from(vp_index.index()).expect("VP count validated at partition creation"),
            )
            .map_err(|e| ErrorInner::CreateVcpu(e.into()))?;
        if self.cpu_profile.is_some() {
            let apic_id = self.vp(vp_index).vp_info.apic_id;
            let reserved_vps_per_socket = self.config.processor_topology.reserved_vps_per_socket();
            for leaf in self
                .config
                .cpuid
                .leaves()
                .iter()
                .filter(|leaf| cpu_profile::is_per_vp_leaf(leaf.function))
            {
                register_cpuid_result_for(
                    &self.vmfd,
                    vp_index.index(),
                    &cpu_profile::with_vp_identity(leaf, apic_id, reserved_vps_per_socket),
                )?;
            }
        }
        self.vp(vp_index)
            .created
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(time_abi) = &self.time_abi {
            time_abi.check_vp_creation(vp_index)?;
        }
        Ok(vcpufd)
    }
}

impl virt::BindProcessor for MshvProcessorBinder {
    type Processor<'a>
        = MshvProcessor<'a>
    where
        Self: 'a;
    type Error = Error;

    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error> {
        let inner = &self.partition.vps[self.vpindex.index() as usize];
        let finalized = self.partition.finalized()?;

        let vcpufd = if self.vpindex.is_bsp() {
            &finalized.bsp_vcpufd
        } else {
            if self.vcpufd.is_none() {
                self.vcpufd = Some(self.partition.create_vp(self.vpindex)?);
            }
            self.vcpufd.as_ref().unwrap()
        };

        let reg_page_ptr = if self.partition.isolation.snp().is_some() {
            None
        } else {
            Some(
                vcpufd
                    .get_vp_reg_page()
                    .ok_or(ErrorInner::MissingRegisterPage)?
                    .0
                    .cast::<HvX64RegisterPage>(),
            )
        };

        let runner = MshvVpRunner {
            vcpufd,
            reg_page: reg_page_ptr,
            ghcb_page: if self.partition.isolation.snp().is_some() {
                if self.snp.is_none() {
                    self.snp = Some(SnpVpState::new(vcpufd)?);
                }
                self.snp.as_mut().map(SnpVpState::page_ptr)
            } else {
                None
            },
        };

        let this = MshvProcessor {
            partition: &self.partition,
            inner,
            vpindex: self.vpindex,
            runner,
            deliverability_notifications: HvDeliverabilityNotificationsRegister::new(),
        };

        if this.partition.isolation.snp().is_none() {
            this.finish_reset()?;
        }

        Ok(this)
    }
}

impl MshvProcessor<'_> {
    fn reset_apic(&self) -> Result<(), Error> {
        let caps = self.partition.caps();
        let apic_base = virt::vp::Apic::at_reset(caps, &self.inner.vp_info).apic_base;
        let regs = &[
            HvRegisterAssoc::from((
                HvX64RegisterName::InitialApicId,
                u64::from(self.inner.vp_info.apic_id),
            )),
            HvRegisterAssoc::from((HvX64RegisterName::ApicBase, apic_base)),
            HvRegisterAssoc::from((
                HvX64RegisterName::ApicId,
                u64::from(self.inner.vp_info.apic_id),
            )),
        ];
        let reg_count = if caps.x2apic { 2 } else { 3 };
        self.runner
            .vcpufd
            .set_hvdef_regs(&regs[..reg_count])
            .map_err(ErrorInner::Register)?;
        Ok(())
    }

    pub(super) fn finish_reset(&self) -> Result<(), Error> {
        // Like WHP, fix up architectural CS and TSC at creation and after scrub.
        let caps = self.partition.caps();
        let registers = virt::vp::Registers::at_reset(caps, &self.inner.vp_info);
        let tsc = virt::vp::Tsc::at_reset(caps, &self.inner.vp_info);
        self.runner
            .vcpufd
            .set_hvdef_regs(&[
                HvRegisterAssoc::from((
                    HvX64RegisterName::Cs,
                    hvdef::HvX64SegmentRegister::from(registers.cs),
                )),
                HvRegisterAssoc::from((HvX64RegisterName::Tsc, tsc.value)),
            ])
            .map_err(ErrorInner::Register)?;
        self.reset_apic()
    }

    async fn emulate(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
        interruption_pending: bool,
    ) -> Result<(), VpHaltReason> {
        let emu_mem = virt_support_x86emu::emulate::EmulatorMemoryAccess {
            gm: &self.partition.gm,
            kx_gm: &self.partition.gm,
            ux_gm: &self.partition.gm,
        };

        let mut support = MshvEmulationState {
            partition: self.partition,
            vcpufd: self.runner.vcpufd,
            reg_page: self.runner.reg_page(),
            vp_index: self.vpindex,
            message,
            interruption_pending,
        };
        virt_support_x86emu::emulate::emulate(&mut support, &emu_mem, devices).await
    }

    pub(crate) async fn handle_exit(
        &mut self,
        exit: &HvMessage,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        if self.partition.isolation.snp().is_some() {
            return self.handle_snp_exit(exit, dev).await;
        }

        match exit.header.typ {
            HvMessageType::HvMessageTypeInvalidVpRegisterValue => {
                return Err(handle_invalid_vp_register_exit(self.vpindex, exit, dev));
            }
            HvMessageType::HvMessageTypeUnrecoverableException => {
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
            HvMessageType::HvMessageTypeX64IoPortIntercept => {
                self.handle_io_port_intercept(exit, dev).await?;
            }
            HvMessageType::HvMessageTypeUnmappedGpa | HvMessageType::HvMessageTypeGpaIntercept => {
                self.handle_mmio_intercept(exit, dev).await?;
            }
            HvMessageType::HvMessageTypeSynicSintDeliverable => {
                tracing::trace!("SYNIC_SINT_DELIVERABLE");
                let info = exit.as_message::<hvdef::HvX64SynicSintDeliverableMessage>();
                self.handle_sint_deliverable(info.deliverable_sints);
            }
            HvMessageType::HvMessageTypeHypercallIntercept => {
                tracing::trace!("HYPERCALL_INTERCEPT");
                self.handle_hypercall_intercept(exit)?;
            }
            HvMessageType::HvMessageTypeX64ApicEoi => {
                let msg = exit.as_message::<hvdef::HvX64ApicEoiMessage>();
                dev.handle_eoi(msg.interrupt_vector);
            }
            HvMessageType::HvMessageTypeX64InterruptionDeliverable => {
                self.handle_interrupt_deliverable(exit, dev);
            }
            // Only a time ABI partition, for the MSRs that its CPU profile
            // pins, and for the identity MSRs in the raw-TSC mode, installs
            // MSR intercepts.
            HvMessageType::HvMessageTypeMsrIntercept => {
                let partition = self.partition;
                let msrs = partition.time_abi.as_ref().map(|time_abi| time_abi.msrs());
                if msrs.is_none() && !partition.reference_time {
                    panic!("Unhandled vcpu exit code {:?}", exit.header.typ);
                }
                let vendor = partition.cpu_profile.as_ref().map(|cpu_profile| cpu_profile.vendor());
                self.handle_time_abi_msr_intercept(msrs, vendor, exit);
            }
            exit_type => {
                panic!("Unhandled vcpu exit code {exit_type:?}");
            }
        }
        Ok(())
    }

    async fn handle_io_port_intercept(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64IoPortInterceptMessage>();
        let access_info = info.access_info;

        if access_info.string_op() || access_info.rep_prefix() {
            let interruption_pending = info.header.execution_state.interruption_pending();
            self.emulate(message, devices, interruption_pending).await?
        } else {
            let mut ret_rax = info.rax;
            virt_support_x86emu::emulate::emulate_io(
                self.vpindex,
                info.header.intercept_access_type == hvdef::HvInterceptAccessType::WRITE,
                info.port_number,
                &mut ret_rax,
                access_info.access_size(),
                devices,
            )
            .await;

            let insn_len = info.header.instruction_len() as u64;

            let rp = self.runner.reg_page();
            rp.gp_registers[x86emu::Gp::RAX as usize] = ret_rax;
            rp.rip = info.header.rip + insn_len;
            rp.dirty.set_general_purpose(true);
            rp.dirty.set_instruction_pointer(true);
        }

        Ok(())
    }

    async fn handle_mmio_intercept(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64MemoryInterceptMessage>();
        let interruption_pending = info.header.execution_state.interruption_pending();
        self.emulate(message, devices, interruption_pending).await
    }

    fn handle_hypercall_intercept(&mut self, message: &HvMessage) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64HypercallInterceptMessage>();
        let is_64bit =
            info.header.execution_state.cr0_pe() && info.header.execution_state.efer_lma();
        let mut handler = MshvHypercallHandler {
            partition: self.partition,
            reg_page: self.runner.reg_page(),
            caller_vp: self.vpindex,
            isolated: false,
            modified_gp: 0,
            modified_xmm: 0,
        };

        MshvHypercallHandler::DISPATCHER.dispatch(
            &self.partition.gm,
            X64RegisterIo::new(&mut handler, is_64bit, true),
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// x86 emulation support
// ---------------------------------------------------------------------------

struct MshvEmulationState<'a> {
    partition: &'a MshvPartitionInner,
    vcpufd: &'a VcpuFd,
    reg_page: &'a mut HvX64RegisterPage,
    vp_index: VpIndex,
    message: &'a HvMessage,
    interruption_pending: bool,
}

impl EmulatorSupport for MshvEmulationState<'_> {
    fn vp_index(&self) -> VpIndex {
        self.vp_index
    }

    fn vendor(&self) -> x86defs::cpuid::Vendor {
        self.partition.caps().vendor
    }

    fn gp(&mut self, reg: x86emu::Gp) -> u64 {
        self.reg_page.gp_registers[reg as usize]
    }

    fn set_gp(&mut self, reg: x86emu::Gp, v: u64) {
        self.reg_page.gp_registers[reg as usize] = v;
        self.reg_page.dirty.set_general_purpose(true);
    }

    fn rip(&mut self) -> u64 {
        self.reg_page.rip
    }

    fn set_rip(&mut self, v: u64) {
        self.reg_page.rip = v;
        self.reg_page.dirty.set_instruction_pointer(true);
    }

    fn segment(&mut self, reg: x86emu::Segment) -> SegmentRegister {
        virt::x86::SegmentRegister::from(self.reg_page.segment[reg as usize]).into()
    }

    fn efer(&mut self) -> u64 {
        self.reg_page.efer
    }

    fn cr0(&mut self) -> u64 {
        self.reg_page.cr0
    }

    fn cr4(&mut self) -> u64 {
        self.reg_page.cr4
    }

    fn rflags(&mut self) -> RFlags {
        RFlags::from(self.reg_page.rflags)
    }

    fn set_rflags(&mut self, v: RFlags) {
        self.reg_page.rflags = v.into();
        self.reg_page.dirty.set_flags(true);
    }

    fn xmm(&mut self, reg: usize) -> u128 {
        assert!(reg < 16);
        if reg < 6 {
            self.reg_page.xmm[reg]
        } else {
            let name = HvX64RegisterName(HvX64RegisterName::Xmm0.0 + reg as u32);
            let mut assoc = [HvRegisterAssoc::from((name, 0u128))];
            let _ = self.vcpufd.get_hvdef_regs(&mut assoc);
            assoc[0].value.as_u128()
        }
    }

    fn set_xmm(&mut self, reg: usize, value: u128) {
        assert!(reg < 16);
        if reg < 6 {
            self.reg_page.xmm[reg] = value;
            self.reg_page.dirty.set_xmm(true);
        } else {
            let name = HvX64RegisterName(HvX64RegisterName::Xmm0.0 + reg as u32);
            let assoc = [HvRegisterAssoc::from((name, value))];
            self.vcpufd.set_hvdef_regs(&assoc).unwrap();
        }
    }

    fn flush(&mut self) {}

    fn instruction_bytes(&self) -> &[u8] {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64MemoryInterceptMessage>();
                &info.instruction_bytes[..info.instruction_byte_count as usize]
            }
            HvMessageType::HvMessageTypeX64IoPortIntercept => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64IoPortInterceptMessage>();
                &info.instruction_bytes[..info.instruction_byte_count as usize]
            }
            _ => unreachable!(),
        }
    }

    fn physical_address(&self) -> Option<u64> {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64MemoryInterceptMessage>();
                Some(info.guest_physical_address)
            }
            _ => None,
        }
    }

    fn initial_gva_translation(
        &mut self,
    ) -> Option<virt_support_x86emu::emulate::InitialTranslation> {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {}
            _ => return None,
        }

        let message = self
            .message
            .as_message::<hvdef::HvX64MemoryInterceptMessage>();

        if !message.memory_access_info.gva_gpa_valid() {
            return None;
        }

        if let Ok(translate_mode) = TranslateMode::try_from(message.header.intercept_access_type) {
            Some(virt_support_x86emu::emulate::InitialTranslation {
                gva: message.guest_virtual_address,
                gpa: message.guest_physical_address,
                translate_mode,
            })
        } else {
            None
        }
    }

    fn interruption_pending(&self) -> bool {
        self.interruption_pending
    }

    fn check_vtl_access(
        &mut self,
        _gpa: u64,
        _mode: TranslateMode,
    ) -> Result<(), virt_support_x86emu::emulate::EmuCheckVtlAccessError> {
        Ok(())
    }

    fn translate_gva(
        &mut self,
        gva: u64,
        mode: TranslateMode,
    ) -> Result<EmuTranslateResult, EmuTranslateError> {
        if self.partition.nested_virt() {
            let mut flags =
                hvdef::hypercall::TranslateGvaControlFlagsX64::new().with_set_page_table_bits(true);
            match mode {
                TranslateMode::Read => flags.set_validate_read(true),
                TranslateMode::Write => {
                    flags.set_validate_read(true);
                    flags.set_validate_write(true);
                }
                TranslateMode::Execute => flags.set_validate_execute(true),
            }

            match self.vcpufd.translate_gva(gva, flags.into()) {
                Ok((gpa, result)) => {
                    // SAFETY: The kernel initialized the u64 view of this union.
                    let result =
                        hvdef::hypercall::TranslateGvaResult::from(unsafe { result.as_uint64 });
                    let code = hvdef::hypercall::TranslateGvaResultCode(result.result_code());
                    if code == hvdef::hypercall::TranslateGvaResultCode::SUCCESS {
                        Ok(EmuTranslateResult {
                            gpa,
                            overlay_page: Some(result.overlay_page()),
                        })
                    } else {
                        // TODO: Use HvCallTranslateVirtualAddressEx when Kernel supports it
                        Err(EmuTranslateError {
                            code,
                            event_info: None,
                        })
                    }
                }
                Err(err) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        gva,
                        "failed to translate nested guest virtual address"
                    );
                    Err(EmuTranslateError {
                        code: hvdef::hypercall::TranslateGvaResultCode::INTERCEPT,
                        event_info: None,
                    })
                }
            }
        } else {
            emulate_translate_gva(self, gva, mode)
        }
    }

    fn inject_pending_event(&mut self, event_info: hvdef::HvX64PendingEvent) {
        self.vcpufd
            .set_hvdef_regs(&[
                HvRegisterAssoc::from((
                    HvX64RegisterName::PendingEvent0,
                    u128::from(event_info.reg_0),
                )),
                HvRegisterAssoc::from((
                    HvX64RegisterName::PendingEvent1,
                    u128::from(event_info.reg_1),
                )),
            ])
            .unwrap();
    }

    fn is_gpa_mapped(&self, gpa: u64, _write: bool) -> bool {
        self.partition
            .mem_layout
            .ram()
            .iter()
            .any(|r| r.range.contains_addr(gpa))
    }

    fn lapic_base_address(&self) -> Option<u64> {
        None
    }

    fn lapic_read(&mut self, _address: u64, _data: &mut [u8]) {
        unreachable!()
    }

    fn lapic_write(&mut self, _address: u64, _data: &[u8]) {
        unreachable!()
    }
}

impl TranslateGvaSupport for MshvEmulationState<'_> {
    fn guest_memory(&self) -> &GuestMemory {
        &self.partition.gm
    }

    fn acquire_tlb_lock(&mut self) {}

    fn registers(&mut self) -> TranslationRegisters {
        TranslationRegisters {
            cr0: self.reg_page.cr0,
            cr4: self.reg_page.cr4,
            efer: self.reg_page.efer,
            cr3: self.reg_page.cr3,
            rflags: self.reg_page.rflags,
            ss: virt::x86::SegmentRegister::from(
                self.reg_page.segment[x86emu::Segment::SS as usize],
            )
            .into(),
            encryption_mode: virt_support_x86emu::translate::EncryptionMode::None,
        }
    }
}

// ---------------------------------------------------------------------------
// Hypercall handler
// ---------------------------------------------------------------------------

impl hv1_hypercall::X64RegisterState for MshvHypercallHandler<'_> {
    fn rip(&mut self) -> u64 {
        self.reg_page.rip
    }

    fn set_rip(&mut self, rip: u64) {
        self.reg_page.rip = rip;
        self.reg_page.dirty.set_instruction_pointer(true);
    }

    fn gp(&mut self, n: hv1_hypercall::X64HypercallRegister) -> u64 {
        self.reg_page.gp_registers[n as usize]
    }

    fn set_gp(&mut self, n: hv1_hypercall::X64HypercallRegister, value: u64) {
        let index = n as usize;
        self.reg_page.gp_registers[index] = value;
        if self.isolated {
            self.modified_gp |= 1 << index;
        } else {
            self.reg_page.dirty.set_general_purpose(true);
        }
    }

    fn xmm(&mut self, n: usize) -> u128 {
        self.reg_page.xmm[n]
    }

    fn set_xmm(&mut self, n: usize, value: u128) {
        self.reg_page.xmm[n] = value;
        if self.isolated {
            self.modified_xmm |= 1 << n;
        } else {
            self.reg_page.dirty.set_xmm(true);
        }
    }
}

pub(crate) struct MshvHypercallHandler<'a> {
    pub(crate) partition: &'a MshvPartitionInner,
    pub(crate) reg_page: &'a mut HvX64RegisterPage,
    pub(crate) caller_vp: VpIndex,
    isolated: bool,
    modified_gp: u16,
    modified_xmm: u8,
}

impl MshvHypercallHandler<'_> {
    const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [
            hv1_hypercall::HvPostMessage,
            hv1_hypercall::HvSignalEvent,
            hv1_hypercall::HvRetargetDeviceInterrupt,
            hv1_hypercall::HvGetVpIndexFromApicId,
            hv1_hypercall::HvX64StartVirtualProcessor,
        ],
    );
}

impl hv1_hypercall::GetVpIndexFromApicId for MshvHypercallHandler<'_> {
    fn get_vp_index_from_apic_id(
        &mut self,
        partition_id: u64,
        target_vtl: Vtl,
        apic_ids: &[u32],
        vp_indices: &mut [u32],
    ) -> hv1_hypercall::HvRepResult {
        get_vp_indices_from_apic_ids(partition_id, target_vtl, apic_ids, vp_indices, |apic_id| {
            self.partition
                .vps
                .iter()
                .find(|vp| vp.vp_info.apic_id == apic_id)
                .map(|vp| vp.vp_info.base.vp_index)
        })
    }
}

fn get_vp_indices_from_apic_ids(
    partition_id: u64,
    target_vtl: Vtl,
    apic_ids: &[u32],
    vp_indices: &mut [u32],
    mut lookup: impl FnMut(u32) -> Option<VpIndex>,
) -> hv1_hypercall::HvRepResult {
    if partition_id != hvdef::HV_PARTITION_ID_SELF {
        return Err((hvdef::HvError::InvalidPartitionId, 0));
    }
    if target_vtl != Vtl::Vtl0 {
        return Err((hvdef::HvError::InvalidParameter, 0));
    }

    for (i, (&apic_id, vp_index)) in apic_ids.iter().zip(vp_indices).enumerate() {
        *vp_index = lookup(apic_id)
            .ok_or((hvdef::HvError::InvalidParameter, i))?
            .index();
    }
    Ok(())
}

impl hv1_hypercall::StartVirtualProcessor<hvdef::hypercall::InitialVpContextX64>
    for MshvHypercallHandler<'_>
{
    fn start_virtual_processor(
        &mut self,
        partition_id: u64,
        target_vp: u32,
        target_vtl: Vtl,
        vp_context: &hvdef::hypercall::InitialVpContextX64,
    ) -> hvdef::HvResult<()> {
        if self.partition.isolation.snp().is_none() || partition_id != hvdef::HV_PARTITION_ID_SELF {
            return Err(hvdef::HvError::InvalidPartitionId);
        }
        if target_vtl != Vtl::Vtl0 {
            return Err(hvdef::HvError::InvalidParameter);
        }

        let target_vp = VpIndex::new(target_vp);
        if target_vp.is_bsp()
            || target_vp == self.caller_vp
            || target_vp.index() as usize >= self.partition.vps.len()
        {
            return Err(hvdef::HvError::InvalidVpIndex);
        }

        let vmsa_gpa = snp_start_vp_vmsa_gpa(vp_context).ok_or(hvdef::HvError::InvalidParameter)?;
        let vmsa_end = vmsa_gpa
            .checked_add(hvdef::HV_PAGE_SIZE)
            .ok_or(hvdef::HvError::InvalidParameter)?;
        if !self
            .partition
            .mem_layout
            .ram()
            .iter()
            .any(|range| range.range.contains(&MemoryRange::new(vmsa_gpa..vmsa_end)))
        {
            return Err(hvdef::HvError::InvalidParameter);
        }

        let request = mshv_bindings::mshv_sev_snp_ap_create {
            vp_id: u64::from(target_vp.index()),
            vmsa_gpa,
        };
        self.partition
            .vmfd
            .sev_snp_ap_create(&request)
            .map_err(|err| {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    target_vp = target_vp.index(),
                    vmsa_gpa,
                    "failed to handle SNP StartVirtualProcessor"
                );
                hvdef::HvError::InvalidVpState
            })
    }
}

impl hv1_hypercall::RetargetDeviceInterrupt for MshvHypercallHandler<'_> {
    fn retarget_interrupt(
        &mut self,
        device_id: u64,
        address: u64,
        data: u32,
        params: hv1_hypercall::HvInterruptParameters<'_>,
    ) -> hvdef::HvResult<()> {
        let target_processors = Vec::from_iter(params.target_processors);
        let vpci_params = vmcore::vpci_msi::VpciInterruptParameters {
            vector: params.vector,
            multicast: params.multicast,
            target_processors: &target_processors,
        };

        self.partition
            .software_devices
            .retarget_interrupt(device_id, address, data, &vpci_params)
    }
}

// ---------------------------------------------------------------------------
// CPU feature lists
// ---------------------------------------------------------------------------

/// Processor features (bank 0) that we support exposing to guests.
fn supported_processor_features() -> hvdef::HvX64PartitionProcessorFeatures {
    hvdef::HvX64PartitionProcessorFeatures::new()
        .with_sse3_support(true)
        .with_lahf_sahf_support(true)
        .with_ssse3_support(true)
        .with_sse4_1_support(true)
        .with_sse4_2_support(true)
        .with_sse4a_support(true)
        .with_xop_support(true)
        .with_pop_cnt_support(true)
        .with_cmpxchg16b_support(true)
        .with_altmovcr8_support(true)
        .with_lzcnt_support(true)
        .with_mis_align_sse_support(true)
        .with_mmx_ext_support(true)
        .with_amd3d_now_support(true)
        .with_extended_amd3d_now_support(true)
        .with_page_1gb_support(true)
        .with_aes_support(true)
        .with_pclmulqdq_support(true)
        .with_pcid_support(true)
        .with_fma4_support(true)
        .with_f16c_support(true)
        .with_rd_rand_support(true)
        .with_rd_wr_fs_gs_support(true)
        .with_smep_support(true)
        .with_enhanced_fast_string_support(true)
        .with_bmi1_support(true)
        .with_bmi2_support(true)
        .with_movbe_support(true)
        .with_npiep1_support(true)
        .with_dep_x87_fpu_save_support(true)
        .with_rd_seed_support(true)
        .with_adx_support(true)
        .with_intel_prefetch_support(true)
        .with_smap_support(true)
        .with_hle_support(true)
        .with_rtm_support(true)
        .with_rdtscp_support(true)
        .with_clflushopt_support(true)
        .with_clwb_support(true)
        .with_sha_support(true)
        .with_x87_pointers_saved_support(true)
        .with_invpcid_support(true)
        .with_ibrs_support(true)
        .with_stibp_support(true)
        .with_ibpb_support(true)
        .with_unrestricted_guest_support(true)
        .with_mdd_support(true)
        .with_fast_short_rep_mov_support(true)
        .with_rdcl_no_support(true)
        .with_ibrs_all_support(true)
        .with_ssb_no_support(true)
        .with_rsb_a_no_support(true)
        .with_rd_pid_support(true)
        .with_umip_support(true)
        .with_mbs_no_support(true)
        .with_mb_clear_support(true)
        .with_taa_no_support(true)
        .with_tsx_ctrl_support(true)
}

/// Processor features (bank 1) that we support exposing to guests.
fn supported_processor_features1() -> hvdef::HvX64PartitionProcessorFeatures1 {
    hvdef::HvX64PartitionProcessorFeatures1::new()
        .with_a_count_m_count_support(true)
        .with_tsc_invariant_support(true)
        .with_cl_zero_support(true)
        .with_rdpru_support(true)
        .with_la57_support(true)
        .with_mbec_support(true)
        .with_nested_virt_support(true)
        .with_psfd_support(true)
        .with_cet_ss_support(true)
        .with_cet_ibt_support(true)
        .with_vmx_exception_inject_support(true)
        .with_umwait_tpause_support(true)
        .with_movdiri_support(true)
        .with_movdir64b_support(true)
        .with_cldemote_support(true)
        .with_serialize_support(true)
        .with_tsc_deadline_tmr_support(true)
        .with_tsc_adjust_support(true)
        .with_fz_l_rep_movsb(true)
        .with_fs_rep_stosb(true)
        .with_fs_rep_cmpsb(true)
        .with_tsx_ld_trk_support(true)
        .with_vmx_ins_outs_exit_info_support(true)
        .with_sbdr_ssdp_no_support(true)
        .with_fbsdp_no_support(true)
        .with_psdp_no_support(true)
        .with_fb_clear_support(true)
        .with_btc_no_support(true)
        .with_ibpb_rsb_flush_support(true)
        .with_stibp_always_on_support(true)
        .with_perf_global_ctrl_support(true)
        .with_npt_execute_only_support(true)
        .with_npt_ad_flags_support(true)
        .with_npt_1gb_page_support(true)
        .with_cmpccxadd_support(true)
        .with_prefetch_i_support(true)
        .with_sha512_support(true)
        .with_rfds_no_support(true)
        .with_rfds_clear_support(true)
        .with_sm3_support(true)
        .with_sm4_support(true)
}

/// XSAVE features that we support exposing to guests.
fn supported_xsave_features() -> hvdef::HvX64PartitionProcessorXsaveFeatures {
    hvdef::HvX64PartitionProcessorXsaveFeatures::new()
        .with_xsave_support(true)
        .with_xsaveopt_support(true)
        .with_avx_support(true)
        .with_avx2_support(true)
        .with_fma_support(true)
        .with_mpx_support(true)
        .with_avx512_support(true)
        .with_avx512_dq_support(true)
        .with_avx512_cd_support(true)
        .with_avx512_bw_support(true)
        .with_avx512_vl_support(true)
        .with_xsave_comp_support(true)
        .with_xsave_supervisor_support(true)
        .with_xcr1_support(true)
        .with_avx512_bitalg_support(true)
        .with_avx512_ifma_support(true)
        .with_avx512_vbmi_support(true)
        .with_avx512_vbmi2_support(true)
        .with_avx512_vnni_support(true)
        .with_gfni_support(true)
        .with_vaes_support(true)
        .with_avx512_vpopcntdq_support(true)
        .with_vpclmulqdq_support(true)
        .with_avx512_bf16_support(true)
        .with_avx512_vp2_intersect_support(true)
        .with_avx512_fp16_support(true)
        .with_xfd_support(true)
        .with_amx_tile_support(true)
        .with_amx_bf16_support(true)
        .with_amx_int8_support(true)
        .with_avx_vnni_support(true)
        .with_avx_ifma_support(true)
        .with_avx_ne_convert_support(true)
        .with_avx_vnni_int8_support(true)
        .with_avx_vnni_int16_support(true)
        .with_avx10_1_256_support(true)
        .with_avx10_1_512_support(true)
        .with_amx_fp16_support(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn device_memory_support_depends_on_isolation() {
        let snp = MshvIsolationState::Snp(SnpPartitionState::new(false));
        assert!(!snp.supports_device_memory());
        assert!(MshvIsolationState::None.supports_device_memory());
    }

    #[test]
    fn non_lockable_mode_rejects_either_locking_capability() {
        struct Backing {
            memory: guestmem::AlignedHeapMemory,
            kernel_lockable: bool,
            user_lockable: bool,
        }

        // SAFETY: the owned allocation keeps the mapping alive and stable.
        unsafe impl guestmem::GuestMemoryAccess for Backing {
            fn mapping(&self) -> Option<std::ptr::NonNull<u8>> {
                self.memory.mapping()
            }

            fn max_address(&self) -> u64 {
                self.memory.max_address()
            }

            fn supports_kernel_lock(&self) -> bool {
                self.kernel_lockable
            }

            fn supports_user_lock(&self) -> bool {
                self.user_lockable
            }
        }

        for kernel_lockable in [false, true] {
            for user_lockable in [false, true] {
                let memory = GuestMemory::new(
                    "capabilities",
                    Backing {
                        memory: guestmem::AlignedHeapMemory::new(hvdef::HV_PAGE_SIZE as usize),
                        kernel_lockable,
                        user_lockable,
                    },
                );
                let result = validate_guest_memory_locking(false, &memory);
                if kernel_lockable || user_lockable {
                    assert!(matches!(
                        result.unwrap_err().0,
                        ErrorInner::InvalidConfiguration(_)
                    ));
                } else {
                    result.unwrap();
                }
                validate_guest_memory_locking(true, &memory).unwrap();
            }
        }
    }

    #[test]
    fn can_disable_snp_cpuid_offloads() {
        let enabled = snp_vmgexit_offloads(false);
        let disabled = snp_vmgexit_offloads(true);
        assert!(SnpPartitionState::new(false).cpuid_offloads_enabled);
        assert!(!SnpPartitionState::new(true).cpuid_offloads_enabled);

        // SAFETY: These generated C unions contain the bitfield member used by
        // get_default_vmgexit_offload_features() and snp_vmgexit_offloads().
        unsafe {
            assert_eq!(enabled.__bindgen_anon_1.nae_cpuid(), 1);
            assert_eq!(enabled.__bindgen_anon_1.msr_cpuid(), 1);
            assert_eq!(disabled.__bindgen_anon_1.nae_cpuid(), 0);
            assert_eq!(disabled.__bindgen_anon_1.msr_cpuid(), 0);
            assert_eq!(
                disabled.__bindgen_anon_1.nae_rdmsr(),
                enabled.__bindgen_anon_1.nae_rdmsr()
            );
        }
    }

    #[test]
    fn disabling_snp_cpuid_offloads_requires_snp_isolation() {
        validate_snp_cpuid_offload_config(virt::IsolationType::Snp, true).unwrap();
        validate_snp_cpuid_offload_config(virt::IsolationType::None, false).unwrap();
        assert_eq!(
            validate_snp_cpuid_offload_config(virt::IsolationType::None, true)
                .unwrap_err()
                .to_string(),
            "invalid MSHV configuration: snp_disable_cpuid_offload requires SNP isolation"
        );
    }

    #[test]
    fn nested_virtualization_requires_hv_config() {
        validate_nested_virt_config(false, None).unwrap();
        validate_nested_virt_config(
            true,
            Some(&virt::HvConfig {
                allow_device_assignment: false,
                vtl2: None,
            }),
        )
        .unwrap();
        assert_eq!(
            validate_nested_virt_config(true, None)
                .unwrap_err()
                .to_string(),
            "invalid MSHV configuration: nested_virt requires hv_config"
        );
    }

    #[test]
    fn snp_does_not_report_reference_tsc_page_support() {
        assert!(!hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::Snp,
            true
        ));
        assert!(hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::None,
            true
        ));
        assert!(!hv1_reference_tsc_page_supported(
            false,
            virt::IsolationType::None,
            true
        ));
        assert!(!hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::None,
            false
        ));
    }

    #[test]
    fn apic_id_lookup_uses_vp_indices_and_reports_partial_completion() {
        let lookup = |apic_id| match apic_id {
            8 => Some(VpIndex::new(0)),
            12 => Some(VpIndex::new(1)),
            _ => None,
        };
        let mut output = [u32::MAX; 3];
        get_vp_indices_from_apic_ids(
            hvdef::HV_PARTITION_ID_SELF,
            Vtl::Vtl0,
            &[12, 8, 12],
            &mut output,
            lookup,
        )
        .unwrap();
        assert_eq!(output, [1, 0, 1]);

        output.fill(u32::MAX);
        assert_eq!(
            get_vp_indices_from_apic_ids(
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl0,
                &[8, 9, 12],
                &mut output,
                lookup,
            ),
            Err((hvdef::HvError::InvalidParameter, 1)),
        );
        assert_eq!(output, [0, u32::MAX, u32::MAX]);
    }

    #[test]
    fn apic_id_lookup_rejects_other_partitions_and_vtls() {
        for (partition_id, vtl, error) in [
            (0, Vtl::Vtl0, hvdef::HvError::InvalidPartitionId),
            (
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl1,
                hvdef::HvError::InvalidParameter,
            ),
            (
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl2,
                hvdef::HvError::InvalidParameter,
            ),
        ] {
            let mut output = [u32::MAX];
            assert_eq!(
                get_vp_indices_from_apic_ids(partition_id, vtl, &[0], &mut output, |_| {
                    panic!("invalid target must not perform a lookup")
                }),
                Err((error, 0)),
            );
            assert_eq!(output, [u32::MAX]);
        }
    }

    #[test]
    fn snp_partition_creation_uses_isolation_flags() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                restricted_injection: true,
            }),
            Default::default(),
        )
        .unwrap();
        let pt_isolation = args.pt_isolation;
        let pt_num_cpu_fbanks = args.pt_num_cpu_fbanks;
        let pt_cpu_fbanks = args.pt_cpu_fbanks;
        let pt_disabled_xsave = args.pt_disabled_xsave;

        assert_eq!(pt_isolation, mshv_bindings::MSHV_PT_ISOLATION_SNP as u64);
        assert_ne!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_LAPIC, 0);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES,
            0
        );
        assert_ne!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_X2APIC, 0);
        assert_eq!(args.pt_flags & (3 << MSHV_PT_SNP_INJECTION_POLICY_SHIFT), 0);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
            0
        );
        assert_eq!(
            pt_num_cpu_fbanks,
            mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16
        );
        assert_eq!(
            pt_cpu_fbanks,
            [
                !u64::from(supported_processor_features()),
                !u64::from(supported_processor_features1()),
            ]
        );
        assert_eq!(pt_disabled_xsave, !u64::from(supported_xsave_features()));
    }

    #[test]
    fn ordinary_partition_creation_keeps_feature_banks() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::None,
            PartitionCreateOptions {
                smt: true,
                ..Default::default()
            },
        )
        .unwrap();
        let pt_isolation = args.pt_isolation;
        let pt_num_cpu_fbanks = args.pt_num_cpu_fbanks;

        assert_eq!(pt_isolation, mshv_bindings::MSHV_PT_ISOLATION_NONE as u64);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
            0
        );
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_SMT_ENABLED_GUEST,
            0
        );
        assert_eq!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_X2APIC, 0);
        assert_eq!(args.pt_flags & (3 << MSHV_PT_SNP_INJECTION_POLICY_SHIFT), 0);
        assert_eq!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION,
            0
        );
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES,
            0
        );
        assert_eq!(
            pt_num_cpu_fbanks,
            mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16
        );
    }

    #[test]
    fn nested_partition_creation_sets_nested_virtualization_flag() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::None,
            PartitionCreateOptions {
                nested: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION,
            0
        );
    }
}
