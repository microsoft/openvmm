// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test requirements framework for runtime test filtering.

use petri_artifacts_common::capabilities;
use std::collections::BTreeSet;

/// Execution environments where tests can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionEnvironment {
    /// Bare metal execution (not nested virtualization).
    Baremetal,
    /// Nested virtualization environment.
    Nested,
}

/// CPU vendors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    /// AMD processors.
    Amd,
    /// Intel processors.
    Intel,
    /// ARM processors.
    Arm,
}

impl Vendor {
    /// Detect the vendor of the host CPU the test is running on.
    pub fn host() -> Self {
        cfg_select! {
            // xtask-fmt allow-target-arch cpu-intrinsic
            target_arch = "x86_64" => {
                let result = safe_intrinsics::cpuid(
                    x86defs::cpuid::CpuidFunction::VendorAndMaxFunction.0,
                    0,
                );
                let vendor =
                    x86defs::cpuid::Vendor::from_ebx_ecx_edx(result.ebx, result.ecx, result.edx);
                if vendor.is_amd_compatible() {
                    Vendor::Amd
                } else {
                    assert!(vendor.is_intel_compatible());
                    Vendor::Intel
                }
            }
            _ => Vendor::Arm,
        }
    }
}

/// Types of isolation supported.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum IsolationType {
    /// Virtualization-based Security (VBS)
    Vbs,
    /// Secure Nested Paging (SNP)
    Snp,
    /// Trusted Domain Extensions (TDX)
    Tdx,
}

/// VMM implementation types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VmmType {
    /// OpenVMM.
    OpenVmm,
    /// Microsoft Hyper-V.
    HyperV,
    /// QEMU.
    Qemu,
}

/// Hypervisor backends that OpenVMM can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenVmmHypervisor {
    /// Linux Microsoft Hypervisor backend.
    Mshv,
    /// Linux KVM backend.
    Kvm,
    /// Windows Hypervisor Platform backend.
    Whp,
    /// macOS Hypervisor Framework backend.
    Hvf,
}

/// Information about the VM host. On Windows, petri reads it with the
/// `Get-VMHost` PowerShell cmdlet. On Linux, petri probes MSHV for SNP support.
#[derive(Debug, Clone, Default)]
pub struct VmHostInfo {
    /// VBS support status
    pub vbs_supported: BTreeSet<VmmType>,
    /// SNP support status
    pub snp_status: BTreeSet<VmmType>,
    /// TDX support status
    pub tdx_status: BTreeSet<VmmType>,
}

/// Platform-specific host context extending the base HostContext
#[derive(Debug, Clone)]
pub struct HostContext {
    /// VM host information
    pub vm_host_info: VmHostInfo,
    /// CPU vendor
    pub vendor: Vendor,
    /// Execution environment
    pub execution_environment: ExecutionEnvironment,
    /// Hypervisor backend that OpenVMM will select on this host.
    pub openvmm_hypervisor: Option<OpenVmmHypervisor>,
    /// Whether the selected OpenVMM backend supports nested partition reset.
    pub nested_reset_supported: bool,
}

impl HostContext {
    /// Create a new host context by querying host information
    pub async fn new() -> Self {
        let is_nested = cfg_select! {
            // xtask-fmt allow-target-arch cpu-intrinsic
            target_arch = "x86_64" => {{
                let result = safe_intrinsics::cpuid(
                    hvdef::HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
                    0,
                );
                hvdef::HvEnlightenmentInformation::from(
                    result.eax as u128
                        | (result.ebx as u128) << 32
                        | (result.ecx as u128) << 64
                        | (result.edx as u128) << 96,
                )
                .nested()
            }}
            _ => false,
        };

        let vendor = Vendor::host();

        let openvmm_hypervisor = cfg_select! {
            target_os = "linux" => {
                if fs_err::File::open("/dev/mshv").is_ok() {
                    Some(OpenVmmHypervisor::Mshv)
                } else if fs_err::File::options()
                    .read(true)
                    .write(true)
                    .open("/dev/kvm")
                    .is_ok()
                {
                    Some(OpenVmmHypervisor::Kvm)
                } else {
                    None
                }
            }
            windows => Some(OpenVmmHypervisor::Whp),
            target_os = "macos" => Some(OpenVmmHypervisor::Hvf),
            _ => None,
        };

        let nested_reset_supported = match openvmm_hypervisor {
            Some(OpenVmmHypervisor::Kvm) => openvmm_hypervisors::kvm_nested_state_available(),
            Some(OpenVmmHypervisor::Mshv) => openvmm_hypervisors::mshv_partition_scrub_available(),
            Some(OpenVmmHypervisor::Whp) => openvmm_hypervisors::whp_nested_reset_available(),
            _ => false,
        };

        let mut vm_host_info = VmHostInfo::default();

        #[cfg(windows)]
        {
            if let Ok(info) = crate::vm::hyperv::powershell::run_get_vm_host().await {
                if info
                    .guest_isolation_types
                    .contains(&crate::vm::hyperv::powershell::HyperVGuestStateIsolationType::Vbs)
                {
                    vm_host_info.vbs_supported.insert(VmmType::HyperV);
                }
                if info.snp_status {
                    vm_host_info.snp_status.insert(VmmType::HyperV);
                }
                if info.tdx_status {
                    vm_host_info.tdx_status.insert(VmmType::HyperV);
                }
            }

            // OpenVMM always supports VBS on WHP
            vm_host_info.vbs_supported.insert(VmmType::OpenVmm);
        }

        #[cfg(unix)]
        {
            // MSHV has no SNP capability query, so probe by creating a
            // temporary SNP partition. Only AMD hosts can support SNP.
            if vendor == Vendor::Amd && openvmm_hypervisor == Some(OpenVmmHypervisor::Mshv) {
                if openvmm_hypervisors::mshv_snp_available() {
                    vm_host_info.snp_status.insert(VmmType::OpenVmm);
                }
            }
        }

        Self {
            vm_host_info,
            vendor,
            execution_environment: if is_nested {
                ExecutionEnvironment::Nested
            } else {
                ExecutionEnvironment::Baremetal
            },
            openvmm_hypervisor,
            nested_reset_supported,
        }
    }
}

/// A single requirement for a test to run.
pub enum TestRequirement {
    /// Execution environment requirement.
    ExecutionEnvironment(ExecutionEnvironment),
    /// Vendor requirement.
    Vendor(Vendor),
    /// Hypervisor backend that OpenVMM must select on the host.
    OpenVmmHypervisor(OpenVmmHypervisor),
    /// A host capability probe evaluated only during runtime host filtering.
    ///
    /// Combine this with a backend requirement using [`Self::and`] to avoid
    /// probing backends that are not available on the host.
    ///
    /// The probe runs synchronously before test execution, including when
    /// listing tests for nextest. Artifact enumeration does not evaluate it.
    /// Callers should cache expensive probes and report probe errors from the
    /// test body rather than treating errors as unsupported capabilities.
    HostCapability(fn() -> bool),
    /// Isolation requirement.
    Isolation {
        /// The isolation type required.
        isolation: IsolationType,
        /// The VMM that must support the required isolation type.
        vmm: VmmType,
    },
    /// Requires a named capability advertised by the execution environment or
    /// detected by petri.
    ///
    /// Capabilities are how a test says "I need a specific resource to be
    /// provisioned for me" without naming who provides it or how. The
    /// execution environment can advertise capabilities via the
    /// comma-separated `PETRI_CAPABILITIES` environment variable, and petri can
    /// add capabilities that it detects itself. A test requiring a capability
    /// that is not available is skipped, so such tests automatically
    /// self-exclude on any host that cannot satisfy them.
    RequiresCapability {
        /// Capability name.
        name: &'static str,
        /// VMM used by the test, which may affect capability availability.
        vmm: VmmType,
    },
    /// Logical AND of two requirements.
    And(Box<TestRequirement>, Box<TestRequirement>),
    /// Logical OR of two requirements.
    Or(Box<TestRequirement>, Box<TestRequirement>),
    /// Logical NOT of a requirement.
    Not(Box<TestRequirement>),
    /// Requirement satisfied by any host context.
    Any,
}

impl TestRequirement {
    /// Require an AMD Milan or Genoa host.
    pub fn amd_milan_or_genoa() -> Self {
        Self::Vendor(Vendor::Amd).and(Self::HostCapability(|| {
            cfg_select! {
                // xtask-fmt allow-target-arch cpu-intrinsic
                target_arch = "x86_64" => {
                    let version = safe_intrinsics::cpuid(
                        x86defs::cpuid::CpuidFunction::VersionAndFeatures.0, 0,
                    );
                    is_milan_or_genoa(version.eax)
                }
                _ => false,
            }
        }))
    }

    /// Combine this requirement with another requirement using logical AND.
    pub fn and(self, other: TestRequirement) -> TestRequirement {
        TestRequirement::And(Box::new(self), Box::new(other))
    }

    /// Combine this requirement with another requirement using logical OR.
    pub fn or(self, other: TestRequirement) -> TestRequirement {
        TestRequirement::Or(Box::new(self), Box::new(other))
    }

    /// Negate this requirement.
    #[expect(clippy::should_implement_trait)]
    pub fn not(self) -> TestRequirement {
        TestRequirement::Not(Box::new(self))
    }

    /// Evaluate if this requirement is satisfied with the given host context
    pub fn is_satisfied(&self, context: &HostContext) -> bool {
        match self {
            TestRequirement::ExecutionEnvironment(env) => context.execution_environment == *env,
            TestRequirement::Vendor(vendor) => context.vendor == *vendor,
            TestRequirement::OpenVmmHypervisor(hypervisor) => {
                context.openvmm_hypervisor == Some(*hypervisor)
            }
            TestRequirement::HostCapability(probe) => probe(),
            TestRequirement::Isolation { isolation, vmm } => match *isolation {
                IsolationType::Vbs => context.vm_host_info.vbs_supported.contains(vmm),
                IsolationType::Snp => context.vm_host_info.snp_status.contains(vmm),
                IsolationType::Tdx => context.vm_host_info.tdx_status.contains(vmm),
            },
            TestRequirement::RequiresCapability { name, vmm } => {
                available_capabilities(context, *vmm).contains(name)
            }
            TestRequirement::And(req1, req2) => {
                req1.is_satisfied(context) && req2.is_satisfied(context)
            }
            TestRequirement::Or(req1, req2) => {
                req1.is_satisfied(context) || req2.is_satisfied(context)
            }
            TestRequirement::Not(req) => !req.is_satisfied(context),
            TestRequirement::Any => true,
        }
    }
}

// xtask-fmt allow-target-arch cpu-intrinsic
#[cfg(target_arch = "x86_64")]
fn is_milan_or_genoa(signature: u32) -> bool {
    use x86defs::snp::SNP_CPUID_FAMILY_MILAN_GENOA;
    use x86defs::snp::SNP_CPUID_MODELS_MILAN_GENOA;

    let version = x86defs::cpuid::VersionAndFeaturesEax::from(signature);
    version.processor_family() == 0xf
        && 0xf + u32::from(version.extended_family()) == u32::from(SNP_CPUID_FAMILY_MILAN_GENOA)
        && SNP_CPUID_MODELS_MILAN_GENOA
            .contains(&((version.extended_model() << 4 | version.processor_model()) as u8))
}

/// Returns the canonical runtime name for a known capability.
pub fn known_capability(name: &str) -> Option<&'static str> {
    capabilities::known(name)
}

/// Returns whether `name` is a known capability.
pub fn is_known_capability(name: &str) -> bool {
    known_capability(name).is_some()
}

fn available_capabilities(context: &HostContext, vmm: VmmType) -> BTreeSet<&'static str> {
    let mut capabilities = BTreeSet::new();

    // Software VPCI devices are supported by Hyper-V and by the OpenVMM
    // backends that implement virtual device creation.
    if matches!(
        (vmm, context.openvmm_hypervisor),
        (VmmType::HyperV, _)
            | (
                VmmType::OpenVmm,
                Some(OpenVmmHypervisor::Whp | OpenVmmHypervisor::Mshv)
            )
    ) {
        capabilities.insert(capabilities::VPCI);
    }

    // virt_mshv cannot currently reset partitions running Windows.
    // This is due to two issues:
    // * A hypervisor issue that prevents locked hv#1 MSRs from being set by the host VMM.
    // * Missing support for the HvScrubPartition hypercall.
    // Once either of these are fixed, we can remove this check and feature.
    if !matches!(
        (vmm, context.openvmm_hypervisor),
        (VmmType::OpenVmm, Some(OpenVmmHypervisor::Mshv))
    ) {
        capabilities.insert(capabilities::WINDOWS_PARTITION_RESET);
    }

    // Nested virtualization is supported by the x86 OpenVMM backends and QEMU.
    if matches!(
        (vmm, context.openvmm_hypervisor),
        (
            VmmType::OpenVmm,
            Some(OpenVmmHypervisor::Kvm | OpenVmmHypervisor::Whp | OpenVmmHypervisor::Mshv)
        ) | (VmmType::Qemu, _)
    ) {
        capabilities.insert(capabilities::NESTED_VIRT);
    }

    // virt_mshv does not support another level of nested virtualization, so
    // an mshv root partition can only be booted on the other x86 backends.
    if matches!(
        (vmm, context.openvmm_hypervisor),
        (
            VmmType::OpenVmm,
            Some(OpenVmmHypervisor::Kvm | OpenVmmHypervisor::Whp)
        )
    ) {
        capabilities.insert(capabilities::NESTED_MSHV);
    }

    if vmm == VmmType::OpenVmm && context.nested_reset_supported {
        capabilities.insert(capabilities::NESTED_RESET);
    }

    match std::env::var("PETRI_CAPABILITIES") {
        Ok(env_capabilities) => {
            for capability in env_capabilities.split(',').map(str::trim) {
                if capability.is_empty() {
                    continue;
                }
                let capability = known_capability(capability)
                    .unwrap_or_else(|| panic!("unknown PETRI_CAPABILITIES entry: {capability}"));
                capabilities.insert(capability);
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("PETRI_CAPABILITIES is not valid UTF-8")
        }
    }

    capabilities
}

/// Container for test requirements that can be evaluated
pub struct TestCaseRequirements {
    requirements: TestRequirement,
}

impl TestCaseRequirements {
    /// Create a new TestCaseRequirements from a TestRequirement
    pub fn new(requirements: TestRequirement) -> Self {
        Self { requirements }
    }
}

/// Evaluates if a test case can be run in the current execution environment with context.
pub fn can_run_test_with_context(
    config: Option<&TestCaseRequirements>,
    context: &HostContext,
) -> bool {
    if let Some(config) = config {
        config.requirements.is_satisfied(context)
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // xtask-fmt allow-target-arch cpu-intrinsic
    #[cfg(target_arch = "x86_64")]
    #[test_with_tracing::test]
    fn milan_or_genoa_host_models() {
        assert!(is_milan_or_genoa(0x00a0_0f11)); // Milan
        assert!(is_milan_or_genoa(0x00a1_0f11)); // Genoa
        assert!(!is_milan_or_genoa(0x00b0_0f21)); // Turin
        assert!(!is_milan_or_genoa(0x00a6_0f12)); // Same family, different model
    }

    fn host_context(openvmm_hypervisor: OpenVmmHypervisor) -> HostContext {
        HostContext {
            vm_host_info: VmHostInfo::default(),
            vendor: Vendor::Intel,
            execution_environment: ExecutionEnvironment::Baremetal,
            openvmm_hypervisor: Some(openvmm_hypervisor),
            nested_reset_supported: false,
        }
    }

    #[test]
    fn capabilities_are_evaluated_for_the_selected_vmm() {
        let requirement = |vmm| TestRequirement::RequiresCapability {
            name: capabilities::WINDOWS_PARTITION_RESET,
            vmm,
        };
        let mshv = host_context(OpenVmmHypervisor::Mshv);

        assert!(!requirement(VmmType::OpenVmm).is_satisfied(&mshv));
        assert!(requirement(VmmType::HyperV).is_satisfied(&mshv));
        assert!(requirement(VmmType::OpenVmm).is_satisfied(&host_context(OpenVmmHypervisor::Kvm)));
    }

    #[test]
    fn nested_virt_capability_matches_the_selected_backend() {
        let requirement = TestRequirement::RequiresCapability {
            name: capabilities::NESTED_VIRT,
            vmm: VmmType::OpenVmm,
        };

        assert!(requirement.is_satisfied(&host_context(OpenVmmHypervisor::Mshv)));
        assert!(!requirement.is_satisfied(&host_context(OpenVmmHypervisor::Hvf)));
    }

    #[test]
    fn nested_mshv_capability_excludes_the_mshv_backend() {
        let requirement = |vmm| TestRequirement::RequiresCapability {
            name: capabilities::NESTED_MSHV,
            vmm,
        };

        assert!(requirement(VmmType::OpenVmm).is_satisfied(&host_context(OpenVmmHypervisor::Kvm)));
        assert!(requirement(VmmType::OpenVmm).is_satisfied(&host_context(OpenVmmHypervisor::Whp)));
        assert!(
            !requirement(VmmType::OpenVmm).is_satisfied(&host_context(OpenVmmHypervisor::Mshv))
        );
        assert!(!requirement(VmmType::OpenVmm).is_satisfied(&host_context(OpenVmmHypervisor::Hvf)));
        assert!(!requirement(VmmType::Qemu).is_satisfied(&host_context(OpenVmmHypervisor::Kvm)));
    }

    #[test]
    fn openvmm_hypervisor_requirement_matches_the_selected_backend() {
        let requirement = TestRequirement::OpenVmmHypervisor(OpenVmmHypervisor::Mshv);
        assert!(requirement.is_satisfied(&host_context(OpenVmmHypervisor::Mshv)));
        assert!(!requirement.is_satisfied(&host_context(OpenVmmHypervisor::Kvm)));
        assert!(!requirement.is_satisfied(&host_context(OpenVmmHypervisor::Whp)));
        let mut without_hypervisor = host_context(OpenVmmHypervisor::Mshv);
        without_hypervisor.openvmm_hypervisor = None;
        assert!(!requirement.is_satisfied(&without_hypervisor));
    }

    #[test]
    fn capability_probes_are_short_circuited_by_backend_requirements() {
        let requirement = TestRequirement::OpenVmmHypervisor(OpenVmmHypervisor::Kvm).and(
            TestRequirement::HostCapability(|| panic!("unavailable backend must not be probed")),
        );
        assert!(!requirement.is_satisfied(&host_context(OpenVmmHypervisor::Mshv)));
        assert!(
            !TestRequirement::HostCapability(|| false)
                .is_satisfied(&host_context(OpenVmmHypervisor::Kvm))
        );
        assert!(
            TestRequirement::HostCapability(|| true)
                .is_satisfied(&host_context(OpenVmmHypervisor::Kvm))
        );
    }
}
