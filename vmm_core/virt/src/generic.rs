// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

mod partition_memory_map;

pub use partition_memory_map::PartitionHostAccess;
pub use partition_memory_map::PartitionMemoryMap;
pub use vm_topology::processor::VpIndex;

use crate::CpuidLeaf;
use crate::PartitionCapabilities;
use crate::io::CpuIo;
use crate::irqcon::ApicInterrupt;
use crate::irqcon::ControlGic;
use crate::irqcon::IoApicRouting;
use crate::irqfd::IrqFd;
use crate::x86::DebugState;
use crate::x86::HardwareBreakpoint;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use guestmem::GuestMemoryBackingError;
use hvdef::Vtl;
use inspect::Inspect;
use inspect::InspectMut;
use memory_range::MemoryRange;
use pci_core::msi::SignalMsi;
use std::cell::Cell;
use std::convert::Infallible;
use std::fmt::Debug;
use std::future::Future;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::task::Waker;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::ProcessorTopology;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::vmtime::VmTimeSource;
use vmcore::vpci_msi::MapVpciInterrupt;
use vmcore::vpci_msi::MsiAddressData;
use vmcore::vpci_msi::RegisterInterruptError;
use vmcore::vpci_msi::VpciInterruptParameters;

/// Platform capabilities detected from the hypervisor before partition
/// creation. On x86 there are currently no pre-partition queries.
#[cfg(guest_arch = "x86_64")]
#[derive(Debug, Clone, Default)]
pub struct PlatformInfo {}

/// Platform capabilities detected from the hypervisor before partition
/// creation.
#[cfg(guest_arch = "aarch64")]
#[derive(Debug, Clone)]
pub struct PlatformInfo {
    /// The platform PMU GSIV (GIC INTID), if available.
    pub platform_gsiv: Option<u32>,
    /// Whether the hypervisor supports GICv3. When `false`, only
    /// GICv2 is available (e.g., Raspberry Pi 5 with GIC-400).
    pub supports_gic_v3: bool,
    /// Whether the hypervisor supports an in-kernel GICv3 ITS for
    /// MSI delivery via LPIs. When `true`, the topology can include
    /// a `GicItsInfo` and the backend will create/manage the ITS device.
    pub supports_its: bool,
    /// How the physical SMMU implementation selects the IOVA range reserved
    /// for device-assignment MSI writes.
    pub device_assignment_msi_iova: DeviceAssignmentMsiIova,
}

/// Selection policy for the device-assignment MSI IOVA reservation.
#[cfg(guest_arch = "aarch64")]
#[derive(Debug, Clone, Copy)]
pub enum DeviceAssignmentMsiIova {
    /// Device assignment does not expose an MSI IOVA reservation contract.
    Unsupported,
    /// The physical SMMU driver requires this exact range.
    Fixed(MemoryRange),
    /// The VMM selects the range and passes its base to the physical SMMU
    /// implementation during partition creation.
    Configurable,
}

/// A hypervisor backend capable of creating partitions.
///
/// # Recognized features
///
/// The `recognizes_*` methods report whether the backend acts on an optional
/// partition request rather than silently ignoring it: it either honors the
/// request or fails partition creation with a specific error. They let the code
/// assembling a [`ProtoPartitionConfig`] reject a request up front when the
/// backend has no concept of it, instead of the request being quietly dropped.
/// Recognition is *not* a promise that the request succeeds — the backend may
/// still reject it in combination with another feature, or fail later during
/// partition creation. Each method defaults to `false`, so a new optional
/// feature is unrecognized everywhere until a backend overrides its method.
pub trait Hypervisor: 'static {
    /// The prototype partition type.
    type ProtoPartition<'a>: ProtoPartition<Partition = Self::Partition>;
    /// The partition type.
    type Partition;
    /// The error type when creating the partition.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns platform capabilities detected from the hypervisor.
    ///
    /// This is called before partition creation to query platform-specific
    /// information needed for topology construction and firmware table
    /// generation.
    fn platform_info(&self) -> PlatformInfo;

    /// Whether the backend recognizes a request to expose hardware
    /// virtualization (VMX/SVM) to the guest so it can run its own hypervisor.
    /// See the [`Hypervisor`] trait docs on recognized features.
    fn recognizes_nested_virt(&self) -> bool {
        false
    }

    /// Returns a new prototype partition from the given configuration.
    fn new_partition<'a>(
        &'a mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<Self::ProtoPartition<'a>, Self::Error>;
}

/// Isolation type for a partition.
#[derive(Eq, PartialEq, Debug, Copy, Clone, Inspect)]
pub enum IsolationType {
    /// No isolation.
    None,
    /// Hypervisor based isolation.
    Vbs,
    /// Secure nested paging (AMD SEV-SNP) - hardware based isolation.
    Snp,
    /// Trust domain extensions (Intel TDX) - hardware based isolation.
    Tdx,
    /// Confidential Compute Architecture (ARM CCA) - hardware based isolation.
    Cca,
}

impl IsolationType {
    /// Returns true if the isolation type is not `None`.
    pub fn is_isolated(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns whether the isolation type is hardware-backed.
    pub fn is_hardware_isolated(&self) -> bool {
        matches!(self, Self::Snp | Self::Tdx | Self::Cca)
    }
}

/// An unexpected isolation type was provided.
#[derive(Debug)]
pub struct UnexpectedIsolationType;

impl IsolationType {
    pub const fn from_hv(
        value: hvdef::HvPartitionIsolationType,
    ) -> Result<Self, UnexpectedIsolationType> {
        match value {
            hvdef::HvPartitionIsolationType::NONE => Ok(IsolationType::None),
            hvdef::HvPartitionIsolationType::VBS => Ok(IsolationType::Vbs),
            hvdef::HvPartitionIsolationType::SNP => Ok(IsolationType::Snp),
            hvdef::HvPartitionIsolationType::TDX => Ok(IsolationType::Tdx),
            hvdef::HvPartitionIsolationType::CCA => Ok(IsolationType::Cca),
            _ => Err(UnexpectedIsolationType),
        }
    }

    pub const fn to_hv(self) -> hvdef::HvPartitionIsolationType {
        match self {
            IsolationType::None => hvdef::HvPartitionIsolationType::NONE,
            IsolationType::Vbs => hvdef::HvPartitionIsolationType::VBS,
            IsolationType::Snp => hvdef::HvPartitionIsolationType::SNP,
            IsolationType::Tdx => hvdef::HvPartitionIsolationType::TDX,
            IsolationType::Cca => hvdef::HvPartitionIsolationType::CCA,
        }
    }
}

/// Page visibility types for isolated partitions.
#[derive(Eq, PartialEq, Debug, Copy, Clone, Inspect)]
pub enum PageVisibility {
    /// The guest has exclusive access to the page, and no access from the host.
    Exclusive,
    /// The page has shared access with the guest and host.
    Shared,
}

/// Initial page import type for isolated partitions.
#[derive(Eq, PartialEq, Debug, Copy, Clone, Inspect)]
pub enum InitialPageImportType {
    /// A measured page with exclusive guest access.
    Normal,
    /// An unmeasured page with exclusive guest access.
    NormalUnmeasured,
    /// A page shared between the guest and host.
    Shared,
    /// A virtual processor context page.
    VpContext,
    /// An SNP secrets page.
    Secrets,
    /// An SNP CPUID page.
    Cpuid,
    /// An SNP CPUID extended state page.
    CpuidExtendedState,
}

impl InitialPageImportType {
    /// Returns the visibility implied by this import type.
    pub fn page_visibility(self) -> PageVisibility {
        match self {
            Self::Shared => PageVisibility::Shared,
            Self::Normal
            | Self::NormalUnmeasured
            | Self::VpContext
            | Self::Secrets
            | Self::Cpuid
            | Self::CpuidExtendedState => PageVisibility::Exclusive,
        }
    }
}

/// Initial page import metadata for isolated partitions.
#[derive(Eq, PartialEq, Debug, Clone)]
pub struct InitialPageImport {
    /// The guest physical range being imported.
    pub range: MemoryRange,
    /// The hypervisor-facing import type for this range.
    pub import_type: InitialPageImportType,
    /// Loader-provided debug tag identifying the source of this range.
    pub tag: &'static str,
}

/// An opaque SNP virtual processor context.
#[derive(Eq, PartialEq, Debug, Clone)]
pub struct SnpVpContext {
    /// The guest physical address associated with the context.
    pub gpa: u64,
    /// The virtual processor described by the context.
    pub vp_index: VpIndex,
    /// The complete 4-KiB VMSA page.
    pub page: Box<[u8; 4096]>,
}

/// SNP ID block and authentication data supplied by an IGVM file.
#[derive(Eq, PartialEq, Debug, Clone)]
pub struct SnpIdBlock {
    /// Whether the author key is enabled.
    pub author_key_enabled: u8,
    /// The launch digest supplied by the IGVM file.
    pub launch_digest: [u8; 48],
    /// The guest family identifier.
    pub family_id: [u8; 16],
    /// The guest image identifier.
    pub image_id: [u8; 16],
    /// The ID-block format version.
    pub version: u32,
    /// The guest security version number.
    pub guest_svn: u32,
    /// The ID-key algorithm.
    pub id_key_algorithm: u32,
    /// The author-key algorithm.
    pub author_key_algorithm: u32,
    /// The ID-block signature.
    pub id_key_signature: x86defs::snp::SnpIdBlockSignature,
    /// The ID public key.
    pub id_public_key: x86defs::snp::SnpIdBlockPublicKey,
    /// The author-key signature.
    pub author_key_signature: x86defs::snp::SnpIdBlockSignature,
    /// The author public key.
    pub author_public_key: x86defs::snp::SnpIdBlockPublicKey,
}

/// Backend-neutral SNP launch configuration combining IGVM metadata and host parameters.
#[derive(Eq, PartialEq, Debug, Clone)]
pub struct SnpConfig {
    /// Optional host-provided data included in SNP launch finish.
    pub host_data: Option<[u8; 32]>,
    /// The SNP guest policy.
    pub policy: u64,
    /// The highest VTL requested by the selected IGVM platform.
    pub highest_vtl: u8,
    /// The shared GPA boundary requested by the selected IGVM platform.
    pub shared_gpa_boundary: u64,
    /// Whether the IGVM contains relocation metadata.
    pub has_relocation: bool,
    /// Opaque virtual processor contexts in file order.
    pub vp_contexts: Vec<SnpVpContext>,
    /// Optional ID block and authentication data.
    pub id_block: Option<SnpIdBlock>,
}

/// SNP boot configuration needed before a backend creates a partition.
#[derive(Eq, PartialEq, Debug, Clone)]
pub enum SnpPartitionConfig {
    /// A loader-generated Linux direct-boot VMSA.
    DirectBoot {
        /// Enables restricted interrupt injection in the partition and VMSA.
        restricted_injection: bool,
    },
    /// Launch configuration extracted from an IGVM file.
    Igvm(Box<SnpConfig>),
}

/// Isolation configuration needed before a backend creates a partition.
#[derive(Eq, PartialEq, Debug, Clone)]
pub enum ProtoPartitionIsolation {
    /// No isolation.
    None,
    /// Hypervisor-based isolation.
    Vbs,
    /// AMD SEV-SNP with explicit boot configuration.
    Snp(SnpPartitionConfig),
    /// Intel Trust Domain Extensions.
    Tdx,
    /// Arm Confidential Compute Architecture.
    Cca,
}

impl ProtoPartitionIsolation {
    /// Returns the simple isolation classification.
    pub fn isolation_type(&self) -> IsolationType {
        match self {
            Self::None => IsolationType::None,
            Self::Vbs => IsolationType::Vbs,
            Self::Snp(_) => IsolationType::Snp,
            Self::Tdx => IsolationType::Tdx,
            Self::Cca => IsolationType::Cca,
        }
    }

    /// Returns whether the partition is isolated.
    pub fn is_isolated(&self) -> bool {
        self.isolation_type().is_isolated()
    }
}

/// Prototype partition creation configuration.
pub struct ProtoPartitionConfig<'a> {
    /// The set of VPs to create.
    pub processor_topology: &'a ProcessorTopology,
    /// Microsoft hypervisor guest interface configuration.
    pub hv_config: Option<HvConfig>,
    /// VM time access.
    pub vmtime: &'a VmTimeSource,
    /// Isolation type and optional backend configuration for this partition.
    pub isolation: ProtoPartitionIsolation,
    /// Expose hardware virtualization (VMX/SVM) to the guest so that it can run
    /// its own hypervisor.
    ///
    /// The code assembling this config must only set this when the chosen
    /// backend recognizes it via [`Hypervisor::recognizes_nested_virt`]; a
    /// backend that receives an unrecognized request may silently ignore it.
    pub nested_virt: bool,
    /// Device-assignment MSI IOVA reservation selected for this partition.
    #[cfg(guest_arch = "aarch64")]
    pub device_assignment_msi_iova_range: Option<MemoryRange>,
    /// Whether supported backends should return mapped guest-memory faults to
    /// the VMM for user-mode resolution.
    pub user_mode_memory_faults: bool,
    /// Whether supported backends should register large guest-memory ranges
    /// incrementally as the guest accesses them.
    pub lazy_memory_registration: bool,
    /// The NVX time ABI configuration. A backend that implements the time ABI
    /// returns `Some` from [`Partition::time_abi`] for a partition in its
    /// raw-TSC mode, and from [`Partition::reference_time`] for one in its
    /// reference-time mode; the worker rejects one that does not. A partition
    /// has it exactly when it has [`Self::cpu_profile`].
    #[cfg(guest_arch = "x86_64")]
    pub time_abi: Option<crate::time_abi::TimeAbiConfig>,
    /// The CPU profile configuration. A backend that implements CPU profiles
    /// returns `Some` from [`Partition::cpu_profile`] for such a partition;
    /// the worker rejects one that does not.
    #[cfg(guest_arch = "x86_64")]
    pub cpu_profile: Option<crate::cpu_profile::CpuProfileConfig>,
}

/// Partition creation configuration.
pub struct PartitionConfig<'a> {
    /// The guest memory layout.
    pub mem_layout: &'a MemoryLayout,
    /// Guest memory access.
    pub guest_memory: &'a GuestMemory,
    /// Cpuid leaves to add to the default CPUID results.
    pub cpuid: &'a [CpuidLeaf],
    /// The offset of the VTL0 alias map. This maps VTL0's view of memory into
    /// VTL2 at the specified offset (which must be a power of 2).
    pub vtl0_alias_map: Option<u64>,
    /// An optional resolver used to prepare guest-memory backing on demand when
    /// the partition delivers memory-access faults back to the VMM.
    ///
    /// This is set only when the backend reports
    /// [`ProtoPartition::supports_memory_fault_resolution`]. The backend calls
    /// it from its memory-fault handler to commit lazily-backed pages and to
    /// learn the (possibly widened) GPA range to map; the backend retains the
    /// final per-page safety decision over the returned range.
    pub fault_resolver: Option<Arc<dyn ResolveMemoryFault>>,
}

/// Prepares guest-memory backing to resolve a memory-access fault, and reports
/// the GPA range the partition should map in response.
///
/// This is implemented by the memory backing and called by hypervisor backends
/// (e.g. WHP) that forward guest memory-access faults to the VMM. It lets the
/// backing commit lazily-backed pages and opportunistically widen the mapped
/// range to a large page (soft large pages), while the backend keeps the final
/// per-page safety decision over the returned range.
pub trait ResolveMemoryFault: Send + Sync {
    /// Prepares backing for the faulting range `fault` and returns the GPA range
    /// the partition should map.
    ///
    /// The caller passes the range it needs backed (expressed in whatever page
    /// granularity the backend uses), so this layer never needs to know the
    /// guest page size. The returned range is always a superset of `fault`,
    /// clamped to a single uniform RAM region. It is widened (e.g. to 2 MB) only
    /// on the first fault of a large-page-eligible region that fully contains
    /// `fault`; otherwise `fault` is returned unchanged. Subsequent faults of an
    /// already-attempted region are not widened.
    fn resolve(
        &self,
        fault: MemoryRange,
        write: bool,
    ) -> Result<MemoryRange, GuestMemoryBackingError>;
}

/// Trait for a prototype partition, one that is partially created but still
/// needs final configuration.
///
/// This is separate from the partition so that it can be queried to determine
/// the final partition configuration.
pub trait ProtoPartition {
    /// The partition type.
    type Partition: Partition;
    /// The VP binder type.
    type ProcessorBinder: 'static + BindProcessor + Send;
    /// The error type when creating the partition.
    type Error: std::error::Error + Send + Sync + 'static;

    /// The maximum physical address width that processors and devices for this
    /// partition can access.
    ///
    /// This may be smaller than what is reported to the guest via architectural
    /// interfaces by default, and it may be larger or smaller than what the VMM
    /// ultimately chooses to report to the guest.
    fn max_physical_address_size(&self) -> u8;

    /// Whether the partition delivers guest-memory-access faults back to the
    /// VMM and resolves them through a [`ResolveMemoryFault`] supplied in
    /// [`PartitionConfig::fault_resolver`].
    ///
    /// Defaults to `false`. A backend that forwards memory faults to the VMM
    /// (e.g. WHP) overrides this to `true`. The code assembling
    /// [`PartitionConfig`] uses it to decide whether to supply a resolver, and
    /// the memory backing uses it to select a lazy commit strategy.
    fn supports_memory_fault_resolution(&self) -> bool {
        false
    }

    /// Whether this backend and isolation mode permit guest-memory locking.
    ///
    /// Select this before constructing any guest-memory views. Guest page
    /// visibility changes do not change this capability.
    fn supports_guest_memory_locking(&self) -> bool {
        true
    }

    /// Constructs the full partition.
    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error>;
}

/// Trait used to bind a processor to the current thread.
pub trait BindProcessor {
    /// The processor object.
    type Processor<'a>: Processor
    where
        Self: 'a;

    /// A binding error.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Binds the processor to the current thread.
    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error>;
}

/// Policy for the partition when mapping VTL0 memory late.
#[derive(Eq, PartialEq, Debug, Copy, Clone)]
pub enum LateMapVtl0MemoryPolicy {
    /// Halt execution of the VP if VTL0 memory is accessed.
    Halt,
    /// Log the error but emulate the access with the instruction emulator.
    Log,
    /// Inject an exception into the guest.
    InjectException,
}

/// Which ranges VTL2 is allowed to access before VTL0 ram is mapped.
#[derive(Debug, Clone)]
pub enum LateMapVtl0AllowedRanges {
    /// Ask the memory layout what the vtl2_ram ranges are.
    MemoryLayout,
    /// These specific ranges are allowed.
    Ranges(Vec<MemoryRange>),
}

/// Config used to determine late mapping VTL0 memory.
#[derive(Debug, Clone)]
pub struct LateMapVtl0MemoryConfig {
    /// What ranges VTL2 are allowed to access before VTL0 memory is mapped.
    /// Generally this consists of the ranges representing VTL2 ram.
    pub allowed_ranges: LateMapVtl0AllowedRanges,
    /// The policy for the partition mapping VTL0 memory late.
    pub policy: LateMapVtl0MemoryPolicy,
}

/// VTL2 configuration.
#[derive(Debug)]
pub struct Vtl2Config {
    /// If set, map VTL0 memory late after VTL2 has started. The current
    /// heuristic is to defer mapping VTL0 memory until the first
    /// [`hvdef::HypercallCode::HvCallModifyVtlProtectionMask`] hypercall is
    /// made.
    ///
    /// Accesses before memory is mapped is determined by the specified config.
    pub late_map_vtl0_memory: Option<LateMapVtl0MemoryConfig>,
}

/// Hypervisor configuration.
#[derive(Debug)]
pub struct HvConfig {
    /// Allow device assignment on the partition.
    pub allow_device_assignment: bool,
    /// Enable VTL2 support if set. Additional options are described by
    /// [Vtl2Config].
    pub vtl2: Option<Vtl2Config>,
}

/// Source of the initial virtual processor state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialVpStateSource {
    /// The partition unit writes the loader-produced register state.
    Registers,
    /// The state is supplied through an imported isolation context.
    ImportedContext,
}

/// Methods for manipulating a VM partition.
pub trait Partition: 'static + Hv1 + Inspect + Send + Sync {
    /// Returns the source of the initial virtual processor state.
    fn initial_vp_state_source(&self) -> InitialVpStateSource;

    /// Completes partition initialization after all guest memory is attached.
    fn finalize_memory(&self) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Returns the NVX time ABI primitives, if the partition was built with
    /// [`ProtoPartitionConfig::time_abi`] in its raw-TSC mode
    /// ([`TimeAbiConfig::RawTsc`](crate::time_abi::TimeAbiConfig::RawTsc)).
    #[cfg(guest_arch = "x86_64")]
    fn time_abi(&self) -> Option<&dyn crate::time_abi::TimeAbiBackend> {
        None
    }

    /// Returns the reference-time primitives, if the partition was built with
    /// [`ProtoPartitionConfig::time_abi`] in its reference-time mode
    /// ([`TimeAbiConfig::ReferenceTime`](crate::time_abi::TimeAbiConfig::ReferenceTime)).
    #[cfg(guest_arch = "x86_64")]
    fn reference_time(&self) -> Option<&dyn crate::time_abi::reftime::ReferenceTimeBackend> {
        None
    }

    /// Returns the CPU profile primitives, if the partition was built with
    /// [`ProtoPartitionConfig::cpu_profile`].
    #[cfg(guest_arch = "x86_64")]
    fn cpu_profile(&self) -> Option<&dyn crate::cpu_profile::CpuProfileBackend> {
        None
    }

    /// Returns a trait object for initial page imports during the initial start
    /// flow.
    fn supports_initial_page_acceptance(
        &self,
    ) -> Option<&dyn AcceptInitialPages<Error = <Self as Hv1>::Error>> {
        None
    }

    /// Returns a trait object to reset the partition, if supported.
    fn supports_reset(&self) -> Option<&dyn ResetPartition<Error = <Self as Hv1>::Error>>;

    /// Returns an interface to control partition time, if supported.
    ///
    /// Partitions exposing this interface start with time frozen.
    fn supports_time_control(&self) -> Option<&dyn PartitionTimeControl> {
        None
    }

    /// Returns a trait object to reset VTL state, if supported.
    fn supports_vtl_scrub(&self) -> Option<&dyn ScrubVtl<Error = <Self as Hv1>::Error>> {
        None
    }

    /// Returns an interface for registering MMIO doorbells for this partition.
    ///
    /// Not all partitions support this.
    fn doorbell_registration(
        self: &Arc<Self>,
        minimum_vtl: Vtl,
    ) -> Option<Arc<dyn DoorbellRegistration>> {
        let _ = minimum_vtl;
        None
    }

    /// Returns an irqfd routing interface for this partition.
    ///
    /// irqfd allows the kernel to inject MSIs directly into the guest when an
    /// eventfd is signaled, without a userspace transition. This is used for
    /// device passthrough with VFIO.
    ///
    /// Not all partitions support this.
    fn irqfd(&self) -> Option<Arc<dyn IrqFd>> {
        None
    }

    /// Get the partition capabilities for this partition.
    fn caps(&self) -> &PartitionCapabilities;

    /// Forces the run_vp call to yield to the scheduler (i.e. return
    /// Poll::Pending).
    fn request_yield(&self, vp_index: VpIndex);
}

/// X86-specific partition methods.
pub trait X86Partition: Partition {
    /// Delivers a resolved APIC interrupt to the specified VTL.
    fn request_apic_interrupt(&self, vtl: Vtl, interrupt: ApicInterrupt);

    /// Returns the resolved APIC interrupt target for the specified VTL.
    fn as_signal_apic(&self, vtl: Vtl) -> Arc<dyn vmcore::apic::SignalApicInterrupt>;

    /// Gets the IO-APIC routing control for VTL0.
    fn ioapic_routing(&self) -> Arc<dyn IoApicRouting>;

    /// Pulses the specified APIC's local interrupt line (0 or 1).
    fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8);
}

/// ARM64-specific partition methods.
pub trait Aarch64Partition: Partition {
    /// Returns a native MSI interrupt target, if supported.
    fn as_signal_msi(&self, vtl: Vtl) -> Option<Arc<dyn SignalMsi>> {
        let _ = vtl;
        None
    }

    /// Returns an interface for accessing the GIC interrupt controller for `vtl`.
    fn control_gic(&self, vtl: Vtl) -> Arc<dyn ControlGic>;
}

/// Extension trait for accepting initial pages.
pub trait AcceptInitialPages {
    type Error: std::error::Error;

    /// Accepts initial pages on behalf of the guest.
    ///
    /// This can only be used during the load path during partition start to
    /// accept pages on behalf of the guest that were set as part of the load
    /// process. The host virtstack cannot accept pages on behalf of the guest
    /// once it has started running.
    fn accept_initial_pages(&self, pages: &[InitialPageImport]) -> Result<(), Self::Error>;
}

/// Controls the passage of partition time independently of VP execution.
///
/// This controls backend time, not the software device clock in
/// [`vmcore::vmtime`]. Stopping VPs alone does not freeze time. A full VM stop
/// must freeze time after stopping all VPs, and resume must thaw time before
/// running any VP. Temporary VP stops need not freeze time.
///
/// State access while frozen must observe frozen time, and restoring time
/// must not thaw it. Implementations may provide this behavior in software.
/// These transitions are infallible lifecycle operations; a backend must
/// treat an unexpected failure as fatal rather than return with unknown time
/// state.
pub trait PartitionTimeControl {
    /// Freezes partition time until [`Self::thaw_time`] is called.
    ///
    /// The caller must ensure that all VPs are stopped. Violating this
    /// precondition has backend-specific behavior; implementations need not
    /// check it. This is a no-op if time is already frozen.
    fn freeze_time(&self);

    /// Resumes partition time, including any time state replaced by reset or
    /// VTL scrub.
    ///
    /// The caller must ensure that all VPs are stopped. Violating this
    /// precondition has backend-specific behavior; implementations need not
    /// check it. This is a no-op for time that is already running.
    fn thaw_time(&self);
}

/// Extension trait for resetting the partition.
pub trait ResetPartition {
    type Error: std::error::Error;

    /// Resets the partition, restoring all partition state to the initial
    /// state.
    ///
    /// The caller must ensure that no VPs are running when this is called.
    /// If the partition supports [`PartitionTimeControl`], time must be frozen
    /// and remains frozen after reset.
    ///
    /// This resets partition-level (VM-wide) state. After this completes,
    /// the caller dispatches [`Processor::reset`] to each VP's thread to
    /// reset per-VP state (registers, APIC, synic message queues, etc.).
    ///
    /// If this fails, the partition is in a bad state and cannot be resumed
    /// until a subsequent reset call succeeds.
    fn reset(&self) -> Result<(), Self::Error>;
}

/// Extension trait for scrubbing higher VTL state while leaving lower VTLs
/// untouched.
pub trait ScrubVtl {
    type Error: std::error::Error;

    /// Scrubs partition and VP state for `vtl`. This is useful for servicing
    /// and restarting a higher VTL without touching the lower VTL.
    ///
    /// The caller must ensure that no VPs are running when this is called.
    /// A scrub may freeze the target VTL's time. After restoring its VP state,
    /// call [`PartitionTimeControl::thaw_time`] before resuming execution.
    ///
    /// This scrubs partition-level state. After this completes, the caller
    /// dispatches [`Processor::scrub`] to each VP's thread to scrub per-VP
    /// state for the specified VTL.
    ///
    /// Note that this does not reset page protections. This is necessary
    /// because there may be devices assigned to lower VTLs, and they should not
    /// be able to DMA to higher VTL memory during servicing.
    fn scrub(&self, vtl: Vtl) -> Result<(), Self::Error>;
}

/// Provides access to partition state for save, restore, and reset.
///
/// This is not part of [`Partition`] because some scenarios do not require such
/// access.
pub trait PartitionAccessState {
    type StateAccess<'a>: crate::vm::AccessVmState
    where
        Self: 'a;

    /// Returns an object to access VM state for the specified VTL.
    fn access_state(&self, vtl: Vtl) -> Self::StateAccess<'_>;
}

/// Change memory protections for lower VTLs. This can be used to share memory
/// with a lower VTL or make memory accesses trigger an intercept. This is
/// intended for dynamic state as initial memory protections are applied at VM
/// start.
pub trait VtlMemoryProtection {
    /// Sets lower VTL permissions on a physical page.
    ///
    /// TODO: To remain generic may want to replace hvdef::HvMapGpaFlags with
    ///       something else.
    fn modify_vtl_page_setting(&self, pfn: u64, flags: hvdef::HvMapGpaFlags) -> anyhow::Result<()>;
}

pub trait Processor: InspectMut {
    type StateAccess<'a>: crate::vp::AccessVpState
    where
        Self: 'a;

    /// Sets the debug state: conditions under which the VP should exit for
    /// debugging the guest. This including single stepping and hardware
    /// breakpoints.
    ///
    /// TODO: generalize for non-x86 architectures.
    fn set_debug_state(
        &mut self,
        vtl: Vtl,
        state: Option<&DebugState>,
    ) -> Result<(), <Self::StateAccess<'_> as crate::vp::AccessVpState>::Error>;

    /// Runs the VP.
    ///
    /// Although this is an async function, it may block synchronously until
    /// [`Partition::request_yield`] is called for this VP. Then its future must
    /// return [`Poll::Pending`] at least once.
    ///
    /// Returns when an error occurs, the VP halts, or the VP is requested to
    /// stop via `stop`.
    #[expect(async_fn_in_trait)] // don't need or want Send bound
    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason>;

    /// Without running the VP, flushes any asynchronous requests from other
    /// processors or objects that might affect this state, so that the object
    /// can be saved/restored correctly.
    fn flush_async_requests(&mut self);

    /// Returns whether the stopped VP holds an INIT or a SIPI (x86) that it has
    /// not accepted yet.
    ///
    /// A VP holds one when another VP sent it the event after the VP stopped,
    /// and a backend may accept the event when it reads the VP's state, which a
    /// save does after it has read the VP's registers: the saved registers
    /// would be from before the event, and the rest of the saved state from
    /// after it. A VP also holds an INIT that it cannot accept yet, such as one
    /// that SMM or a clear GIF blocks, which the saved state cannot represent.
    /// A snapshot capture therefore refuses a VP for which this returns `true`,
    /// and the guest can request the snapshot again.
    ///
    /// This does not run the VP. It must leave a pending INIT pending, and may
    /// accept a pending SIPI, as the VP would before it ran again. A SIPI that
    /// the VP would drop, because the VP does not wait for one, is not pending.
    ///
    /// The default reports none, for a backend that holds no such event once
    /// [`Self::flush_async_requests`] has run, and for an architecture without
    /// them.
    fn has_pending_init_sipi(
        &mut self,
    ) -> Result<bool, <Self::StateAccess<'_> as crate::vp::AccessVpState>::Error> {
        Ok(false)
    }

    /// Returns whether the specified VTL can be inspected on this processor.
    ///
    /// VTL0 is always inspectable.
    fn vtl_inspectable(&self, vtl: Vtl) -> bool {
        vtl == Vtl::Vtl0
    }

    /// Resets per-VP state after a partition-level reset.
    ///
    /// Called on each VP's thread while VPs are stopped, after
    /// [`ResetPartition::reset`] has completed.
    ///
    /// The default implementation panics. Backends that support
    /// [`ResetPartition`] must override this.
    #[expect(unreachable_code)]
    fn reset(&mut self) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        Ok::<(), Infallible>(unimplemented!(
            "Processor::reset not implemented for this backend"
        ))
    }

    /// Scrubs per-VP state for a specific VTL.
    ///
    /// Called on each VP's thread while VPs are stopped, after
    /// [`ScrubVtl::scrub`] has completed.
    ///
    /// The default implementation panics. Backends that support
    /// [`ScrubVtl`] must override this.
    #[expect(unreachable_code)]
    fn scrub(&mut self, _vtl: Vtl) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        Ok::<(), Infallible>(unimplemented!(
            "Processor::scrub not implemented for this backend"
        ))
    }

    fn access_state(&mut self, vtl: Vtl) -> Self::StateAccess<'_>;
}

/// A source for [`StopVp`].
pub struct StopVpSource {
    stop: Cell<bool>,
    waker: Cell<Option<Waker>>,
}

impl StopVpSource {
    /// Creates a new source.
    pub fn new() -> Self {
        Self {
            stop: Cell::new(false),
            waker: Cell::new(None),
        }
    }

    /// Returns an object to wait for stops.
    pub fn checker(&self) -> StopVp<'_> {
        StopVp { source: self }
    }

    /// Initiates a VP stop.
    ///
    /// After this, calls to [`StopVp::check`] or [`StopVp::until_stop`] will
    /// fail.
    pub fn stop(&self) {
        self.stop.set(true);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Returns whether [`Self::stop`] has been called.
    pub fn is_stopping(&self) -> bool {
        self.stop.get()
    }
}

/// Object to check for VP stop requests.
pub struct StopVp<'a> {
    source: &'a StopVpSource,
}

/// An error result that the VP stopped due to request.
#[derive(Debug)]
pub struct VpStopped(());

impl StopVp<'_> {
    /// Returns `Err(VpStopped(_))` if the VP should stop.
    pub fn check(&self) -> Result<(), VpStopped> {
        if self.source.stop.get() {
            Err(VpStopped(()))
        } else {
            Ok(())
        }
    }

    /// Runs `fut` until it completes or the VP should stop.
    pub async fn until_stop<Fut: Future>(&mut self, fut: Fut) -> Result<Fut::Output, VpStopped> {
        let mut fut = pin!(fut);
        poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(Ok(r)),
            Poll::Pending => {
                self.check()?;
                self.source.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await
    }
}

/// An object that can be polled to see if a yield has been requested.
#[derive(Debug)]
pub struct NeedsYield {
    yield_requested: AtomicBool,
}

impl NeedsYield {
    /// Creates a new object.
    pub fn new() -> Self {
        Self {
            yield_requested: false.into(),
        }
    }

    /// Requests a yield.
    ///
    /// Returns whether a signal is necessary to ensure that the task yields
    /// soon.
    pub fn request_yield(&self) -> bool {
        !self.yield_requested.swap(true, Ordering::Release)
    }

    /// Yields execution to the executor if `request_yield` has been called
    /// since the last call to `maybe_yield`.
    pub async fn maybe_yield(&self) {
        poll_fn(|cx| {
            if self.yield_requested.load(Ordering::Acquire) {
                // Wake this task again to ensure it runs again.
                cx.waker().wake_by_ref();
                self.yield_requested.store(false, Ordering::Relaxed);
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await
    }
}

/// The reason that [`Processor::run_vp`] returned.
#[derive(Debug)]
pub enum VpHaltReason {
    /// The processor was requested to stop.
    Stop(VpStopped),
    /// The processor task should be restarted, possibly on a different thread.
    Cancel,
    /// The processor initiated a power off.
    PowerOff,
    /// The processor initiated a reboot.
    Reset,
    /// The processor initiated a hibernation.
    Hibernate,
    /// The processor triple faulted.
    TripleFault {
        /// The faulting VTL.
        // FUTURE: move VTL state into `AccessVpState``.
        vtl: Vtl,
    },
    /// Debugger single step.
    SingleStep,
    /// Debugger hardware breakpoint.
    HwBreak(HardwareBreakpoint),
}

impl From<VpStopped> for VpHaltReason {
    fn from(stop: VpStopped) -> Self {
        Self::Stop(stop)
    }
}

pub trait PartitionMemoryMapper {
    /// Whether this partition supports device-backed memory mappings.
    ///
    /// This capability is fixed for the partition's lifetime and independent
    /// of guest-memory locking support.
    fn supports_device_memory(&self) -> bool {
        true
    }

    /// Returns a memory mapper for the partition backing `vtl`.
    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn PartitionMemoryMap>;

    /// Returns an interface for acquiring host access to memory.
    fn host_access(&self) -> Option<Arc<dyn PartitionHostAccess>> {
        None
    }
}

pub trait Hv1 {
    type Error: std::error::Error + Send + Sync + 'static;
    type Device: MapVpciInterrupt + SignalMsi;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource>;

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn DeviceBuilder<Device = Self::Device, Error = Self::Error>>;

    /// Returns the partition's synic port access, or an error if the
    /// backend cannot support synic in its current configuration.
    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>>;
}

pub trait DeviceBuilder: Hv1 {
    fn build(&self, vtl: Vtl, device_id: u64) -> Result<Self::Device, Self::Error>;
}

pub enum UnimplementedDevice {}

impl MapVpciInterrupt for UnimplementedDevice {
    async fn register_interrupt(
        &self,
        _vector_count: u32,
        _params: &VpciInterruptParameters<'_>,
    ) -> Result<MsiAddressData, RegisterInterruptError> {
        match *self {}
    }

    async fn unregister_interrupt(&self, _address: u64, _data: u32) {
        match *self {}
    }
}

impl SignalMsi for UnimplementedDevice {
    fn signal_msi(&self, _devid: Option<u32>, _address: u64, _data: u32) {
        match *self {}
    }
}

/// MNF support routines for the emulator
pub trait EmulatorMonitorSupport {
    /// Check if the specified write is inside the monitor page, and signal the associated
    /// connection ID if it is.
    #[must_use]
    fn check_write(&self, gpa: u64, bytes: &[u8]) -> bool;

    /// Check if the specified read is inside the monitor page, and fill the provided buffer
    /// if it is.
    #[must_use]
    fn check_read(&self, gpa: u64, bytes: &mut [u8]) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Context;
    use std::task::Wake;
    use test_with_tracing::test;

    /// A waker that counts how many times it has been woken.
    #[derive(Default)]
    struct CountWakes(AtomicUsize);

    impl Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl CountWakes {
        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    // Test: Classify every isolation type, convert each to the hypervisor's
    //       isolation type and back, and convert an unknown hypervisor value.
    // Expected: Only None is unisolated; SNP, TDX, and CCA are hardware
    //       isolated but VBS isn't; every type round-trips; the unknown value
    //       is rejected.
    #[test]
    fn isolation_types_classify_and_round_trip() {
        let all = [
            IsolationType::None,
            IsolationType::Vbs,
            IsolationType::Snp,
            IsolationType::Tdx,
            IsolationType::Cca,
        ];
        assert_eq!(
            all.map(|t| t.is_isolated()),
            [false, true, true, true, true]
        );
        assert_eq!(
            all.map(|t| t.is_hardware_isolated()),
            [false, false, true, true, true]
        );
        for t in all {
            assert_eq!(IsolationType::from_hv(t.to_hv()).unwrap(), t);
        }
        assert!(IsolationType::from_hv(hvdef::HvPartitionIsolationType(0x7f)).is_err());
    }

    // Test: Classify each partition isolation configuration and each initial
    //       page import type.
    // Expected: Each configuration maps to its isolation type (SNP regardless
    //       of its boot configuration) and only None is unisolated; only
    //       shared imports are visible to the host.
    #[test]
    fn isolation_config_and_page_imports_classify() {
        let snp = ProtoPartitionIsolation::Snp(SnpPartitionConfig::DirectBoot {
            restricted_injection: false,
        });
        let configs = [
            (ProtoPartitionIsolation::None, IsolationType::None),
            (ProtoPartitionIsolation::Vbs, IsolationType::Vbs),
            (snp, IsolationType::Snp),
            (ProtoPartitionIsolation::Tdx, IsolationType::Tdx),
            (ProtoPartitionIsolation::Cca, IsolationType::Cca),
        ];
        for (config, expected) in configs {
            assert_eq!(config.isolation_type(), expected);
            assert_eq!(config.is_isolated(), expected != IsolationType::None);
        }

        for import in [
            InitialPageImportType::Normal,
            InitialPageImportType::NormalUnmeasured,
            InitialPageImportType::VpContext,
            InitialPageImportType::Secrets,
            InitialPageImportType::Cpuid,
            InitialPageImportType::CpuidExtendedState,
        ] {
            assert_eq!(import.page_visibility(), PageVisibility::Exclusive);
        }
        assert_eq!(
            InitialPageImportType::Shared.page_visibility(),
            PageVisibility::Shared
        );
    }

    // Test: Run a future that's already complete under a stop checker, then
    //       a future that never completes, and request a stop while it waits.
    // Expected: The complete future's result is returned; the waiting one
    //       stays pending until the stop, which wakes it, and then fails with
    //       a stop error. check() and is_stopping() report the stop.
    #[test]
    fn stop_request_wakes_and_ends_waiting_vp() {
        let source = StopVpSource::new();
        let mut stop = source.checker();
        let wakes = Arc::new(CountWakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);

        let done = pin!(stop.until_stop(async { 5 })).as_mut().poll(&mut cx);
        assert!(matches!(done, Poll::Ready(Ok(5))));
        assert!(stop.check().is_ok() && !source.is_stopping());

        let mut waiting = Box::pin(stop.until_stop(std::future::pending::<()>()));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert_eq!(wakes.count(), 0);

        source.stop();
        assert_eq!(wakes.count(), 1);
        assert!(matches!(
            waiting.as_mut().poll(&mut cx),
            Poll::Ready(Err(VpStopped(())))
        ));
        drop(waiting);
        assert!(stop.check().is_err() && source.is_stopping());
        assert!(matches!(
            VpHaltReason::from(stop.check().unwrap_err()),
            VpHaltReason::Stop(_)
        ));
    }

    // Test: Request a yield twice, wait for it, and request again; also wait
    //       when no yield was requested.
    // Expected: Only the first request needs a signal; waiting yields once
    //       (waking itself so it runs again) and then completes; after that a
    //       new request needs a signal again. Without a request, waiting
    //       completes immediately.
    #[test]
    fn yield_request_yields_once() {
        let needs_yield = NeedsYield::new();
        let wakes = Arc::new(CountWakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(pin!(needs_yield.maybe_yield()).poll(&mut cx).is_ready());

        assert!(needs_yield.request_yield());
        assert!(!needs_yield.request_yield());
        let mut yielding = pin!(needs_yield.maybe_yield());
        assert!(yielding.as_mut().poll(&mut cx).is_pending());
        assert_eq!(wakes.count(), 1);
        assert!(yielding.as_mut().poll(&mut cx).is_ready());

        assert!(needs_yield.request_yield());
    }
}
