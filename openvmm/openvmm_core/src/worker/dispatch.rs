// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

mod acpi_pcie;
mod amd_iommu_wiring;
mod cpu_profile;
mod device_removal;
mod dump;
mod ecam_config_access;
mod intel_vtd_wiring;
mod ioapic_iommu_wiring;
mod microvm;
mod pcie_topology;
mod pcie_wiring;
mod read_memory;
mod restore;
mod smmu_wiring;
mod snapshot_rpc;
mod time_abi;

use self::device_removal::DeviceRemovalState;
use self::device_removal::VPCI_EJECT_GRACE_PERIOD;
use self::device_removal::VpciEjectResult;
use self::device_removal::can_run_during_device_removal;
use self::device_removal::wait_for_vpci_eject;
use crate::emuplat;
use crate::partition::BindHvliteVp;
use crate::partition::HvlitePartition;
use crate::vmgs_non_volatile_store::HvLiteVmgsNonVolatileStore;
use crate::worker::memory_layout::ACPI_HOTPLUG_MMIO_SIZE_PER_SLOT;
use crate::worker::memory_layout::ChipsetMmioRanges;
use crate::worker::memory_layout::MemoryLayoutInput;
use crate::worker::memory_layout::ResolvedIommuRanges;
use crate::worker::memory_layout::ResolvedPcieRootComplexRanges;
use crate::worker::memory_layout::resolve_memory_layout;
use crate::worker::rom::RomBuilder;
use crate::worker::virtio_mmio::VirtioMmioResource;
use acpi::dsdt;
use anyhow::Context;
use chipset_device::io::IoResult;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigAccessType;
use chipset_device::pci::PciConfigAddress;
use chipset_device_resources::IRQ_LINE_SET;
use chipset_resources::LEGACY_CHIPSET_PCI_BUS_NAME;
use chipset_resources::acpi_power_button::ACPI_POWER_BUTTON_MMIO_BASE;
use chipset_resources::cmos_rtc_time_source::SystemTimeClockHandle;
use cxl_spec::CXL_COMPONENT_REGISTERS_SIZE_BYTES;
use debug_ptr::DebugPtr;
use disk_backend::Disk;
use disk_backend::resolve::ResolveDiskParameters;
use floppy_resources::FloppyDiskConfig;
use futures::FutureExt;
use futures::StreamExt;
use futures::executor::block_on;
use futures::future::try_join_all;
use futures_concurrency::prelude::*;
use guestmem::GuestMemory;
use hvdef::HV_PAGE_SIZE;
use hvdef::Vtl;
use hypervisor_resources::HypervisorKind;
use ide_resources::GuestMedia;
use ide_resources::IdeDeviceConfig;
use igvm::IgvmFile;
use input_core::InputData;
use input_core::MultiplexedInputHandle;
use membacking::FileMappingMode;
use membacking::GuestMemoryBuilder;
use membacking::GuestMemoryManager;
use membacking::Mappable;
use membacking::SharedMemoryBacking;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::payload::message::ProtobufMessage;
use mesh_worker::Worker;
use mesh_worker::WorkerId;
use mesh_worker::WorkerRpc;
use missing_dev::MissingDevManifest;
use openvmm_defs::config::Aarch64TopologyConfig;
use openvmm_defs::config::ArchTopologyConfig;
use openvmm_defs::config::Config;
use openvmm_defs::config::DeviceVtl;
use openvmm_defs::config::GicConfig;
use openvmm_defs::config::HypervisorConfig;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::NumaTopology;
use openvmm_defs::config::PcieDeviceConfig;
use openvmm_defs::config::PcieIommuConfig;
use openvmm_defs::config::PcieRootComplexConfig;
use openvmm_defs::config::PcieSwitchConfig;
use openvmm_defs::config::PmuGsivConfig;
use openvmm_defs::config::ProcessorTopologyConfig;
use openvmm_defs::config::UartId;
use openvmm_defs::config::VirtioBus;
use openvmm_defs::config::VmbusConfig;
use openvmm_defs::config::VpciDeviceConfig;
use openvmm_defs::config::Vtl2BaseAddressType;
use openvmm_defs::config::Vtl2Config;
use openvmm_defs::config::X2ApicConfig;
use openvmm_defs::config::X86TopologyConfig;
use openvmm_defs::microvm::MachineProfile;
use openvmm_defs::rpc::PulseSaveRestoreError;
use openvmm_defs::rpc::VmRpc;
use openvmm_defs::worker::GuestRamSource;
use openvmm_defs::worker::SavedState;
use openvmm_defs::worker::VM_WORKER;
use openvmm_defs::worker::VmWorkerParameters;
use openvmm_pcat_locator::RomFileLocation;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::driver::SpawnDriver;
use pal_async::local::block_with_io;
use pal_async::task::Task;
use pci_core::PciInterruptPin;
use pcie::root::GenericPcieRootComplex;
use pcie::switch::GenericPcieSwitch;
use scsi_core::ResolveScsiDeviceHandleParams;
use scsidisk::atapi_scsi::AtapiScsiDisk;
use serial_16550_resources::ComPort;
use state_unit::SpawnedUnit;
use state_unit::StateUnits;
use std::collections::VecDeque;
use std::fs::File;
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;
use tpm_resources::TpmVersion;
use virt::ProtoPartition;
use virt::VpIndex;
use virtio::PciInterruptModel;
use virtio::VirtioMmioDevice;
use virtio::VirtioPciDevice;
use virtio::resolve::VirtioResolveInput;
use vm_loader::InitialLoad;
use vm_loader::initial_regs::initial_regs;
use vm_resource::IntoResource;
use vm_resource::Resource;
use vm_resource::ResourceResolver;
use vm_resource::kind::DiskHandleKind;
use vm_resource::kind::KeyboardInputHandleKind;
use vm_resource::kind::MouseInputHandleKind;
use vm_resource::kind::VirtioDeviceHandle;
use vm_resource::kind::VmbusDeviceHandleKind;
use vm_topology::cxl::CfmwsWindowRestrictions;
use vm_topology::memory::MemoryLayout;
use vm_topology::pcie::PcieHostBridge;
use vm_topology::pcie::PcieHostBridgeCxlInfo;
use vm_topology::processor::ProcessorTopology;
#[cfg(guest_arch = "aarch64")]
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::aarch64::Aarch64Topology;
use vm_topology::processor::aarch64::GicVersion;
use vm_topology::processor::x86::X86Topology;
use vmbus_channel::channel::VmbusDevice;
use vmbus_server::HvsockRelayChannel;
use vmbus_server::VmbusServer;
use vmbus_server::hvsock::HvsockRelay;
use vmcore::vm_task::VmTaskDriverSource;
use vmcore::vm_task::thread::ThreadDriverBackend;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use vmcore::vmtime::VmTimeSource;
use vmgs_resources::GuestStateEncryptionPolicy;
use vmgs_resources::VmgsResource;
use vmm_core::acpi_builder::AcpiTablesBuilder;
use vmm_core::acpi_builder::GenericInitiator;
use vmm_core::acpi_builder::SlitInfo;
use vmm_core::device_builder::VpciBusConfig;
use vmm_core::input_distributor::InputDistributor;
use vmm_core::partition_unit::Halt;
use vmm_core::partition_unit::PartitionUnit;
use vmm_core::partition_unit::PartitionUnitParams;
use vmm_core::partition_unit::block_on_vp;
use vmm_core::vmbus_unit::ChannelUnit;
use vmm_core::vmbus_unit::VmbusServerHandle;
use vmm_core::vmbus_unit::offer_vmbus_device_handle_unit;
use vmm_core_defs::HaltReason;
use vmotherboard::BaseChipsetBuilder;
use vmotherboard::BaseChipsetBuilderOutput;
use vmotherboard::ChipsetDeviceHandle;
use vmotherboard::ChipsetDevices;
use vmotherboard::LegacyPciChipsetDeviceHandle;
use vmotherboard::options::BaseChipsetDevices;
use vmotherboard::options::BaseChipsetFoundation;
use vmotherboard::options::BaseChipsetManifest;
use vmotherboard::options::VmChipsetCapabilities;
#[cfg(all(windows, feature = "virt_whp"))]
use vpci::bus::VpciBus;
use watchdog_core::platform::BaseWatchdogPlatform;
use watchdog_core::platform::WatchdogCallback;
use watchdog_core::platform::WatchdogPlatform;
use watchdog_core::resources::StaticWatchdogPlatformResolver;

#[cfg(guest_arch = "x86_64")]
const PM_BASE: u16 = 0x400;
#[cfg(guest_arch = "x86_64")]
const SYSTEM_IRQ_ACPI: u32 = 9;
const VMTIME_UNIT_NAME: &str = "vmtime";
/// The name of the partition unit, whose saved state holds the VPs'.
const PARTITION_UNIT_NAME: &str = "partition";

/// Creates a thread to run low-performance devices on.
pub fn new_device_thread() -> (JoinHandle<()>, DefaultDriver) {
    DefaultPool::spawn_on_thread("basic_device_thread")
}

impl Manifest {
    fn from_config(config: Config) -> Self {
        Self {
            machine_profile: config.machine_profile,
            microvm: config.microvm.into(),
            load_mode: config.load_mode,
            floppy_disks: config.floppy_disks,
            ide_disks: config.ide_disks,
            pcie_root_complexes: config.pcie_root_complexes,
            pcie_ecam_below_4gb: config.pcie_ecam_below_4gb,
            pcie_devices: config.pcie_devices,
            pcie_switches: config.pcie_switches,
            pcie_generic_initiators: config.pcie_generic_initiators,
            vpci_devices: config.vpci_devices,
            hypervisor: config.hypervisor,
            numa: config.numa,
            disable_guest_memory_locking: config.disable_guest_memory_locking,
            processor_topology: config.processor_topology,
            chipset: config.chipset,
            #[cfg(windows)]
            kernel_vmnics: config.kernel_vmnics,
            input: config.input,
            framebuffer: config.framebuffer,
            vga_firmware: config.vga_firmware,
            vtl2_gfx: config.vtl2_gfx,
            virtio_devices: config.virtio_devices,
            vmbus: config.vmbus,
            vtl2_vmbus: config.vtl2_vmbus,
            #[cfg(all(windows, feature = "virt_whp"))]
            vpci_resources: config.vpci_resources,
            vmgs: config.vmgs,
            firmware_event_send: config.firmware_event_send,
            debugger_rpc: config.debugger_rpc,
            vmbus_devices: config.vmbus_devices,
            chipset_devices: config.chipset_devices,
            pci_chipset_devices: config.pci_chipset_devices,
            isa_dma_controller: config.isa_dma_controller,
            chipset_capabilities: config.chipset_capabilities,
            layout: config.layout,
            rtc_delta_milliseconds: config.rtc_delta_milliseconds,
        }
    }
}

/// This is the manifest of devices with resolved resources (handles, channels).
///
/// Currently this is identical to `Config`, but that will change in future
/// updates.
#[derive(MeshPayload)]
pub struct Manifest {
    load_mode: LoadMode,
    floppy_disks: Vec<FloppyDiskConfig>,
    ide_disks: Vec<IdeDeviceConfig>,
    pcie_root_complexes: Vec<PcieRootComplexConfig>,
    pcie_ecam_below_4gb: bool,
    pcie_devices: Vec<PcieDeviceConfig>,
    pcie_switches: Vec<PcieSwitchConfig>,
    pcie_generic_initiators: Vec<openvmm_defs::config::PcieGenericInitiatorConfig>,
    vpci_devices: Vec<VpciDeviceConfig>,
    numa: NumaTopology,
    disable_guest_memory_locking: bool,
    processor_topology: ProcessorTopologyConfig,
    hypervisor: HypervisorConfig,
    chipset: BaseChipsetManifest,
    #[cfg(windows)]
    kernel_vmnics: Vec<openvmm_defs::config::KernelVmNicConfig>,
    input: mesh::Receiver<InputData>,
    framebuffer: Option<framebuffer::Framebuffer>,
    vga_firmware: Option<RomFileLocation>,
    vtl2_gfx: bool,
    virtio_devices: Vec<(VirtioBus, Resource<VirtioDeviceHandle>)>,
    vmbus: Option<VmbusConfig>,
    vtl2_vmbus: Option<VmbusConfig>,
    #[cfg(all(windows, feature = "virt_whp"))]
    vpci_resources: Vec<virt_whp::device::DeviceHandle>,
    vmgs: Option<VmgsResource>,
    firmware_event_send: Option<mesh::Sender<get_resources::ged::FirmwareEvent>>,
    debugger_rpc: Option<mesh::Receiver<vmm_core_defs::debug_rpc::DebugRequest>>,
    vmbus_devices: Vec<(DeviceVtl, Resource<VmbusDeviceHandleKind>)>,
    chipset_devices: Vec<ChipsetDeviceHandle>,
    pci_chipset_devices: Vec<LegacyPciChipsetDeviceHandle>,
    isa_dma_controller: Option<Resource<vm_resource::kind::IsaDmaControllerHandleKind>>,
    chipset_capabilities: VmChipsetCapabilities,
    layout: vmm_core_defs::LayoutConfig,
    rtc_delta_milliseconds: i64,
    machine_profile: MachineProfile,
    microvm: microvm::MicrovmManifest,
}

async fn open_simple_disk(
    resolver: &ResourceResolver,
    disk_type: Resource<DiskHandleKind>,
    read_only: bool,
    driver_source: &VmTaskDriverSource,
) -> anyhow::Result<Disk> {
    let disk = resolver
        .resolve(
            disk_type,
            ResolveDiskParameters {
                read_only,
                driver_source,
            },
        )
        .await?;
    Ok(disk.0)
}

#[derive(MeshPayload)]
pub struct RestartState {
    hypervisor: Resource<HypervisorKind>,
    manifest: Manifest,
    running: bool,
    saved_state: SavedState,
    shared_memory: Option<SharedMemoryBacking>,
    rpc: mesh::Receiver<VmRpc>,
    notify: mesh::Sender<HaltReason>,
}

// Used for locating VM information in a debugger
// Do not use during program execution
static LOADED_VM: DebugPtr<LoadedVm> = DebugPtr::new();

/// The VM worker, used to create and run a VM partition.
pub struct VmWorker {
    vm: LoadedVm,
    rpc: mesh::Receiver<VmRpc>,
    device_thread: JoinHandle<()>,
    /// Restored snapshot handles, dropped when `run` returns after the device thread exits.
    _snapshot_restore_guards: Option<openvmm_defs::worker::SnapshotRestoreGuards>,
}

impl Worker for VmWorker {
    type Parameters = VmWorkerParameters;
    type State = RestartState;
    const ID: WorkerId<Self::Parameters> = VM_WORKER;

    fn new(mut parameters: Self::Parameters) -> anyhow::Result<Self> {
        let worker_construct = openvmm_defs::profile::ProfileSpan::start();
        let restore_params = restore::RestoreParameters::take(&mut parameters)?;
        let microvm_params = microvm::MicrovmParameters::take(&mut parameters)?;
        let (device_thread, device_driver) = new_device_thread();

        let mut manifest = Manifest::from_config(parameters.cfg);
        manifest.microvm.hypervisor_id = parameters.hypervisor.id().to_owned();

        let hypervisor = block_on(ResourceResolver::new().resolve(parameters.hypervisor, ()))
            .context("failed to resolve hypervisor backend")?;

        // A snapshot of a host CPU profile carries the profile's only copy,
        // from which the partition takes its profile.
        #[cfg(guest_arch = "x86_64")]
        if let Some(input) = &restore_params.state.time_abi {
            manifest.microvm.restored_host_profile =
                cpu_profile::restored_host_profile(&input.cpu_profile);
        }

        // A cold boot whose CPU profile this host cannot boot names the host
        // profile where one could boot instead, or says that `auto` fell back
        // to one.
        #[cfg(guest_arch = "x86_64")]
        let hint = {
            let requested = manifest
                .microvm
                .time_abi
                .as_ref()
                .map(|time_abi| (time_abi.cpu_profile.clone(), time_abi.hooks.clone()));
            let restoring = parameters.saved_state.is_some();
            move |err| {
                cpu_profile::hint_cold_boot(
                    err,
                    requested
                        .as_ref()
                        .map(|(cpu_profile, hooks)| (cpu_profile.as_str(), hooks)),
                    restoring,
                )
            }
        };
        #[cfg(not(guest_arch = "x86_64"))]
        let hint = |err: anyhow::Error| err;

        let vm = block_on(InitializedVm::new(
            VmTaskDriverSource::new(ThreadDriverBackend::new(device_driver)),
            hypervisor.0,
            manifest,
            parameters.guest_ram,
        ))
        .map_err(&hint)?;
        let saved_state = parameters
            .saved_state
            .map(|m| m.parse())
            .transpose()
            .context("failed to decode saved state")?;
        microvm_params.check_cold_boot(&vm, saved_state.is_some())?;

        let mut vm =
            block_with_io(|_| vm.load(saved_state, parameters.notify, restore_params.state))
                .map_err(&hint)?;
        vm.snapshot_boundary = microvm_params.snapshot_boundary;

        LOADED_VM.store(&vm);

        worker_construct.complete_milestone("startup", "worker_construct", Default::default());
        Ok(Self {
            vm,
            rpc: parameters.rpc,
            device_thread,
            _snapshot_restore_guards: restore_params.guards,
        })
    }

    fn restart(state: Self::State) -> anyhow::Result<Self> {
        let RestartState {
            hypervisor,
            manifest,
            running,
            saved_state,
            shared_memory,
            rpc,
            notify,
        } = state;
        let (device_thread, device_driver) = new_device_thread();

        let hypervisor = block_on(ResourceResolver::new().resolve(hypervisor, ()))
            .context("failed to resolve hypervisor backend")?;

        let vm = block_on(InitializedVm::new(
            VmTaskDriverSource::new(ThreadDriverBackend::new(device_driver)),
            hypervisor.0,
            manifest,
            shared_memory.map(|smb| GuestRamSource::MapShared(smb.into_mappable().into())),
        ))?;
        pal_async::local::block_on(async {
            let mut vm = vm
                .load(Some(saved_state), notify, Default::default())
                .await?;

            LOADED_VM.store(&vm);

            if running && let Err(err) = vm.resume().await {
                // Tear the VM down, as `run` does, instead of dropping it: the
                // failed start can leave state units running.
                vm.teardown().await;
                return Err(err.context("failed to resume VM after restart"));
            }
            Ok(Self {
                vm,
                rpc,
                device_thread,
                _snapshot_restore_guards: None,
            })
        })
    }

    fn run(self, worker_rpc: mesh::Receiver<WorkerRpc<Self::State>>) -> anyhow::Result<()> {
        DefaultPool::run_with(async |driver| {
            let driver = driver;
            self.vm.run(&driver, self.rpc, worker_rpc).await
        });
        self.device_thread.join().unwrap();
        Ok(())
    }
}

/// Resolved per-instance IOMMU resources for the VM, keyed by IOMMU type.
///
/// A VM has at most one IOMMU type, so the resolved resources are stored as a
/// single enum rather than three mutually-exclusive fields.
enum ResolvedIommu {
    /// No IOMMU is configured.
    None,
    /// Arm SMMUv3 resources, one per instance.
    #[cfg(guest_arch = "aarch64")]
    Smmu(smmu_wiring::ResolvedSmmu),
    /// AMD IOMMU resources, one per instance.
    #[cfg(guest_arch = "x86_64")]
    AmdVi(Vec<amd_iommu_wiring::ResolvedIommuResources>),
    /// Intel VT-d resources, one per unit.
    #[cfg(guest_arch = "x86_64")]
    IntelVtd(Vec<intel_vtd_wiring::ResolvedVtdResources>),
}

/// Instantiated IOMMU devices for the VM, keyed by IOMMU type.
///
/// A VM has at most one IOMMU type, so the setup results (ACPI configs plus
/// per-RC shared state) are held as a single enum rather than as separate
/// mutually-exclusive fields.
enum IommuDevices {
    /// No IOMMU is configured.
    None,
    /// Arm SMMUv3 devices.
    #[cfg(guest_arch = "aarch64")]
    Smmu(smmu_wiring::SmmuDevicesResult),
    /// AMD IOMMU devices.
    #[cfg(guest_arch = "x86_64")]
    AmdVi(amd_iommu_wiring::IommuDevicesResult),
    /// Intel VT-d devices.
    #[cfg(guest_arch = "x86_64")]
    IntelVtd(intel_vtd_wiring::VtdDevicesResult),
}

/// A VM that has been initialized but not yet loaded (i.e. the saved state is
/// not yet available).
pub(crate) struct InitializedVm {
    partition: Arc<dyn HvlitePartition>,
    vps: Vec<Box<dyn BindHvliteVp>>,
    vmtime_keeper: VmTimeKeeper,
    vmtime_source: VmTimeSource,
    memory_manager: GuestMemoryManager,
    gm: GuestMemory,
    cfg: Manifest,
    mem_layout: MemoryLayout,
    resolved_pcie_root_complex_ranges: Vec<ResolvedPcieRootComplexRanges>,
    virtio_mmio_devices: Vec<VirtioMmioResource>,
    pcie_hotplug_mmio: Option<MemoryRange>,
    chipset_mmio: ChipsetMmioRanges,
    vtl2_framebuffer_gpa_base: Option<u64>,
    resolved_iommu: ResolvedIommu,
    #[cfg(guest_arch = "aarch64")]
    acpi_pcie_hotplug_intids: Vec<u32>,
    processor_topology: ProcessorTopology,
    igvm_file: Option<IgvmFile>,
    driver_source: VmTaskDriverSource,
    /// The time ABI of the partition, when it uses the time ABI.
    #[cfg(guest_arch = "x86_64")]
    time_abi_partition: Option<time_abi::PartitionTimeAbi>,
}

trait ExtractTopologyConfig {
    fn to_config(&self) -> ProcessorTopologyConfig;
}

impl ExtractTopologyConfig for ProcessorTopology<X86Topology> {
    fn to_config(&self) -> ProcessorTopologyConfig {
        ProcessorTopologyConfig {
            proc_count: self.vp_count(),
            vps_per_socket: Some(self.reserved_vps_per_socket()),
            enable_smt: Some(self.smt_enabled()),
            arch: Some(ArchTopologyConfig::X86(X86TopologyConfig {
                apic_id_offset: self.vp_arch(VpIndex::BSP).apic_id,
                x2apic: match self.apic_mode() {
                    vm_topology::processor::x86::ApicMode::XApic => X2ApicConfig::Unsupported,
                    vm_topology::processor::x86::ApicMode::X2ApicSupported => {
                        X2ApicConfig::Supported
                    }
                    vm_topology::processor::x86::ApicMode::X2ApicEnabled => X2ApicConfig::Enabled,
                },
            })),
        }
    }
}

#[cfg(guest_arch = "x86_64")]
struct X86TopologyResult {
    processor_topology: ProcessorTopology<X86Topology>,
}

#[cfg(guest_arch = "x86_64")]
fn build_x86_topology(
    config: &ProcessorTopologyConfig,
    machine_profile: MachineProfile,
) -> anyhow::Result<X86TopologyResult> {
    use vm_topology::processor::x86::X2ApicState;

    let arch = match &config.arch {
        None => Default::default(),
        Some(ArchTopologyConfig::X86(arch)) => arch.clone(),
        _ => anyhow::bail!("invalid architecture config"),
    };
    let mut builder = microvm::x86_topology_builder(machine_profile)?;
    builder.apic_id_offset(arch.apic_id_offset);
    if let Some(smt) = config.enable_smt {
        builder.smt_enabled(smt);
    }
    if let Some(count) = config.vps_per_socket {
        builder.vps_per_socket(count);
    }
    let x2apic = match arch.x2apic {
        X2ApicConfig::Auto => {
            // FUTURE: query the hypervisor for a recommendation.
            X2ApicState::Supported
        }
        X2ApicConfig::Supported => X2ApicState::Supported,
        X2ApicConfig::Unsupported => X2ApicState::Unsupported,
        X2ApicConfig::Enabled => X2ApicState::Enabled,
    };
    builder.x2apic(x2apic);
    Ok(X86TopologyResult {
        processor_topology: builder.build(config.proc_count)?,
    })
}

impl ExtractTopologyConfig for ProcessorTopology<Aarch64Topology> {
    fn to_config(&self) -> ProcessorTopologyConfig {
        ProcessorTopologyConfig {
            proc_count: self.vp_count(),
            vps_per_socket: Some(self.reserved_vps_per_socket()),
            enable_smt: Some(self.smt_enabled()),
            arch: Some(ArchTopologyConfig::Aarch64(Aarch64TopologyConfig {
                gic_config: Some(match self.gic_version() {
                    GicVersion::V3 {
                        redistributors_base,
                    } => GicConfig::V3(Some(openvmm_defs::config::GicV3Config {
                        gic_distributor_base: self.gic_distributor_base(),
                        gic_redistributors_base: redistributors_base,
                    })),
                    GicVersion::V2 { cpu_interface_base } => {
                        GicConfig::V2(Some(openvmm_defs::config::GicV2Config {
                            gic_distributor_base: self.gic_distributor_base(),
                            cpu_interface_base,
                        }))
                    }
                }),
                pmu_gsiv: match self.pmu_gsiv() {
                    Some(gsiv) => PmuGsivConfig::Gsiv(gsiv),
                    None => PmuGsivConfig::Disabled,
                },
                gic_msi: Default::default(),
            })),
        }
    }
}

#[cfg(guest_arch = "aarch64")]
struct Aarch64TopologyResult {
    processor_topology: ProcessorTopology<Aarch64Topology>,
    spi_layout: super::spi_layout::ResolvedSpiLayout,
}

#[cfg(guest_arch = "aarch64")]
fn build_aarch64_topology(
    config: &ProcessorTopologyConfig,
    platform_info: &virt::PlatformInfo,
    smmu_count: usize,
    virtio_mmio_count: u32,
    acpi_hotplug_port_count: u32,
) -> anyhow::Result<Aarch64TopologyResult> {
    use openvmm_defs::config::GicMsiConfig;
    use vm_topology::processor::aarch64::Aarch64PlatformConfig;
    use vm_topology::processor::aarch64::GicItsInfo;
    use vm_topology::processor::aarch64::GicMsiController;
    use vm_topology::processor::aarch64::GicV2mInfo;

    const DEFAULT_GIC_V2M_SPI_COUNT: u32 = 64;

    let arch = match &config.arch {
        None => Default::default(),
        Some(ArchTopologyConfig::Aarch64(arch)) => arch.clone(),
        _ => anyhow::bail!("invalid architecture config"),
    };

    let pmu_gsiv = match arch.pmu_gsiv {
        PmuGsivConfig::Disabled => None,
        PmuGsivConfig::Gsiv(gsiv) => Some(gsiv),
        PmuGsivConfig::Platform => platform_info.platform_gsiv,
    };

    // TODO: When this value is supported on all platforms, we should change
    // the arch config to not be an option. For now, warn since the ARM VBSA
    // expects this to be available.
    if pmu_gsiv.is_none() {
        tracing::warn!("PMU GSIV is not set");
    }

    let (gic_distributor_base, gic_version) = match &arch.gic_config {
        Some(GicConfig::V3(config)) => {
            let dist = config
                .as_ref()
                .map(|c| c.gic_distributor_base)
                .unwrap_or(openvmm_defs::config::DEFAULT_GIC_DISTRIBUTOR_BASE);
            let redist = config
                .as_ref()
                .map(|c| c.gic_redistributors_base)
                .unwrap_or(openvmm_defs::config::DEFAULT_GIC_REDISTRIBUTORS_BASE);
            (
                dist,
                GicVersion::V3 {
                    redistributors_base: redist,
                },
            )
        }
        Some(GicConfig::V2(config)) => {
            let dist = config
                .as_ref()
                .map(|c| c.gic_distributor_base)
                .unwrap_or(openvmm_defs::config::DEFAULT_GIC_DISTRIBUTOR_BASE);
            let cpu_if = config
                .as_ref()
                .map(|c| c.cpu_interface_base)
                .unwrap_or(openvmm_defs::config::DEFAULT_GIC_REDISTRIBUTORS_BASE);
            (
                dist,
                GicVersion::V2 {
                    cpu_interface_base: cpu_if,
                },
            )
        }
        None => {
            // No explicit GIC config — use the hypervisor's detected version
            // with default addresses.
            let dist = openvmm_defs::config::DEFAULT_GIC_DISTRIBUTOR_BASE;
            let second = openvmm_defs::config::DEFAULT_GIC_REDISTRIBUTORS_BASE;
            if platform_info.supports_gic_v3 {
                (
                    dist,
                    GicVersion::V3 {
                        redistributors_base: second,
                    },
                )
            } else {
                (
                    dist,
                    GicVersion::V2 {
                        cpu_interface_base: second,
                    },
                )
            }
        }
    };

    // Resolve ITS vs v2m and determine v2m SPI count.
    let is_gicv2 = matches!(gic_version, GicVersion::V2 { .. });
    let v2m_spi_count = match &arch.gic_msi {
        GicMsiConfig::Auto if platform_info.supports_its && !is_gicv2 => None,
        GicMsiConfig::Auto => Some(DEFAULT_GIC_V2M_SPI_COUNT),
        GicMsiConfig::Its => {
            if is_gicv2 {
                anyhow::bail!("ITS is incompatible with GICv2");
            }
            if !platform_info.supports_its {
                anyhow::bail!("ITS requested but the hypervisor does not support it");
            }
            None
        }
        GicMsiConfig::V2m { spi_count } => Some(spi_count.unwrap_or(DEFAULT_GIC_V2M_SPI_COUNT)),
    };

    // Resolve SPI layout — all SPI allocations in one deterministic pass.
    let gic_nr_irqs = openvmm_defs::config::DEFAULT_GIC_NR_IRQS;
    let spi_layout = super::spi_layout::resolve_spi_layout(&super::spi_layout::SpiLayoutInput {
        gic_nr_irqs,
        v2m_spi_count,
        smmu_count,
        virtio_mmio_count,
        acpi_hotplug_port_count,
    })?;
    anyhow::ensure!(
        !spi_layout
            .pcie_hotplug_intids
            .iter()
            .any(|&intid| pmu_gsiv == Some(intid)),
        "ACPI PCIe hotplug and the PMU cannot share a GIC interrupt"
    );

    // Build the GIC MSI controller from resolved SPIs.
    let gic_msi = if let Some(count) = v2m_spi_count {
        GicMsiController::V2m(GicV2mInfo {
            frame_base: openvmm_defs::config::DEFAULT_GIC_V2M_MSI_FRAME_BASE,
            spi_base: spi_layout
                .v2m_spi_base
                .expect("v2m base must be allocated when v2m_spi_count is Some"),
            spi_count: count,
        })
    } else {
        GicMsiController::Its(GicItsInfo {
            its_base: openvmm_defs::config::DEFAULT_GIC_ITS_BASE,
        })
    };

    let platform = Aarch64PlatformConfig {
        gic_distributor_base,
        gic_version,
        gic_msi,
        pmu_gsiv,
        virt_timer_ppi: openvmm_defs::config::DEFAULT_VIRT_TIMER_PPI,
        gic_nr_irqs,
    };

    let mut builder = TopologyBuilder::new_aarch64(platform);
    if let Some(smt) = config.enable_smt {
        builder.smt_enabled(smt);
    }
    if let Some(count) = config.vps_per_socket {
        builder.vps_per_socket(count);
    } else {
        builder.vps_per_socket(config.proc_count);
    }
    Ok(Aarch64TopologyResult {
        processor_topology: builder.build(config.proc_count)?,
        spi_layout,
    })
}

#[cfg(guest_arch = "aarch64")]
fn resolve_device_assignment_msi_iova_range(
    policy: virt::DeviceAssignmentMsiIova,
) -> Option<MemoryRange> {
    match policy {
        virt::DeviceAssignmentMsiIova::Unsupported => None,
        virt::DeviceAssignmentMsiIova::Fixed(range) => Some(range),
        virt::DeviceAssignmentMsiIova::Configurable => {
            Some(openvmm_defs::config::DEFAULT_DEVICE_ASSIGNMENT_MSI_IOVA_RANGE)
        }
    }
}

fn resolve_proto_partition_isolation(
    isolation: virt::IsolationType,
    load_mode: &LoadMode,
    igvm_file: Option<&IgvmFile>,
) -> anyhow::Result<virt::ProtoPartitionIsolation> {
    Ok(match isolation {
        virt::IsolationType::None => virt::ProtoPartitionIsolation::None,
        virt::IsolationType::Vbs => virt::ProtoPartitionIsolation::Vbs,
        virt::IsolationType::Tdx => virt::ProtoPartitionIsolation::Tdx,
        virt::IsolationType::Cca => virt::ProtoPartitionIsolation::Cca,
        virt::IsolationType::Snp => {
            let config = match load_mode {
                LoadMode::Linux {
                    isolation:
                        openvmm_defs::config::LinuxIsolationConfig::Snp {
                            restricted_injection,
                        },
                    ..
                } => virt::SnpPartitionConfig::DirectBoot {
                    restricted_injection: *restricted_injection,
                },
                LoadMode::Igvm { .. } => virt::SnpPartitionConfig::Igvm(Box::new(
                    super::vm_loaders::igvm::snp_isolation_config(
                        igvm_file.context("missing parsed SNP IGVM file")?,
                    )
                    .context("reading IGVM SNP configuration failed")?,
                )),
                _ => anyhow::bail!(
                    "SNP isolation requires SNP Linux direct-boot configuration or an IGVM"
                ),
            };
            virt::ProtoPartitionIsolation::Snp(config)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn linux_load_mode(isolation: openvmm_defs::config::LinuxIsolationConfig) -> LoadMode {
        LoadMode::Linux {
            kernel: File::open(std::env::current_exe().unwrap()).unwrap(),
            initrd: None,
            cmdline: String::new(),
            enable_serial: false,
            isolation,
            boot_mode: openvmm_defs::config::LinuxDirectBootMode::Acpi,
            smbios: Box::default(),
        }
    }

    #[test]
    fn direct_boot_injection_is_available_before_partition_creation() {
        for restricted_injection in [false, true] {
            let load_mode = linux_load_mode(openvmm_defs::config::LinuxIsolationConfig::Snp {
                restricted_injection,
            });
            assert_eq!(
                resolve_proto_partition_isolation(virt::IsolationType::Snp, &load_mode, None)
                    .unwrap(),
                virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                    restricted_injection,
                }),
            );
        }
    }

    #[test]
    fn snp_requires_explicit_boot_configuration() {
        for load_mode in [
            LoadMode::None,
            linux_load_mode(openvmm_defs::config::LinuxIsolationConfig::None),
        ] {
            assert!(
                resolve_proto_partition_isolation(virt::IsolationType::Snp, &load_mode, None)
                    .is_err()
            );
        }
    }

    #[test]
    fn non_snp_partition_isolation_does_not_require_snp_configuration() {
        for (isolation, expected) in [
            (
                virt::IsolationType::None,
                virt::ProtoPartitionIsolation::None,
            ),
            (virt::IsolationType::Vbs, virt::ProtoPartitionIsolation::Vbs),
            (virt::IsolationType::Tdx, virt::ProtoPartitionIsolation::Tdx),
            (virt::IsolationType::Cca, virt::ProtoPartitionIsolation::Cca),
        ] {
            assert_eq!(
                resolve_proto_partition_isolation(isolation, &LoadMode::None, None).unwrap(),
                expected,
            );
        }
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn fixed_device_assignment_msi_iova_range_is_preserved() {
        let range = MemoryRange::new(0x0800_0000..0x0810_0000);
        assert_eq!(
            resolve_device_assignment_msi_iova_range(virt::DeviceAssignmentMsiIova::Fixed(range)),
            Some(range)
        );
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn configurable_device_assignment_msi_iova_range_uses_openvmm_default() {
        assert_eq!(
            resolve_device_assignment_msi_iova_range(virt::DeviceAssignmentMsiIova::Configurable),
            Some(openvmm_defs::config::DEFAULT_DEVICE_ASSIGNMENT_MSI_IOVA_RANGE)
        );
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn unsupported_device_assignment_msi_iova_has_no_range() {
        assert_eq!(
            resolve_device_assignment_msi_iova_range(virt::DeviceAssignmentMsiIova::Unsupported),
            None
        );
    }
}

/// A VM that has been loaded and can be run.
///
/// Most new state should be added to [`LoadedVmInner`].
pub(crate) struct LoadedVm {
    state_units: StateUnits,
    inner: LoadedVmInner,
    running: bool,
    snapshot_restore: restore::SnapshotRestore,
    snapshot_boundary: microvm::SnapshotBoundary,
}

struct DynamicVpciDeviceEntry {
    instance_id: guid::Guid,
    device: vmm_core::device_builder::DynamicVpciDevice,
}

/// Most of the VM state for [`LoadedVm`], excluding things that are necessary
/// for state machine transitions.
struct LoadedVmInner {
    driver_source: VmTaskDriverSource,
    resolver: ResourceResolver,
    partition_unit: PartitionUnit,
    partition: Arc<dyn HvlitePartition>,
    chipset_devices: ChipsetDevices,
    _vmtime: SpawnedUnit<VmTimeKeeper>,
    /// The time ABI state, when the partition uses the time ABI in its
    /// raw-TSC mode.
    #[cfg(guest_arch = "x86_64")]
    time_abi: Option<time_abi::TimeAbiState>,
    /// The reference-time state, when the partition uses the time ABI in its
    /// reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    reference_time: Option<time_abi::ReferenceTimeState>,
    memory_manager: GuestMemoryManager,
    gm: GuestMemory,
    vtl0_hvsock_relay: Option<HvsockRelay>,
    vtl2_hvsock_relay: Option<HvsockRelay>,
    vmbus_server: Option<VmbusServerHandle>,
    vtl2_vmbus_server: Option<VmbusServerHandle>,
    #[cfg(windows)]
    _vmbus_proxy: Option<vmbus_server::ProxyIntegration>,
    #[cfg(windows)]
    _kernel_vmnics: Vec<vmswitch::kernel::KernelVmNic>,
    numa_cfg: NumaTopology,
    mem_layout: MemoryLayout,
    processor_topology: ProcessorTopology,
    hypervisor_cfg: HypervisorConfig,
    disable_guest_memory_locking: bool,
    vmbus_redirect: bool,
    vmbus_devices: Vec<SpawnedUnit<ChannelUnit<dyn VmbusDevice>>>,

    input_distributor: SpawnedUnit<InputDistributor>,
    vtl2_framebuffer_gpa_base: Option<u64>,

    chipset_cfg: BaseChipsetManifest,
    chipset_capabilities: VmChipsetCapabilities,
    dt_uarts: Vec<UartId>,
    virtio_mmio_devices: Vec<VirtioMmioResource>,
    /// Resolved chipset MMIO ranges.
    chipset_mmio: ChipsetMmioRanges,
    /// ((device, function), interrupt)
    #[cfg_attr(not(guest_arch = "x86_64"), expect(dead_code))]
    pci_legacy_interrupts: Vec<((u8, Option<u8>), u32)>,
    firmware_event_send: Option<mesh::Sender<get_resources::ged::FirmwareEvent>>,

    machine_profile: MachineProfile,
    load_mode: LoadMode,
    igvm_file: Option<IgvmFile>,
    next_igvm_file: Option<IgvmFile>,
    _vmgs_task: Option<Task<()>>,
    vmgs_client_inspect_handle: Option<vmgs_broker::VmgsClient>,

    /// VFIO container manager inspect handle (Linux only).
    #[cfg(target_os = "linux")]
    vfio_inspect: Option<vfio_assigned_device::manager::VfioManagerClient>,
    /// VFIO cdev + iommufd manager inspect handle (Linux only).
    #[cfg(target_os = "linux")]
    vfio_cdev_inspect: Option<vfio_assigned_device::manager::VfioCdevManagerClient>,

    // relay halt messages to the client, which decides what to do about them.
    halt_recv: mesh::Receiver<HaltReason>,
    client_notify_send: mesh::Sender<HaltReason>,
    chipset: Arc<vmotherboard::Chipset>,
    /// Instantiated IOMMU devices (ACPI configs + per-RC shared state),
    /// keyed by IOMMU type. `IommuDevices::None` when no IOMMU is configured.
    iommu_devices: IommuDevices,
    /// IOAPIC PCIe Requester ID when x86 IOMMU interrupt remapping is active.
    /// For AMD this is threaded into IVRS at firmware-load time; for Intel
    /// the matching DMAR device scope is carried by the per-unit ACPI config.
    #[cfg(guest_arch = "x86_64")]
    ioapic_iommu_rid: Option<u16>,
    pcie_host_bridges: Vec<PcieHostBridge>,
    pcie_root_complexes: Vec<Arc<closeable_mutex::CloseableMutex<GenericPcieRootComplex>>>,
    acpi_pcie_hotplug: Vec<acpi_pcie::AcpiPcieHotplug>,
    acpi_pcie_ejected: Option<mesh::Receiver<acpi_pcie::EjectCompletion>>,
    /// Sources for SRAT generic-initiator entries, one per
    /// [`PcieGenericInitiatorConfig`](openvmm_defs::config::PcieGenericInitiatorConfig).
    /// Each holds the port's live bus-range handle, read at ACPI-build time
    /// (after PCI resource assignment) to derive the device bus.
    generic_initiator_sources: Vec<GenericInitiatorSource>,
    pcie_hotplug_devices: Vec<(
        String,
        vmotherboard::DynamicDeviceUnit,
        Arc<closeable_mutex::CloseableMutex<chipset_device_resources::ErasedChipsetDevice>>,
    )>,
    dynamic_vpci_devices: Vec<DynamicVpciDeviceEntry>,
}

/// Helper to determine the x86 IOMMU shared state for a given root complex.
///
/// At most one of AMD IOMMU and Intel VT-d will be active (they are mutually
/// exclusive). Returns `None` when no IOMMU covers `rc_idx`.
#[cfg(guest_arch = "x86_64")]
fn x86_iommu_for_rc(
    iommu_devices: &IommuDevices,
    rc_idx: usize,
) -> Option<pcie_wiring::X86IommuSharedState<'_>> {
    match iommu_devices {
        IommuDevices::AmdVi(devices) => devices
            .shared_states
            .get(rc_idx)
            .and_then(|s| s.as_ref())
            .map(pcie_wiring::X86IommuSharedState::AmdVi),
        IommuDevices::IntelVtd(devices) => devices
            .shared_states
            .get(rc_idx)
            .and_then(|s| s.as_ref())
            .map(pcie_wiring::X86IommuSharedState::IntelVtd),
        IommuDevices::None => None,
    }
}

/// Helper to determine the SMMU shared state for a given root complex.
///
/// Returns `None` when no SMMU covers `rc_idx`.
#[cfg(guest_arch = "aarch64")]
fn smmu_for_rc(iommu_devices: &IommuDevices, rc_idx: usize) -> Option<&Arc<smmu::SmmuSharedState>> {
    match iommu_devices {
        IommuDevices::Smmu(devices) => devices.shared_states.get(rc_idx).and_then(|s| s.as_ref()),
        IommuDevices::None => None,
    }
}

fn convert_vtl2_config(
    vtl2_cfg: Option<&Vtl2Config>,
    load_mode: &LoadMode,
    igvm_file: Option<&IgvmFile>,
) -> anyhow::Result<Option<virt::Vtl2Config>> {
    let vtl2_cfg = match vtl2_cfg {
        Some(cfg) => cfg,
        None => return Ok(None),
    };

    let late_map_vtl0_memory = match vtl2_cfg.late_map_vtl0_memory {
        Some(policy) => {
            use super::vm_loaders::igvm::vtl2_memory_info;
            use virt::LateMapVtl0AllowedRanges;
            let igvm_file = igvm_file.context("vtl2 configured but not loading from igvm")?;

            let allowed_ranges = if let LoadMode::Igvm {
                vtl2_base_address, ..
            } = load_mode
            {
                let range = vtl2_memory_info(igvm_file).context("invalid igvm file")?;
                match vtl2_base_address {
                    Vtl2BaseAddressType::File => {
                        // Allowed range is the file range as-is.
                        LateMapVtl0AllowedRanges::Ranges(vec![range])
                    }
                    Vtl2BaseAddressType::Absolute(base) => {
                        // This file must support relocations.
                        if !crate::worker::vm_loaders::igvm::supports_relocations(igvm_file) {
                            anyhow::bail!(
                                "vtl2 base address is absolute but igvm file does not support relocations"
                            );
                        }

                        // Use the size, but the base is the requested load
                        // base.
                        let allowed =
                            MemoryRange::try_new(*base..base.wrapping_add(range.len()))
                                .with_context(|| format!("invalid vtl2 absolute base {base:#x}"))?;
                        LateMapVtl0AllowedRanges::Ranges(vec![allowed])
                    }
                    Vtl2BaseAddressType::MemoryLayout { .. } => {
                        LateMapVtl0AllowedRanges::MemoryLayout
                    }
                    Vtl2BaseAddressType::Vtl2Allocate { .. } => {
                        // When VTL2 is doing allocation, we do not know which
                        // ranges we should disallow late map access of.
                        anyhow::bail!(
                            "late map vtl0 memory is not supported when VTL2 is doing self allocation of ram"
                        );
                    }
                }
            } else {
                anyhow::bail!("vtl2 configured but not loading from igvm");
            };

            Some(virt::LateMapVtl0MemoryConfig {
                allowed_ranges,
                policy: policy.into(),
            })
        }
        None => None,
    };

    let config = virt::Vtl2Config {
        late_map_vtl0_memory,
    };

    Ok(Some(config))
}

/// A source for an SRAT generic-initiator entry.
///
/// A generic-initiator entry declares that the device directly behind a named
/// port (device 0, function 0 on the port's secondary bus) is a generic
/// initiator for NUMA node `N`. This attaches passthrough device memory (e.g.
/// an NVIDIA Grace GPU's coherent aperture) to a CPU-less NUMA node so the
/// guest driver can online it.
///
/// Rather than predict the device's bus number, this holds the port's live
/// [`AssignedBusRange`](pci_core::bus_range::AssignedBusRange) handle — the
/// same atomic the config-space emulator updates when bridge bus-number
/// registers are written. The secondary bus is read from it at ACPI-build time,
/// after PCI resource assignment has run.
struct GenericInitiatorSource {
    /// Shared bus-range handle of the port the device sits behind.
    bus_range: pci_core::bus_range::AssignedBusRange,
    /// PCI segment of the root complex.
    segment: u16,
    /// Proximity domain (NUMA node) the device is a generic initiator for.
    vnode: u32,
}

impl InitializedVm {
    /// Creates and initializes a VM using the given backend.
    async fn new(
        driver_source: VmTaskDriverSource,
        create_vm: crate::hypervisor_backend::CreateVmFn,
        cfg: Manifest,
        guest_ram: Option<GuestRamSource>,
    ) -> anyhow::Result<Self> {
        create_vm(driver_source, cfg, guest_ram).await
    }

    /// Creates and initializes a VM with the given hypervisor backend.
    ///
    /// This is the main monomorphization point — callers provide a concrete
    /// `virt::Hypervisor` implementation. Called from the blanket impl of
    /// [`HypervisorBackend`](crate::hypervisor_backend::HypervisorBackend).
    pub(crate) async fn new_with_hypervisor<P, H>(
        driver_source: VmTaskDriverSource,
        hypervisor: &mut H,
        #[cfg_attr(not(guest_arch = "aarch64"), expect(unused_variables))]
        platform_info: virt::PlatformInfo,
        cfg: Manifest,
        guest_ram: Option<GuestRamSource>,
    ) -> anyhow::Result<Self>
    where
        H: virt::Hypervisor<Partition = P>,
        P: 'static + HvlitePartition,
    {
        let acpi_hotplug_port_count =
            pcie_topology::acpi_hotplug_port_count(&cfg.pcie_root_complexes, &cfg.pcie_switches)?;
        let node_mem_sizes: Vec<u64> = cfg
            .numa
            .nodes
            .iter()
            .map(|n| n.mem.as_ref().map_or(0, |m| m.mem_size))
            .collect();

        // A time ABI snapshot records how long before the capture anchor VM
        // time stopped, measured on the anchor's host monotonic clock.
        #[cfg(guest_arch = "x86_64")]
        let vmtime_keeper =
            if cfg.machine_profile == MachineProfile::Microvm && cfg.microvm.time_abi.is_some() {
                VmTimeKeeper::with_stop_clock(
                    &driver_source.simple(),
                    VmTime::from_100ns(0),
                    time_abi::host_monotonic_ns,
                )
            } else {
                VmTimeKeeper::new(&driver_source.simple(), VmTime::from_100ns(0))
            };
        #[cfg(not(guest_arch = "x86_64"))]
        let vmtime_keeper = VmTimeKeeper::new(&driver_source.simple(), VmTime::from_100ns(0));
        let vmtime_source = vmtime_keeper
            .builder()
            .build(&driver_source.simple())
            .await
            .unwrap();

        let partition_isolation = cfg
            .hypervisor
            .with_isolation
            .map(Into::into)
            .unwrap_or(virt::IsolationType::None);
        let snp_host_data = match cfg.hypervisor.with_isolation {
            Some(openvmm_defs::config::IsolationType::Snp { host_data }) => host_data,
            _ => None,
        };
        // Pre-parse the IGVM file early so the backend can consume opaque
        // isolation metadata before it creates memory regions or VPs.
        let igvm_file = if let LoadMode::Igvm { file, .. } = &cfg.load_mode {
            let igvm_file = super::vm_loaders::igvm::read_igvm_file(
                file,
                super::vm_loaders::igvm::igvm_isolation_type(partition_isolation),
            )
            .context("reading igvm file failed")?;
            Some(igvm_file)
        } else {
            None
        };
        let mut proto_partition_isolation = resolve_proto_partition_isolation(
            partition_isolation,
            &cfg.load_mode,
            igvm_file.as_ref(),
        )?;
        if let virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(config)) =
            &mut proto_partition_isolation
        {
            config.host_data = snp_host_data;
        }

        let hv_config = if cfg.hypervisor.with_hv {
            let allow_device_assignment = cfg_select! {
                all(windows, feature = "virt_whp") => !cfg.vpci_resources.is_empty(),
                _ => false,
            };

            Some(virt::HvConfig {
                allow_device_assignment,
                vtl2: convert_vtl2_config(
                    cfg.hypervisor.with_vtl2.as_ref(),
                    &cfg.load_mode,
                    igvm_file.as_ref(),
                )?,
            })
        } else if microvm::uses_reference_time(&cfg) {
            // The time ABI's reference-time mode gives a microVM the Hyper-V
            // guest interface, which the mode's partition profile restricts.
            Some(virt::HvConfig {
                allow_device_assignment: false,
                vtl2: None,
            })
        } else {
            None
        };

        let virtio_mmio_count = cfg
            .virtio_devices
            .iter()
            .filter(|(bus, _)| matches!(bus, VirtioBus::Mmio))
            .count();
        anyhow::ensure!(
            virtio_mmio_count <= 4096,
            "at most 4096 virtio-MMIO devices can be enumerated in ACPI"
        );

        cfg_select! {
            guest_arch = "aarch64" => {
                let (mut processor_topology, spi_layout) = {
                    let smmu_count = cfg
                        .pcie_root_complexes
                        .iter()
                        .filter(|rc| matches!(rc.iommu, Some(PcieIommuConfig::Smmu { .. })))
                        .count();
                    let result = build_aarch64_topology(
                        &cfg.processor_topology,
                        &platform_info,
                        smmu_count,
                        virtio_mmio_count as u32,
                        acpi_hotplug_port_count,
                    )?;
                    (result.processor_topology, result.spi_layout)
                };
            }
            guest_arch = "x86_64" => {
                let mut processor_topology = {
                    let result = build_x86_topology(&cfg.processor_topology, cfg.machine_profile)?;
                    result.processor_topology
                };
            }
        }

        // Validate NUMA topology and resolve VP-to-vnode assignments.
        let vp_to_vnode = super::numa::resolve_numa_vp_assignment(
            &cfg.numa,
            cfg.processor_topology.proc_count,
            processor_topology.vps_per_socket(),
        )
        .context("invalid NUMA topology")?;
        processor_topology.set_vnodes(&vp_to_vnode);

        // Validate that NUMA node references in the PCIe topology point at
        // nodes that actually exist.
        let num_nodes = cfg.numa.nodes.len() as u32;
        for rc in &cfg.pcie_root_complexes {
            if let Some(vnode) = rc.vnode
                && vnode >= num_nodes
            {
                anyhow::bail!(
                    "PCIe root complex '{}' references NUMA node {vnode} which does not exist (num_nodes={num_nodes})",
                    rc.name
                );
            }
        }

        // A backend must explicitly recognize an optional feature; requesting
        // one it does not recognize fails here rather than being silently
        // ignored during partition creation.
        if cfg.hypervisor.nested_virt && !hypervisor.recognizes_nested_virt() {
            anyhow::bail!("the selected hypervisor does not support nested virtualization");
        }

        #[cfg(guest_arch = "aarch64")]
        let device_assignment_msi_iova_range =
            resolve_device_assignment_msi_iova_range(platform_info.device_assignment_msi_iova);
        let lazy_memory_registration =
            microvm::uses_lazy_memory_registration(&cfg, guest_ram.as_ref());
        let user_mode_memory_faults = !lazy_memory_registration;

        #[cfg(guest_arch = "x86_64")]
        let (time_abi_partition, time_abi_config, cpu_profile_config) = match &cfg.microvm.time_abi
        {
            Some(parameters) if cfg.machine_profile == MachineProfile::Microvm => {
                let profile = cpu_profile::select_cpu_profile(
                    &parameters.cpu_profile,
                    &cfg.microvm.hypervisor_id,
                    cfg.microvm.restored_host_profile.as_ref(),
                    &parameters.hooks,
                )?;
                let (mode, time_abi_config, hypervisor_leaves) = time_abi::partition_mode(
                    parameters.reference_time,
                    processor_topology.vp_count(),
                );
                let effective_cpuid = Arc::new(virt::cpu_profile::cpuid::effective_cpuid(
                    &profile,
                    &processor_topology,
                    &hypervisor_leaves,
                )?);
                let cpu_profile_config =
                    cpu_profile::cpu_profile_config(&profile, &effective_cpuid);
                (
                    Some(time_abi::PartitionTimeAbi {
                        mode,
                        profile,
                        effective_cpuid,
                    }),
                    Some(time_abi_config),
                    Some(cpu_profile_config),
                )
            }
            _ => (None, None, None),
        };

        let partition_prototype = openvmm_defs::profile::ProfileSpan::start();
        let proto = hypervisor
            .new_partition(virt::ProtoPartitionConfig {
                processor_topology: &processor_topology,
                hv_config,
                vmtime: &vmtime_source,
                isolation: proto_partition_isolation,
                nested_virt: cfg.hypervisor.nested_virt,
                #[cfg(guest_arch = "aarch64")]
                device_assignment_msi_iova_range,
                user_mode_memory_faults,
                lazy_memory_registration,
                #[cfg(guest_arch = "x86_64")]
                time_abi: time_abi_config,
                #[cfg(guest_arch = "x86_64")]
                cpu_profile: cpu_profile_config,
            })
            .context("failed to create the prototype partition")?;
        partition_prototype.complete("startup", "partition_prototype", Default::default());

        let physical_address_size = proto.max_physical_address_size();

        // Whether the partition delivers guest memory-access faults to the VMM
        // so the memory backing can resolve them on demand (soft large pages,
        // lazy commit).
        let supports_memory_fault_resolution = proto.supports_memory_fault_resolution();

        // Determine if a special vtl2 memory allocation should be used.
        let vtl2_layout = if let LoadMode::Igvm {
            vtl2_base_address, ..
        } = &cfg.load_mode
        {
            match vtl2_base_address {
                Vtl2BaseAddressType::File
                | Vtl2BaseAddressType::Absolute(_)
                | Vtl2BaseAddressType::Vtl2Allocate { .. } => None,
                Vtl2BaseAddressType::MemoryLayout { size } => {
                    let vtl2_layout = super::vm_loaders::igvm::vtl2_memory_layout_request(
                        igvm_file
                            .as_ref()
                            .expect("igvm file should be already parsed"),
                        *size,
                    )
                    .context("unable to determine vtl2 memory layout request")?;
                    tracing::info!(?vtl2_layout, "vtl2 memory layout request selected");

                    Some(vtl2_layout)
                }
            }
        } else {
            None
        };

        let virtio_mmio_count = microvm::virtio_mmio_count(cfg.machine_profile, virtio_mmio_count);

        // On aarch64 Linux direct boot, start RAM at 1 GiB to avoid the low GPA
        // region (128 MiB–129 MiB) that iommufd reserves for the host MSI
        // doorbell in IOVA space. Without this gap, iommufd identity-mapped DMA
        // for passthrough devices fails because it cannot allocate IOVAs in
        // that range.
        //
        // FUTURE: this needs to be present for UEFI as well, but UEFI cannot
        // only boot from low memory. Either:
        //  1. Fix Linux to allow configuring the reserved IOVA range.
        //  2. Fix UEFI to allow booting from >0.
        //  3. Install a little bit of low memory, enough for UEFI to get to DXE
        //     (which can run anywhere.)
        let ram_start_address =
            if cfg!(guest_arch = "aarch64") && matches!(cfg.load_mode, LoadMode::Linux { .. }) {
                1024 * 1024 * 1024 // 1 GiB
            } else {
                0
            };

        let vtl2_framebuffer_size = if cfg.vtl2_gfx {
            cfg.framebuffer
                .as_ref()
                .context("no framebuffer configured")?
                .len() as u64
        } else {
            0
        };
        let resolved_layout = resolve_memory_layout(MemoryLayoutInput {
            node_mem_sizes: &node_mem_sizes,
            memory_capacity: cfg.microvm.memory_capacity,
            layout: cfg.layout.clone(),
            pcie_root_complexes: &cfg.pcie_root_complexes,
            virtio_mmio_count,
            acpi_hotplug_port_count,
            pcie_ecam_below_4gb: cfg.pcie_ecam_below_4gb,
            vtl2_layout,
            ram_start_address,
            vtl2_framebuffer_size,
            physical_address_size,
        })
        .context("invalid memory configuration")?;
        let mem_layout = resolved_layout.memory_layout;
        let guest_memory_counters = openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(mem_layout.ram().iter().map(|range| range.range.len()).sum()),
            ..Default::default()
        };
        let resolved_pcie_root_complex_ranges = resolved_layout.pcie_root_complex_ranges;
        let virtio_mmio_region = resolved_layout.virtio_mmio_region;
        let virtio_mmio_devices = (0..virtio_mmio_count)
            .map(|index| {
                let gsi = cfg_select! {
                    guest_arch = "aarch64" => {
                        spi_layout.virtio_mmio_spi_base.expect("virtio-MMIO SPIs allocated")
                            + index as u32
                    },
                    guest_arch = "x86_64" => {
                        // Avoid an ISA interrupt when the PIC is absent.
                        if cfg.chipset_capabilities.with_pic { 5 } else { 17 }
                    },
                };
                VirtioMmioResource {
                    base: virtio_mmio_region.start() + index as u64 * HV_PAGE_SIZE,
                    gsi,
                }
            })
            .collect::<Vec<_>>();
        let chipset_mmio = resolved_layout.chipset_mmio;

        // Combine the IOMMU RC configs with the MMIO ranges from the layout
        // engine into the resolved per-instance resources. A VM has at most one
        // IOMMU type, so this produces a single `ResolvedIommu`.
        let resolved_iommu = cfg_select! {
            guest_arch = "x86_64" => match &resolved_layout.iommu_ranges {
                ResolvedIommuRanges::AmdVi(ranges) => ResolvedIommu::AmdVi(
                    amd_iommu_wiring::resolve_iommu_resources(&cfg.pcie_root_complexes, ranges),
                ),
                ResolvedIommuRanges::IntelVtd(ranges) => ResolvedIommu::IntelVtd(
                    intel_vtd_wiring::resolve_vtd_resources(&cfg.pcie_root_complexes, ranges)?,
                ),
                _ => ResolvedIommu::None,
            },
            guest_arch = "aarch64" => match &resolved_layout.iommu_ranges {
                ResolvedIommuRanges::Smmu(ranges) => {
                    ResolvedIommu::Smmu(smmu_wiring::resolve_smmu_resources(
                        &cfg.pcie_root_complexes,
                        ranges,
                        &spi_layout,
                        device_assignment_msi_iova_range,
                    ))
                }
                _ => ResolvedIommu::None,
            },
        };

        // Place the alias map at the end of the address space. Newer versions
        // of OpenHCL support receiving this offset via devicetree (especially
        // important on ARM64 where the physical address width used here is not
        // reported to the guest), but older ones depend on it being hardcoded.
        let vtl0_alias_map = cfg.hypervisor.with_vtl2.as_ref().and_then(|cfg| {
            cfg.vtl0_alias_map
                .then_some(1 << (physical_address_size - 1))
        });

        if matches!(
            cfg.hypervisor.with_isolation,
            Some(openvmm_defs::config::IsolationType::Snp { .. })
        ) {
            if !matches!(
                cfg.load_mode,
                LoadMode::Linux { .. } | LoadMode::Igvm { .. }
            ) {
                anyhow::bail!(
                    "KVM SNP guest_memfd currently only supports direct Linux or IGVM load mode"
                );
            }
            if cfg.hypervisor.with_vtl2.is_some() {
                anyhow::bail!("KVM SNP guest_memfd does not support VTL2");
            }
            if cfg.chipset.with_hyperv_vga {
                anyhow::bail!("KVM SNP guest_memfd does not support Hyper-V VGA");
            }
            if cfg.chipset_capabilities.with_i440bx_host_pci_bridge {
                anyhow::bail!("KVM SNP guest_memfd does not support the i440BX host PCI bridge");
            }
            if cfg.vmbus.is_some() || cfg.vtl2_vmbus.is_some() || !cfg.vmbus_devices.is_empty() {
                anyhow::bail!("KVM SNP guest_memfd does not support VMBus");
            }
            if !cfg.floppy_disks.is_empty()
                || !cfg.ide_disks.is_empty()
                || !cfg.virtio_devices.is_empty()
            {
                anyhow::bail!("KVM SNP guest_memfd does not support disks");
            }
            if matches!(
                cfg.vmgs,
                Some(
                    VmgsResource::Disk(_)
                        | VmgsResource::ReprovisionOnFailure(_)
                        | VmgsResource::ReprovisionSingle(_)
                )
            ) {
                anyhow::bail!("KVM SNP guest_memfd does not support VMGS disks");
            }
        }

        // Build per-node RAM backing requests. Each NUMA node with memory
        // gets its own backing (memfd), enabling per-node hugepage settings
        // and host NUMA binding.
        let num_nodes = cfg.numa.nodes.len();

        // Group RAM ranges by vnode.
        let mut ranges_by_node: Vec<Vec<MemoryRange>> = vec![Vec::new(); num_nodes];
        for r in mem_layout.ram() {
            ranges_by_node[r.vnode as usize].push(r.range);
        }

        // VTL2 memory goes on the first node with memory.
        if let Some(vtl2_range) = mem_layout.vtl2_range() {
            let first_mem_node = cfg
                .numa
                .nodes
                .iter()
                .position(|n| n.mem.is_some())
                .unwrap_or(0);
            ranges_by_node[first_mem_node].push(vtl2_range);
        }

        // A guest RAM source can only be applied to single-node
        // configurations.
        let nodes_with_ranges = ranges_by_node.iter().filter(|r| !r.is_empty()).count();
        if guest_ram.is_some() && nodes_with_ranges > 1 {
            anyhow::bail!("guest RAM source not supported with {nodes_with_ranges} memory nodes");
        }
        let mut existing_mappable = match guest_ram {
            None => None,
            Some(GuestRamSource::MapShared(fd)) => {
                Some((Mappable::from(fd), FileMappingMode::Shared))
            }
            Some(GuestRamSource::MapPrivate(fd)) => {
                Some((Mappable::from(fd), FileMappingMode::CopyOnWrite))
            }
        };

        let mut memory_builder = GuestMemoryBuilder::new();
        memory_builder = memory_builder
            .supports_locking(
                !cfg.disable_guest_memory_locking && proto.supports_guest_memory_locking(),
            )
            .vtl0_alias_map(vtl0_alias_map)
            .supports_memory_fault_resolution(supports_memory_fault_resolution)
            .track_memory_faults(openvmm_defs::profile::enabled())
            .x86_legacy_support(
                matches!(cfg.load_mode, LoadMode::Pcat { .. }) || cfg.chipset.with_hyperv_vga,
            );
        memory_builder = microvm::add_snapshot_restore_backing(
            memory_builder,
            &cfg,
            &mut ranges_by_node,
            nodes_with_ranges,
            &mut existing_mappable,
        )?;

        for (vnode, ranges) in ranges_by_node.into_iter().enumerate() {
            if ranges.is_empty() {
                continue;
            }

            let mem = cfg.numa.nodes[vnode]
                .mem
                .as_ref()
                .with_context(|| format!("node {vnode} has RAM ranges but no memory config"))?;

            if let Some(size) = mem.hugepage_size
                && !mem.hugepages
            {
                anyhow::bail!("node {vnode}: hugepage_size={size} requires hugepages=on");
            }

            let mut backing = membacking::RamBackingRequest::new(ranges)
                .prefetch(mem.prefetch_memory)
                .private_memory(mem.private_memory)
                .transparent_hugepages(mem.transparent_hugepages)
                .host_numa_node(mem.host_numa_node);
            if mem.hugepages {
                backing = backing.hugepages(mem.hugepage_size);
            }
            if let Some((mappable, file_mapping_mode)) = existing_mappable.take() {
                backing = backing
                    .existing_mappable(mappable)
                    .file_mapping_mode(file_mapping_mode);
            }

            memory_builder = memory_builder.add_backing(backing);
        }

        #[cfg(all(windows, feature = "virt_whp"))]
        if !cfg.vpci_resources.is_empty() {
            memory_builder = memory_builder.pin_mappings(true);
        }

        let vtl2_memory_process = cfg_select! {
            windows => {
                if cfg.hypervisor.with_vtl2.is_some() {
                    // VTL2 needs a separate memory hosting process.
                    let process = pal::windows::process::empty_process()
                        .context("could not launch a memory process for VTL2")?;
                    Some(Box::new(process) as _)
                } else {
                    None
                }
            }
            _ => None,
        };

        let max_addr = mem_layout
            .end_of_layout()
            .max(mem_layout.vtl2_range().map_or(0, |r| r.end()));

        let cow_map_view = openvmm_defs::profile::ProfileSpan::start();
        let mut memory_manager = memory_builder
            .build(max_addr)
            .await
            .context("failed to build guest memory")?;
        cow_map_view.complete("startup", "cow_map_view", guest_memory_counters);

        let gm = memory_manager
            .client()
            .guest_memory()
            .await
            .context("failed to get guest memory")?;
        let mut cpuid = Vec::new();

        // Add in Hyper-V VMM CPUID leaves.
        if cfg.hypervisor.with_hv {
            let confidential_vmbus = false;
            // Only advertise extended IOAPIC on non-PCAT systems.
            let extended_ioapic_rte = !matches!(cfg.load_mode, LoadMode::Pcat { .. });
            cpuid.extend(vmm_core::cpuid::hyperv_cpuid_leaves(
                extended_ioapic_rte,
                confidential_vmbus,
            ));
            #[cfg(guest_arch = "x86_64")]
            if cfg
                .pcie_root_complexes
                .iter()
                .any(|rc| matches!(rc.iommu, Some(PcieIommuConfig::IntelVtd)))
            {
                cpuid.push(vmm_core::cpuid::hyperv_guest_managed_iommu_leaf());
            }
        }

        let partition_build = openvmm_defs::profile::ProfileSpan::start();
        let (partition, vps) = proto
            .build(virt::PartitionConfig {
                mem_layout: &mem_layout,
                guest_memory: &gm,
                cpuid: &cpuid,
                vtl0_alias_map,
                fault_resolver: supports_memory_fault_resolution
                    .then(|| memory_manager.memory_fault_resolver()),
            })
            .context("failed to create the partition")?;
        partition_build.complete("startup", "partition_build", Default::default());

        let vps = vps.into_iter().map(|vp| Box::new(vp) as _).collect();

        let partition = Arc::new(partition);

        let gpa_registration = openvmm_defs::profile::ProfileSpan::start();
        memory_manager
            .attach_partition(
                Vtl::Vtl0,
                &partition.memory_mapper(Vtl::Vtl0),
                None,
                partition.host_access(),
                partition.supports_device_memory(),
            )
            .await
            .context("failed to attach memory to the partition")?;

        if cfg.hypervisor.with_vtl2.is_some() {
            memory_manager
                .attach_partition(
                    Vtl::Vtl2,
                    &partition.memory_mapper(Vtl::Vtl2),
                    vtl2_memory_process,
                    None,
                    partition.supports_device_memory(),
                )
                .await
                .context("failed to attach memory to VTL2")?;
        }
        gpa_registration.complete("startup", "gpa_registration", guest_memory_counters);

        let partition_finalize = openvmm_defs::profile::ProfileSpan::start();
        let finalize_result = {
            let _span = tracing::info_span!("post-memory partition finalization").entered();
            let started = std::time::Instant::now();
            let result = partition.finalize_memory();
            tracing::info!(
                elapsed_us = started.elapsed().as_micros() as u64,
                success = result.is_ok(),
                "post-memory partition finalization completed"
            );
            result
        };
        finalize_result.context("failed to finalize partition memory")?;
        partition_finalize.complete("startup", "partition_finalize", Default::default());

        Ok(Self {
            partition,
            vps,
            vmtime_keeper,
            vmtime_source,
            memory_manager,
            gm,
            cfg,
            mem_layout,
            resolved_pcie_root_complex_ranges,
            virtio_mmio_devices,
            pcie_hotplug_mmio: resolved_layout.pcie_hotplug_mmio,
            chipset_mmio,
            vtl2_framebuffer_gpa_base: resolved_layout.vtl2_framebuffer_gpa_base,
            resolved_iommu,
            #[cfg(guest_arch = "aarch64")]
            acpi_pcie_hotplug_intids: spi_layout.pcie_hotplug_intids,
            processor_topology,
            igvm_file,
            driver_source,
            #[cfg(guest_arch = "x86_64")]
            time_abi_partition,
        })
    }

    /// Loads the state for an initialized VM.
    ///
    // FUTURE: move more of this logic into new() so that more can be done
    //         outside the VM-PHU/live migration blackout window.
    async fn load(
        self,
        saved_state: Option<SavedState>,
        client_notify_send: mesh::Sender<HaltReason>,
        snapshot_restore: restore::SnapshotRestore,
    ) -> Result<LoadedVm, anyhow::Error> {
        use vmotherboard::options::dev;

        let Self {
            partition,
            mut vps,
            vmtime_keeper,
            vmtime_source,
            memory_manager,
            gm,
            cfg,
            mem_layout,
            resolved_pcie_root_complex_ranges,
            virtio_mmio_devices,
            pcie_hotplug_mmio,
            chipset_mmio,
            vtl2_framebuffer_gpa_base,
            resolved_iommu,
            #[cfg(guest_arch = "aarch64")]
            acpi_pcie_hotplug_intids,
            processor_topology,
            igvm_file,
            driver_source,
            #[cfg(guest_arch = "x86_64")]
            time_abi_partition,
        } = self;

        let instantiated_vp_count = snapshot_restore.select_instantiated_vps(
            &mut vps,
            processor_topology.vp_count(),
            saved_state.is_some(),
        )?;

        let mut resolver = ResourceResolver::new();

        // Expose the partition reference time source, if available.
        if cfg.hypervisor.with_hv {
            if let Some(ref_time) = partition.reference_time_source() {
                resolver.add_resolver(ref_time);
            }
        }

        if cfg
            .vmgs
            .as_ref()
            .is_some_and(|x| !matches!(x.encryption_policy(), GuestStateEncryptionPolicy::None(_)))
        {
            unimplemented!("guest state encryption not supported on openvmm");
        }

        let vmgs = match cfg.vmgs {
            Some(VmgsResource::Disk(disk)) => Some(
                vmgs::Vmgs::try_open(
                    open_simple_disk(&resolver, disk.disk, false, &driver_source).await?,
                    None,
                    true,
                    false,
                )
                .await
                .context("failed to open vmgs file")?,
            ),
            Some(VmgsResource::ReprovisionOnFailure(disk)) => Some(
                vmgs::Vmgs::try_open(
                    open_simple_disk(&resolver, disk.disk, false, &driver_source).await?,
                    None,
                    true,
                    true,
                )
                .await
                .context("failed to open vmgs file")?,
            ),
            Some(VmgsResource::ReprovisionSingle(disk)) => Some(
                vmgs::Vmgs::request_format(
                    open_simple_disk(&resolver, disk.disk, false, &driver_source).await?,
                    None,
                )
                .await
                .context("failed to format vmgs file")?,
            ),
            Some(VmgsResource::Ephemeral) => None,
            // TODO: make sure we don't need a VMGS
            None => None,
        };

        let (vmgs_client, vmgs_task) = if let Some(vmgs) = vmgs {
            let (vmgs_client, vmgs_task) =
                vmgs_broker::spawn_vmgs_broker(driver_source.builder().build("vmgs_broker"), vmgs);
            resolver.add_resolver(vmgs_client.clone());
            (Some(vmgs_client), Some(vmgs_task))
        } else {
            (None, None)
        };

        resolver.add_async_resolver(
            chipset_device_worker::resolver::RemoteChipsetDeviceResolver(
                OpenVmmRemoteDynamicResolvers {
                    vmgs: vmgs_client.clone(),
                },
            ),
        );

        // For sanity: we immediately restrict `vmgs_client` to the
        // `HvLiteVmgsNonVolatileStore` API, since we don't want code past this
        // point to interact with VMGS as anything but an opaque
        // `NonVolatileStore`
        //
        // ...but we keep a reference to the original untyped client, since we need
        // to pass it to LoadedVm so that we can `inspect` VMGS at runtime.
        let vmgs_client_inspect_handle = vmgs_client.clone();
        let vmgs_client: Option<&dyn HvLiteVmgsNonVolatileStore> =
            vmgs_client.as_ref().map(|x| x as _);

        let (halt_vps, halt_request_recv) = Halt::new();
        let halt_vps = Arc::new(halt_vps);

        resolver.add_resolver(vmm_core::platform_resolvers::HaltResolver(halt_vps.clone()));
        #[cfg(guest_arch = "x86_64")]
        let ioapic_routing = {
            let conn = ioapic_iommu_wiring::IoApicRoutingConnection::new(
                partition.clone().ioapic_routing(),
            );
            resolver.add_resolver(vmm_core::platform_resolvers::IoApicRoutingResolver(
                conn.target(),
            ));
            conn
        };
        resolver.add_resolver(emuplat::i440bx_host_pci_bridge::AdjustGpaRangeResolver(
            memory_manager.ram_visibility_control(),
        ));

        let mapper = memory_manager.device_memory_mapper();

        #[cfg_attr(not(guest_arch = "x86_64"), expect(unused_mut))]
        let mut deps_hyperv_firmware_pcat = None;
        match &cfg.load_mode {
            LoadMode::Uefi { .. } => {
                use emuplat::uefi::*;
                // Register the platform-specific resolvers used by the UEFI
                // device.
                resolver.add_resolver(emuplat::firmware::MeshLoggerResolver::new(
                    cfg.firmware_event_send.clone(),
                ));
                resolver.add_async_resolver(OpenvmmUefiWatchdogPlatformResolver::new(
                    partition.clone(),
                    halt_vps.clone(),
                ));
            }
            #[cfg(guest_arch = "x86_64")]
            LoadMode::Pcat {
                firmware,
                boot_order,
                hibernation_enabled,
                smbios,
            } => {
                tracing::debug!(?firmware, "Loading BIOS firmware.");
                let rom_builder = RomBuilder::new("bios".into(), Box::new(mapper.clone()));
                let rom = rom_builder.build_from_file_location(firmware)?;
                // TODO: move mtrr replay to a resource.
                let halt_vps = halt_vps.clone();
                deps_hyperv_firmware_pcat = Some(dev::HyperVFirmwarePcat {
                    logger: Box::new(emuplat::firmware::MeshLogger::new(
                        cfg.firmware_event_send.clone(),
                    )),
                    generation_id_recv: mesh::channel().1,
                    rom: Some(Box::new(rom)),
                    replay_mtrrs: Box::new(move || halt_vps.replay_mtrrs()),
                    config: {
                        let pcat_slit_info =
                            if cfg.numa.nodes.len() > 1 || !cfg.numa.distances.is_empty() {
                                Some(SlitInfo {
                                    num_nodes: cfg.numa.nodes.len(),
                                    distances: cfg
                                        .numa
                                        .distances
                                        .iter()
                                        .map(|d| (d.src, d.dst, d.distance))
                                        .collect(),
                                })
                            } else {
                                None
                            };
                        let acpi_tables_builder = AcpiTablesBuilder {
                            processor_topology: &processor_topology,
                            mem_layout: &mem_layout,
                            cache_topology: None,
                            pcie_host_bridges: &Vec::new(),
                            slit_info: pcat_slit_info.as_ref(),
                            // PCAT BIOS is mutually exclusive with PCIe root
                            // ports (the only source of generic initiators).
                            generic_initiators: &[],
                            arch: vmm_core::acpi_builder::AcpiArchConfig::X86 {
                                with_ioapic: cfg.chipset_capabilities.with_ioapic,
                                with_pic: cfg.chipset_capabilities.with_pic,
                                with_pit: cfg.chipset_capabilities.with_pit,
                                with_psp: cfg.chipset.with_generic_psp,
                                pm_base: PM_BASE,
                                acpi_irq: SYSTEM_IRQ_ACPI,
                                level_triggered_irqs: &[],
                                iommu: None,
                            },
                        };
                        let srat = acpi_tables_builder.build_srat();
                        firmware_pcat::config::PcatBiosConfig {
                            processor_topology: processor_topology.clone(),
                            mem_layout: mem_layout.clone(),
                            chipset_low_mmio: chipset_mmio.low,
                            chipset_high_mmio: chipset_mmio.high,
                            srat,

                            hibernation_enabled: *hibernation_enabled,
                            initial_generation_id: {
                                let mut generation_id = [0; 16];
                                getrandom::fill(&mut generation_id).expect("rng failure");
                                generation_id
                            },
                            boot_order: {
                                use firmware_pcat::config::BootDevice;
                                use firmware_pcat::config::BootDeviceStatus;
                                use openvmm_defs::config::PcatBootDevice;
                                boot_order.map(|dev| BootDeviceStatus {
                                    kind: match dev {
                                        PcatBootDevice::Floppy => BootDevice::Floppy,
                                        PcatBootDevice::HardDrive => BootDevice::HardDrive,
                                        PcatBootDevice::Optical => BootDevice::Optical,
                                        PcatBootDevice::Network => BootDevice::Network,
                                    },
                                    // TODO: accurately model this?
                                    attached: true,
                                })
                            },
                            num_lock_enabled: false,
                            smbios: super::vm_loaders::pcat::smbios_constants_from_config(smbios)?,
                        }
                    },
                })
            }
            _ => {}
        };

        if let Some(gpa) = vtl2_framebuffer_gpa_base {
            tracing::debug!("Vtl2 framebuffer gpa base: {:#x}", gpa);
        }

        let state_units = StateUnits::new();

        let vmtime = state_units
            .add(VMTIME_UNIT_NAME)
            .advances_time()
            .spawn(driver_source.simple(), {
                |recv| {
                    let mut vmtime = vmtime_keeper;
                    async move {
                        vmm_core::vmtime_unit::run_vmtime(&mut vmtime, recv).await;
                        vmtime
                    }
                }
            })
            .unwrap();

        #[cfg(guest_arch = "x86_64")]
        let mut reference_time = None;
        #[cfg(guest_arch = "x86_64")]
        let time_abi_state = match time_abi_partition {
            Some(time_abi::PartitionTimeAbi {
                mode: time_abi::PartitionTimeMode::ReferenceTime,
                profile,
                effective_cpuid,
            }) => {
                let parameters = cfg
                    .microvm
                    .time_abi
                    .as_ref()
                    .context("time ABI parameters are missing")?;
                let hypervisor = &cfg.microvm.hypervisor_id;
                let restore = snapshot_restore.time_abi.as_ref();
                anyhow::ensure!(
                    saved_state.is_some() == restore.is_some(),
                    "a time ABI restore requires both the saved state and the time ABI restore inputs"
                );
                if let Some(input) = restore {
                    anyhow::ensure!(
                        input.cpu_profile.id == profile.id(),
                        "the partition's CPU profile '{}' is not the snapshot's '{}'",
                        profile.id(),
                        input.cpu_profile.id
                    );
                }
                cpu_profile::check_cpu_profile(
                    partition.as_ref(),
                    hypervisor,
                    &profile,
                    &effective_cpuid,
                    restore.map(|input| &input.cpu_profile),
                )?;
                let mut state = time_abi::ReferenceTimeState::new(
                    &partition,
                    hypervisor,
                    profile,
                    effective_cpuid,
                    restore.map(|input| &input.contract),
                    parameters,
                )?;
                // The portb device takes the host fields of its time samples
                // from the clock, which pairs host UTC with reference time.
                resolver.add_resolver(time_abi::TimeSampleSourceResolver(state.clock.clone()));
                state.unit = Some(
                    state_units
                        .add(time_abi::TIME_ABI_UNIT)
                        .spawn(driver_source.simple(), {
                            let report = state.report.clone();
                            move |recv| {
                                state_unit::run_unit(time_abi::ReferenceTimeUnit { report }, recv)
                            }
                        })
                        .unwrap(),
                );
                reference_time = Some(state);
                None
            }
            Some(time_abi::PartitionTimeAbi {
                mode: time_abi::PartitionTimeMode::RawTsc(msrs),
                profile,
                effective_cpuid,
            }) => {
                let parameters = cfg
                    .microvm
                    .time_abi
                    .as_ref()
                    .context("time ABI parameters are missing")?;
                let hypervisor = &cfg.microvm.hypervisor_id;
                let restore = snapshot_restore.time_abi.as_ref();
                anyhow::ensure!(
                    saved_state.is_some() == restore.is_some(),
                    "a time ABI restore requires both the saved state and the time ABI restore inputs"
                );
                if let Some(input) = restore {
                    anyhow::ensure!(
                        input.cpu_profile.id == profile.id(),
                        "the partition's CPU profile '{}' is not the snapshot's '{}'",
                        profile.id(),
                        input.cpu_profile.id
                    );
                }
                cpu_profile::check_cpu_profile(
                    partition.as_ref(),
                    hypervisor,
                    &profile,
                    &effective_cpuid,
                    restore.map(|input| &input.cpu_profile),
                )?;
                let report = time_abi::declare_rates(
                    partition.as_ref(),
                    &msrs,
                    hypervisor,
                    profile.id().to_owned(),
                    restore.map(|input| virt::time_abi::DeclaredRates {
                        tsc_hz: input.contract.tsc_frequency_hz,
                        apic_hz: input.contract.apic_frequency_hz,
                    }),
                    &parameters.hooks,
                )?;
                // The portb device takes the host fields of its time samples
                // from the clock, which pairs host UTC with the guest TSC
                // through the offset that the VM measures at every start.
                let clock = Arc::new(time_abi::TimeAbiClock::new(
                    msrs.clone(),
                    &report,
                    &parameters.hooks,
                ));
                resolver.add_resolver(time_abi::TimeSampleSourceResolver(clock.clone()));
                let guest_tsc_offset: time_abi::MeasureOffset = {
                    let partition = partition.clone();
                    let hypervisor = hypervisor.clone();
                    Box::new(move || time_abi::guest_tsc_offset(partition.as_ref(), &hypervisor))
                };
                let unit = state_units
                    .add(time_abi::TIME_ABI_UNIT)
                    .spawn(driver_source.simple(), {
                        let msrs = msrs.clone();
                        let report = report.clone();
                        move |recv| {
                            state_unit::run_unit(time_abi::TimeAbiUnit { msrs, report }, recv)
                        }
                    })
                    .unwrap();
                Some(time_abi::TimeAbiState {
                    _unit: unit,
                    msrs,
                    profile,
                    effective_cpuid,
                    report,
                    clock,
                    guest_tsc_offset,
                    generation: parameters.generation,
                    hooks: parameters.hooks.clone(),
                })
            }
            None => {
                anyhow::ensure!(
                    snapshot_restore.time_abi.is_none(),
                    "time ABI restore inputs require a time ABI partition"
                );
                None
            }
        };

        let mut input_distributor = InputDistributor::new(cfg.input);
        resolver.add_async_resolver::<KeyboardInputHandleKind, _, MultiplexedInputHandle, _>(
            input_distributor.client().clone(),
        );
        resolver.add_async_resolver::<MouseInputHandleKind, _, MultiplexedInputHandle, _>(
            input_distributor.client().clone(),
        );

        let input_distributor = state_units
            .add("input")
            .spawn(driver_source.simple(), async |mut recv| {
                input_distributor.run(&mut recv).await;
                input_distributor
            })
            .unwrap();

        let mut pci_legacy_interrupts = Vec::new();

        let mut ide_drives = [[None, None], [None, None]];
        if cfg.chipset.with_hyperv_ide {
            pci_legacy_interrupts.push(((7, None), 14));
            pci_legacy_interrupts.push(((7, None), 15));

            for disk_cfg in cfg.ide_disks {
                let path = disk_cfg.path;
                let media = match disk_cfg.guest_media {
                    GuestMedia::Dvd(disk_type) => {
                        let dvd = resolver
                            .resolve(
                                disk_type,
                                ResolveScsiDeviceHandleParams {
                                    driver_source: &driver_source,
                                },
                            )
                            .await
                            .context("failed to open IDE DVD")?;

                        let scsi_disk = Arc::new(AtapiScsiDisk::new(dvd.0));
                        ide::DriveMedia::optical_disk(scsi_disk.clone())
                    }
                    GuestMedia::Disk {
                        disk_type,
                        read_only,
                    } => {
                        // This builds only the emulated IDE drive. The storvsp IDE accelerator
                        // counterpart (which carries any per-disk SCSI parameters via
                        // SimpleScsiDiskHandle) is offered separately as a VMBus device; the two
                        // paths are not yet unified.
                        let disk =
                            open_simple_disk(&resolver, disk_type, read_only, &driver_source)
                                .await
                                .context("failed to open IDE disk")?;

                        ide::DriveMedia::hard_disk(disk)
                    }
                };

                let old_media = ide_drives
                    .get_mut(path.channel as usize)
                    .context("invalid ide channel")?
                    .get_mut(path.drive as usize)
                    .context("invalid ide device")?
                    .replace(media);

                if old_media.is_some() {
                    anyhow::bail!(
                        "ide drive {}:{} is already in use",
                        path.channel,
                        path.drive
                    );
                }
            }
        }

        if cfg.chipset_capabilities.with_guest_watchdog {
            use vmcore::non_volatile_store::EphemeralNonVolatileStore;

            let store = match vmgs_client {
                Some(vmgs) => vmgs
                    .as_non_volatile_store(vmgs::FileId::GUEST_WATCHDOG, false)
                    .context("failed to instantiate guest watchdog store")?,
                None => EphemeralNonVolatileStore::new_boxed(),
            };

            // Create the base watchdog platform
            let mut base_watchdog_platform = BaseWatchdogPlatform::new(store).await?;

            // Create the callback that raises the watchdog halt reason on timeout
            let watchdog_callback = WatchdogTimeout {
                halt_vps: halt_vps.clone(),
                watchdog_send: None, // This is not the UEFI watchdog, so no need to send
                                     // watchdog notifications
            };

            // Add callbacks
            base_watchdog_platform.add_callback(Box::new(watchdog_callback));

            resolver.add_resolver(StaticWatchdogPlatformResolver::new(Box::new(
                base_watchdog_platform,
            )));
        }

        let initial_rtc_cmos = if matches!(cfg.load_mode, LoadMode::Pcat { .. }) {
            Some(firmware_pcat::default_cmos_values(&mem_layout))
        } else {
            None
        };

        let deps_generic_cmos_rtc = (cfg.chipset.with_generic_cmos_rtc).then(|| {
            dev::GenericCmosRtcDeps {
                irq: 8,
                time_source: SystemTimeClockHandle {
                    delta_milliseconds: cfg.rtc_delta_milliseconds,
                }
                .into_resource(),
                century_reg_idx: 0x32, // TODO: automatically sync with FADT
                initial_cmos: initial_rtc_cmos,
                mode: dev::GenericCmosRtcMode::Standard,
            }
        });

        let mut primary_disk_drive = floppy::DriveRibbon::None;
        let mut secondary_disk_drive = floppy::DriveRibbon::None;
        if cfg.chipset.with_winbond_super_io_and_floppy_full {
            let mut pri_drives = Vec::new();
            let mut sec_drives = Vec::new();
            for (index, disk_cfg) in cfg.floppy_disks.into_iter().enumerate() {
                let FloppyDiskConfig {
                    disk_type,
                    read_only,
                } = disk_cfg;

                let disk = open_simple_disk(&resolver, disk_type, read_only, &driver_source)
                    .await
                    .context("failed to open floppy disk")?;
                tracing::trace!("floppy opened based on config into DriveRibbon");

                if index == 0 {
                    pri_drives.push(disk);
                } else if index == 1 {
                    sec_drives.push(disk)
                } else {
                    tracing::error!("more than 2 floppy controllers are not supported");
                    break;
                }
            }

            primary_disk_drive = floppy::DriveRibbon::from_vec(pri_drives)?;
            secondary_disk_drive = floppy::DriveRibbon::from_vec(sec_drives)?;
        }

        // must enforce exclusivity here due to how the
        // `{primary,secondary}_disk_drive` vars get "claimed" by each device.
        let (deps_generic_isa_floppy, deps_winbond_super_io_and_floppy_full) = match (
            cfg.chipset.with_generic_isa_floppy,
            cfg.chipset.with_winbond_super_io_and_floppy_full,
        ) {
            (true, true) => anyhow::bail!("cannot have both generic and winbond floppy"),
            (true, false) => {
                if !matches!(secondary_disk_drive, floppy::DriveRibbon::None) {
                    anyhow::bail!("more than 1 generic floppy controller is not supported")
                }

                (
                    // Use "standard" ISA constants for IRQ, DMA, and IO Port
                    // assignment
                    Some(dev::GenericIsaFloppyDeps {
                        irq: 6,
                        dma_channel: 2,
                        pio_base: 0x3f0,
                        drives: primary_disk_drive,
                    }),
                    None,
                )
            }
            (false, true) => (
                None,
                Some(dev::WinbondSuperIoAndFloppyFullDeps {
                    primary_disk_drive,
                    secondary_disk_drive,
                }),
            ),
            (false, false) => (None, None),
        };

        let pci_bus_id_generic = vmotherboard::BusId::new("generic");
        let pci_bus_id_piix4 = vmotherboard::BusId::new(LEGACY_CHIPSET_PCI_BUS_NAME);

        let deps_generic_pci_bus =
            (cfg.chipset.with_generic_pci_bus).then_some(dev::GenericPciBusDeps {
                bus_id: pci_bus_id_generic.clone(),
                pio_addr: pci_bus::standard_x86_io_ports::ADDR_START,
                pio_data: pci_bus::standard_x86_io_ports::DATA_START,
            });

        let deps_generic_psp = (cfg.chipset.with_generic_psp).then_some(dev::GenericPspDeps {});

        let deps_hyperv_framebuffer =
            (cfg.chipset.with_hyperv_framebuffer).then(|| dev::HyperVFramebufferDeps {
                fb_mapper: Box::new(mapper.clone()),
                fb: cfg.framebuffer.unwrap(),
                vtl2_framebuffer_gpa_base,
            });

        let deps_hyperv_vga = if cfg.chipset.with_hyperv_vga {
            let vga_firmware = cfg.vga_firmware.as_ref().context("no VGA BIOS file")?;
            let rom_builder = RomBuilder::new("vga".into(), Box::new(mapper.clone()));
            let rom = rom_builder.build_from_file_location(vga_firmware)?;

            Some(dev::HyperVVgaDeps {
                attached_to: pci_bus_id_piix4.clone(),
                rom: Some(Box::new(rom)),
            })
        } else {
            None
        };

        let deps_piix4_pci_bus = (cfg.chipset.with_piix4_pci_bus).then(|| dev::Piix4PciBusDeps {
            bus_id: pci_bus_id_piix4.clone(),
        });

        let deps_piix4_cmos_rtc = (cfg.chipset.with_piix4_cmos_rtc).then(|| {
            dev::Piix4CmosRtcDeps {
                time_source: SystemTimeClockHandle {
                    delta_milliseconds: cfg.rtc_delta_milliseconds,
                }
                .into_resource(),
                initial_cmos: initial_rtc_cmos,
                enlightened_interrupts: true, // As advertised by the PCAT BIOS.
            }
        });

        let [primary_channel_drives, secondary_channel_drives] = ide_drives;
        let deps_hyperv_ide = (cfg.chipset.with_hyperv_ide).then_some(dev::HyperVIdeDeps {
            attached_to: pci_bus_id_piix4.clone(),
            primary_channel_drives,
            secondary_channel_drives,
        });

        let base_chipset_devices = {
            BaseChipsetDevices {
                deps_generic_cmos_rtc,
                deps_generic_isa_floppy,
                deps_generic_pci_bus,
                deps_generic_psp,
                deps_hyperv_firmware_pcat,
                deps_hyperv_framebuffer,
                deps_hyperv_ide,
                deps_hyperv_vga,
                deps_piix4_cmos_rtc,
                deps_piix4_pci_bus,
                deps_underhill_vga_proxy: None,
                deps_winbond_super_io_and_floppy_stub: None,
                deps_winbond_super_io_and_floppy_full,
            }
        };

        let BaseChipsetBuilderOutput {
            chipset_builder,
            device_interfaces: base_chipset_device_interfaces,
        } = BaseChipsetBuilder::new(
            BaseChipsetFoundation {
                is_restoring: saved_state.is_some(),
                untrusted_dma_memory: gm.clone(),
                // There is no access to encrypted memory on the host, so this
                // may be misleading. Presumably in any confidential VM
                // scenario, devices using this will not be present or will be
                // implemented by a paravisor. But it still must be set for
                // non-confidential scenarios.
                trusted_vtl0_dma_memory: gm.clone(),
                power_event_handler: halt_vps.clone(),
                debug_event_handler: halt_vps.clone(),
                vmtime: &vmtime_source,
                vmtime_unit: vmtime.handle(),
                doorbell_registration: partition.clone().into_doorbell_registration(Vtl::Vtl0),
            },
            base_chipset_devices,
        )
        .with_expected_manifest(cfg.chipset.clone())
        .with_device_handles(cfg.chipset_devices)
        .with_pci_device_handles(cfg.pci_chipset_devices)
        .with_isa_dma_handle(cfg.isa_dma_controller)
        .with_trace_unknown_pio(microvm::trace_unknown_pio(cfg.machine_profile))
        .build(&driver_source, &state_units, &resolver)
        .await?;

        if cfg.chipset.with_generic_pci_bus {
            // HACK: We don't currently have an appropriate generic bus root to
            // put on the PCI bus, so we just fake one.
            //
            // This seems to appease Linux just fine
            chipset_builder
                .arc_mutex_device("fake-bus-root")
                .on_pci_bus(pci_bus_id_generic.clone())
                .add(|services| {
                    missing_dev::MissingDev::from_manifest(
                        MissingDevManifest::new().claim_pci((0, 0, 0), 0x8086, 0x7111),
                        &mut services.register_mmio(),
                        &mut services.register_pio(),
                    )
                })?;
        }

        cfg_select! {
            guest_arch = "x86_64" => {
                // Add the x86 BSP's LINTs for the PIC to use.
                chipset_builder.add_external_line_target(
                    chipset_device_resources::BSP_LINT_LINE_SET,
                    0..=1,
                    0,
                    "bsp",
                    partition.clone().into_lint_target(Vtl::Vtl0),
                );
            }
            guest_arch = "aarch64" => {
                // Add the GIC.
                chipset_builder.add_external_line_target(
                    IRQ_LINE_SET,
                    0..=vmm_core::emuplat::gic::SPI_RANGE.end()
                        - vmm_core::emuplat::gic::SPI_RANGE.start(),
                    *vmm_core::emuplat::gic::SPI_RANGE.start(),
                    "gic",
                    Arc::new(vmm_core::emuplat::gic::GicInterruptTarget::new(
                        partition.clone().control_gic(Vtl::Vtl0),
                    )),
                );
            }
        }

        if let Some(framebuffer) = base_chipset_device_interfaces.framebuffer_local_control {
            resolver.add_resolver(framebuffer);
        }

        let pci_inta_line = {
            const PCI_LEGACY_INTA_IRQ: u32 = 11;
            const PCI_INTA_IRQ: u32 = 16;
            if cfg.chipset_capabilities.with_i440bx_host_pci_bridge {
                // Hyper-V hard-wires this to 11.
                Some(PCI_LEGACY_INTA_IRQ)
            } else if cfg.chipset.with_generic_pci_bus {
                // Avoid an ISA interrupt to avoid conflicts and to avoid needing to
                // configure the line as level-triggered in the MADT (necessary for
                // Linux when the PIC is missing).
                if cfg.chipset_capabilities.with_pic {
                    Some(PCI_LEGACY_INTA_IRQ)
                } else {
                    Some(PCI_INTA_IRQ)
                }
            } else {
                None
            }
        };

        let mut vtl0_hvsock_relay = None;
        #[cfg(windows)]
        let mut vmbus_proxy = None;
        #[cfg(windows)]
        let mut kernel_vmnics = Vec::new();
        let mut vmbus_server = None;
        let mut vtl2_vmbus_server = None;
        let mut vtl2_hvsock_relay = None;
        let mut vmbus_redirect = false;

        // PCI Express topology

        // Deferred MSI connections for root complexes and switches.
        // These are wired after IOMMU setup so that interrupt remapping
        // can be applied when an AMD IOMMU covers the root complex.
        struct DeferredMsiConn {
            msi_conn: pci_core::msi::MsiConnection,
            segment: u16,
            #[cfg_attr(not(guest_arch = "x86_64"), expect(dead_code))]
            rc_idx: usize,
        }
        let mut deferred_msi_conns: Vec<DeferredMsiConn> = Vec::new();

        let mut acpi_pcie_interrupts = if let Some(mmio) = pcie_hotplug_mmio {
            let acpi_hotplug_port_count =
                usize::try_from(mmio.len() / ACPI_HOTPLUG_MMIO_SIZE_PER_SLOT)?;
            anyhow::ensure!(
                matches!(
                    cfg.load_mode,
                    LoadMode::Linux {
                        boot_mode: openvmm_defs::config::LinuxDirectBootMode::Acpi,
                        ..
                    } | LoadMode::Uefi { .. }
                ),
                "ACPI PCIe hotplug requires ACPI Linux direct boot or UEFI boot"
            );
            #[cfg(guest_arch = "x86_64")]
            let interrupts = {
                anyhow::ensure!(
                    cfg.chipset_capabilities.with_ioapic,
                    "ACPI PCIe hotplug requires an IOAPIC on x86"
                );
                acpi_pcie::ioapic_gsis(cfg.chipset_capabilities.acpi_power_button_gsi)
                    .take(acpi_hotplug_port_count)
                    .map(|gsi| (gsi, gsi))
                    .collect::<Vec<_>>()
            };
            #[cfg(guest_arch = "aarch64")]
            let interrupts = acpi_pcie_hotplug_intids
                .into_iter()
                .map(|intid| (intid - *vmm_core::emuplat::gic::SPI_RANGE.start(), intid))
                .collect::<Vec<_>>();
            anyhow::ensure!(
                interrupts.len() == acpi_hotplug_port_count,
                "ACPI PCIe hotplug requires {acpi_hotplug_port_count} interrupts but only {} are available",
                interrupts.len()
            );
            anyhow::ensure!(
                !interrupts.iter().any(|&(_, gsi)| {
                    cfg.chipset_capabilities.acpi_power_button_gsi == Some(gsi)
                }),
                "ACPI PCIe hotplug and the ACPI power button cannot share an interrupt"
            );
            interrupts
        } else {
            Vec::new()
        }
        .into_iter();
        let mut acpi_pcie_hotplug = Vec::new();
        let (send_ejected, acpi_pcie_ejected) = mesh::channel();
        let (mut pcie_host_bridges, pcie_root_complexes) = {
            pcie_topology::validate_pcie_root_complexes(&cfg.pcie_root_complexes)?;
            let mut pcie_host_bridges = Vec::new();
            let mut pcie_root_complexes = Vec::new();

            for (rc_idx, (rc, ranges)) in cfg
                .pcie_root_complexes
                .iter()
                .zip(resolved_pcie_root_complex_ranges)
                .enumerate()
            {
                let cxl_port_count = rc.ports.iter().filter(|rp_cfg| rp_cfg.cxl).count() as u64;
                let cxl_config = rc.cxl.as_ref();

                // Note that for each CXL enabled root port, they need 64K of MMIO space for the component registers.
                // We need to ensure that the PCI MMIO range reserved is sufficient for that.
                if cxl_port_count != 0 {
                    let required_cxl_component_bar_mmio = cxl_port_count
                        .checked_mul(CXL_COMPONENT_REGISTERS_SIZE_BYTES)
                        .context("cxl component register size overflow")?;
                    if ranges.high_mmio.len() < required_cxl_component_bar_mmio {
                        anyhow::bail!(
                            "invalid CXL root complex '{}': high MMIO range {:#x} is too small for {} CXL root-port BAR apertures (requires {:#x})",
                            rc.name,
                            ranges.high_mmio.len(),
                            cxl_port_count,
                            required_cxl_component_bar_mmio
                        );
                    }
                }

                let hdm_range = (!ranges.hdm_range.is_empty()).then_some(ranges.hdm_range);
                let chbcr_range = (!ranges.chbcr_range.is_empty()).then_some(ranges.chbcr_range);

                if cxl_port_count != 0 {
                    if cxl_config.is_none() {
                        anyhow::bail!(
                            "invalid CXL root complex '{}': CXL-capable root ports require both CHBCR and HDM ranges",
                            rc.name
                        );
                    }
                    if hdm_range.is_none() || chbcr_range.is_none() {
                        anyhow::bail!(
                            "invalid CXL root complex '{}': configured CXL CHBCR/HDM ranges were not resolved",
                            rc.name
                        );
                    }
                }

                let device_name = format!("pcie-root:{}", rc.name);

                // Create a static bus range for the root complex so that
                // root port MSI targets can lazily resolve their BDF as
                // (start_bus << 8) | devfn.
                let rc_bus_range = pci_core::bus_range::AssignedBusRange::new();
                rc_bus_range.set_bus_range(rc.start_bus, rc.end_bus);
                let msi_conn = pci_core::msi::MsiConnection::new();

                // When the AMD IOMMU is enabled for this root complex,
                // reserve device 0 for the IOMMU RCiEP and start root
                // ports at device 1.
                let (root_port_start_device, reserved_device_numbers): (u8, u32) = cfg_select! {
                    guest_arch = "x86_64" => {{
                        let rc_iommu = rc.iommu.as_ref();
                        let root_port_start_device =
                            if matches!(rc_iommu, Some(PcieIommuConfig::AmdVi)) {
                                1
                            } else {
                                0
                            };

                        // On the segment-0 root complex covered by an x86 IOMMU, the
                        // phantom southbridge IOAPIC occupies a fixed devfn whose
                        // device number must not be assigned to a root port. The
                        // IOAPIC RID is on bus 0, so only reserve the device number on
                        // the root complex whose bus range includes bus 0; reserving
                        // it on other segment-0 root complexes would wrongly reject
                        // otherwise-valid port counts. Reserve that device number so
                        // that an overly large port count is rejected rather than
                        // silently shadowing the IOAPIC entry.
                        let reserved_device_numbers = if rc.segment == 0
                            && rc.start_bus == 0
                            && matches!(
                                rc_iommu,
                                Some(PcieIommuConfig::AmdVi | PcieIommuConfig::IntelVtd)
                            ) {
                            1u32 << (ioapic_iommu_wiring::IOAPIC_PHANTOM_DEVFN >> 3)
                        } else {
                            0
                        };

                        (root_port_start_device, reserved_device_numbers)
                    }}
                    _ => (0, 0),
                };

                let root_complex =
                    chipset_builder
                        .arc_mutex_device(device_name)
                        .try_add(|services| {
                            let mut register_mmio = services.register_mmio();
                            let mut register_pio = services.register_pio();
                            let root_port_definitions = rc
                                .ports
                                .iter()
                                .map(pcie_topology::build_port_definition)
                                .collect();
                            let builder = GenericPcieRootComplex::builder(
                                &mut register_mmio,
                                &mut register_pio,
                                rc.start_bus..=rc.end_bus,
                                ranges.ecam_range,
                            );
                            builder
                                .root_ports(
                                    root_port_definitions,
                                    &msi_conn.msi_target(rc_bus_range, 0),
                                )
                                .legacy_pci_config_io(rc.legacy_pci_config_io)
                                .first_port_device_number(root_port_start_device)
                                .reserved_device_numbers(reserved_device_numbers)
                                .chbcr_range(chbcr_range)
                                .build()
                        })?;

                // Defer MSI wiring to after IOMMU setup so that
                // interrupt remapping can be applied if applicable.
                deferred_msi_conns.push(DeferredMsiConn {
                    msi_conn,
                    segment: rc.segment,
                    rc_idx,
                });

                let cxl = cxl_config
                    .map(|cxl| -> anyhow::Result<PcieHostBridgeCxlInfo> {
                        Ok(PcieHostBridgeCxlInfo {
                            chbcr_range: chbcr_range
                                .context("missing CHBCR range for CXL root complex")?,
                            hdm_range: hdm_range
                                .context("missing HDM range for CXL root complex")?,
                            hdm_window_restrictions: CfmwsWindowRestrictions::try_from_bits(
                                cxl.hdm_window_restrictions,
                            )
                            .context("invalid CFMWS HDM window restrictions")?,
                        })
                    })
                    .transpose()?;

                pcie_host_bridges.push(PcieHostBridge {
                    index: rc.index,
                    segment: rc.segment,
                    start_bus: rc.start_bus,
                    end_bus: rc.end_bus,
                    ecam_range: ranges.ecam_range,
                    low_mmio: ranges.low_mmio,
                    high_mmio: ranges.high_mmio,
                    cxl,
                    vnode: rc.vnode,
                    preserve_bars: rc.preserve_bars,
                    // Pinned BARs require the guest to preserve their assigned
                    // addresses. UEFI also consumes OpenVMM's preassigned PCI
                    // configuration, so tell the guest OS not to reallocate it
                    // and transiently overlap BAR mappings.
                    preserve_boot_config: rc.preserve_bars
                        || matches!(&cfg.load_mode, LoadMode::Uefi { .. }),
                });

                if rc.ports.iter().any(|port| port.acpi_hotplug) {
                    anyhow::ensure!(
                        rc.cxl.is_none()
                            && !rc
                                .ports
                                .iter()
                                .any(|port| port.cxl || (port.hotplug && !port.acpi_hotplug)),
                        "ACPI PCIe hotplug requires a non-CXL host bridge without native hotplug on other ports"
                    );
                    anyhow::ensure!(
                        !cfg.pcie_switches.iter().any(|switch| {
                            rc.ports.iter().any(|port| port.name == switch.parent_port)
                        }),
                        "ACPI PCIe hotplug does not support switches on its host bridge"
                    );
                }
                for port in rc.ports.iter().filter(|port| port.acpi_hotplug) {
                    let port = &port.name;
                    let (line, gsi) = acpi_pcie_interrupts
                        .next()
                        .context("missing ACPI PCIe hotplug interrupt")?;
                    anyhow::ensure!(
                        !cfg.pcie_devices.iter().any(|dev| &dev.port_name == port),
                        "ACPI PCIe hotplug port '{port}' must be empty at boot"
                    );
                    let port_devfn = root_complex
                        .lock()
                        .downstream_ports()
                        .iter()
                        .find(|p| p.name.as_ref() == port)
                        .context("missing ACPI PCIe root port")?
                        .devfn;
                    let index = u32::try_from(acpi_pcie_hotplug.len())?;
                    let slot = acpi::ssdt::PcieHotplugSlot {
                        index,
                        bridge_index: rc.index,
                        port_devfn,
                        gsi,
                        mmio_base: u32::try_from(
                            pcie_hotplug_mmio
                                .context("missing MMIO assignment for ACPI PCIe hotplug")?
                                .start()
                                + u64::from(index) * ACPI_HOTPLUG_MMIO_SIZE_PER_SLOT,
                        )
                        .context("ACPI PCIe hotplug MMIO address is above 4 GiB")?,
                    };
                    let name = if index == 0 {
                        "acpi-pcie-hotplug".to_owned()
                    } else {
                        format!("acpi-pcie-hotplug-{index}")
                    };
                    let device = chipset_builder.arc_mutex_device(name).add(|services| {
                        acpi_pcie::AcpiPcieEventDevice::new(
                            root_complex.clone(),
                            slot,
                            services.new_line(IRQ_LINE_SET, "interrupt", line),
                            send_ejected.clone(),
                        )
                    })?;
                    acpi_pcie_hotplug.push(acpi_pcie::AcpiPcieHotplug {
                        port: port.clone(),
                        slot,
                        device,
                    });
                }
                pcie_root_complexes.push(root_complex.clone());

                let bus_id = vmotherboard::BusId::new(&rc.name);
                chipset_builder.register_weak_mutex_pcie_enumerator(bus_id, Box::new(root_complex));
            }

            (pcie_host_bridges, pcie_root_complexes)
        };

        // Build a port-name→(segment, bus_range) map covering all ports in
        // the PCIe topology (root complex ports and switch downstream ports).
        // The segment is used for ITS device ID composition; the bus_range is
        // a shared atomic that the config space emulator updates when the
        // guest programs secondary/subordinate bus numbers.
        struct PortInfo {
            segment: u16,
            bus_range: pci_core::bus_range::AssignedBusRange,
            rc_idx: usize,
        }
        let mut port_info: std::collections::HashMap<Arc<str>, PortInfo> =
            std::collections::HashMap::new();
        for (rc_idx, (hb, rc)) in pcie_host_bridges
            .iter()
            .zip(pcie_root_complexes.iter())
            .enumerate()
        {
            for p in rc.lock().downstream_ports() {
                if let Some(_existing) = port_info.insert(
                    p.name.clone(),
                    PortInfo {
                        segment: hb.segment,
                        bus_range: p.bus_range,
                        rc_idx,
                    },
                ) {
                    anyhow::bail!("duplicate PCIe port name '{}'", p.name);
                }
            }
        }

        for switch in cfg.pcie_switches {
            let device_name = format!("pcie-switch:{}", switch.name);

            // Inherit the segment and RC index from the switch's parent port.
            let parent_port_info = port_info.get(switch.parent_port.as_str()).ok_or_else(|| {
                anyhow::anyhow!(
                    "switch '{}' parent port '{}' not found in any root complex",
                    switch.name,
                    switch.parent_port
                )
            })?;
            let parent_segment = parent_port_info.segment;
            let parent_rc_idx = parent_port_info.rc_idx;

            let msi_conn = pci_core::msi::MsiConnection::new();

            // Defer MSI wiring to after IOMMU setup.
            let msi_target = msi_conn.target().clone();

            deferred_msi_conns.push(DeferredMsiConn {
                msi_conn,
                segment: parent_segment,
                rc_idx: parent_rc_idx,
            });

            let switch_device = chipset_builder
                .arc_mutex_device(device_name)
                .on_pcie_port(vmotherboard::BusId::new(&switch.parent_port))
                .try_add(|_services| {
                    let downstream_ports = switch
                        .ports
                        .iter()
                        .map(pcie_topology::build_port_definition)
                        .collect();
                    let definition = pcie::switch::GenericPcieSwitchDefinition {
                        name: switch.name.clone().into(),
                        downstream_ports,
                        msi_target,
                    };
                    GenericPcieSwitch::new(definition)
                })?;

            // Query the switch's actual downstream port names instead of
            // reconstructing them from the naming convention.
            for p in switch_device.lock().downstream_ports() {
                if let Some(_existing) = port_info.insert(
                    p.name.clone(),
                    PortInfo {
                        segment: parent_segment,
                        bus_range: p.bus_range,
                        rc_idx: parent_rc_idx,
                    },
                ) {
                    anyhow::bail!("duplicate PCIe port name '{}'", p.name);
                }
            }

            let bus_id = vmotherboard::BusId::new(&switch.name);
            chipset_builder.register_weak_mutex_pcie_enumerator(bus_id, Box::new(switch_device));
        }

        // Collect SRAT generic-initiator sources from the configured
        // generic-initiator entries, which can target any named port including
        // switch downstream ports. This is the single place that validates and
        // resolves each entry: we check the referenced NUMA node exists and
        // look up the port in the live topology. We capture each port's live
        // bus-range handle here rather than predict a bus number; the actual
        // secondary bus is read from it at ACPI-build time, after PCI resource
        // assignment runs. `port_info` contains every root port and switch
        // downstream port at this point.
        let num_nodes = cfg.numa.nodes.len() as u32;
        let mut generic_initiator_sources = Vec::new();
        for gi in &cfg.pcie_generic_initiators {
            if gi.node >= num_nodes {
                anyhow::bail!(
                    "PCIe generic initiator port '{}' references NUMA node {} which does not exist (num_nodes={num_nodes})",
                    gi.port_name,
                    gi.node
                );
            }
            let pi = port_info.get(gi.port_name.as_str()).with_context(|| {
                format!(
                    "generic initiator port '{}' not found in PCIe topology",
                    gi.port_name
                )
            })?;

            // A generic initiator's SRAT entry references its device by a fixed
            // segment/bus/device/function. If the guest re-enumerates PCIe and
            // reassigns bus numbers, that BDF would no longer point at the
            // device and the proximity-domain association would be lost. Ask the
            // host bridge backing this initiator's root complex to instruct the
            // guest to preserve the firmware boot configuration (via the
            // "Ignore PCI Boot Configurations" _DSM). Note this is distinct from
            // `preserve_bars`, which pins host BAR addresses for the assignment
            // algorithm — a generic initiator needs only stable bus numbers.
            pcie_host_bridges[pi.rc_idx].preserve_boot_config = true;

            generic_initiator_sources.push(GenericInitiatorSource {
                bus_range: pi.bus_range.clone(),
                segment: pi.segment,
                vnode: gi.node,
            });
        }

        // Register the VFIO resolver, which spawns a container manager task
        // internally to share containers across assigned devices.
        #[cfg(target_os = "linux")]
        let (vfio_inspect, vfio_cdev_inspect) = 'vfio: {
            let Some(dma_mapper_client) = memory_manager.dma_mapper_client() else {
                break 'vfio (None, None);
            };
            let vfio_resolver = vfio_assigned_device::resolver::VfioDeviceResolver::new(
                driver_source.builder().build("vfio-container-mgr"),
                dma_mapper_client.clone(),
            );
            let handle = vfio_resolver.inspect_handle();
            resolver.add_async_resolver::<
                vm_resource::kind::PciDeviceHandleKind,
                _,
                vfio_assigned_device_resources::VfioDeviceHandle,
                _,
            >(vfio_resolver);

            // Register the VFIO cdev + iommufd resolver for devices opened
            // via the cdev interface. Spawns a VfioCdevManager task that
            // shares IOAS contexts across devices with the same --iommu ID.
            // Devices behind an accel-capable SMMU carry their nesting
            // context in the per-device DmaTarget, so no separate side-channel
            // is needed.
            let cdev_resolver = vfio_assigned_device::resolver::VfioCdevDeviceResolver::new(
                driver_source.builder().build("vfio-cdev-mgr"),
                dma_mapper_client,
            );
            let cdev_handle = cdev_resolver.inspect_handle();
            resolver.add_async_resolver::<
                vm_resource::kind::PciDeviceHandleKind,
                _,
                vfio_assigned_device_resources::VfioCdevDeviceHandle,
                _,
            >(cdev_resolver);

            (Some(handle), Some(cdev_handle))
        };

        // Instantiate the configured IOMMU devices and collapse the results
        // into the type-keyed enum.
        let iommu_devices = cfg_select! {
            guest_arch = "x86_64" => match &resolved_iommu {
                // Instantiate an AMD IOMMU on each root complex listed in
                // --amd-iommu. Each IOMMU is an RCiEP at device 0, function 0 on
                // its root complex's start bus with a distinct MMIO base address.
                // Per-device wrappers are created in the PCIe device loop below.
                ResolvedIommu::AmdVi(resolved) => {
                    IommuDevices::AmdVi(amd_iommu_wiring::setup_amd_iommu(
                        resolved,
                        &pcie_host_bridges,
                        &chipset_builder,
                        partition.as_ref(),
                        &gm,
                    )?)
                }
                // Instantiate an Intel VT-d unit on each root complex listed in
                // --intel-vtd. Each unit is a pure MMIO platform device (no PCI
                // config space), discovered by the guest via the DMAR ACPI table.
                ResolvedIommu::IntelVtd(resolved) => {
                    IommuDevices::IntelVtd(intel_vtd_wiring::setup_intel_vtd(
                        resolved,
                        &pcie_host_bridges,
                        &chipset_builder,
                        partition.as_ref(),
                        &gm,
                    )?)
                }
                ResolvedIommu::None => IommuDevices::None,
            },
            guest_arch = "aarch64" => match &resolved_iommu {
                // Instantiate SMMU devices and build port-level lookup maps.
                // When active, PCIe devices on the covered root complexes get
                // translating GuestMemory and SignalMsi wrappers that route DMA
                // and MSI writes through the emulated SMMUv3.
                ResolvedIommu::Smmu(resolved) => {
                    let acpi_available = match &cfg.load_mode {
                        // MP-table boot is x86-only; loading the firmware rejects it.
                        LoadMode::Linux {
                            boot_mode:
                                openvmm_defs::config::LinuxDirectBootMode::DeviceTree
                                | openvmm_defs::config::LinuxDirectBootMode::MpTable,
                            ..
                        } => false,
                        LoadMode::Linux {
                            boot_mode: openvmm_defs::config::LinuxDirectBootMode::Acpi,
                            ..
                        }
                        | LoadMode::Uefi { .. }
                        | LoadMode::Pcat { .. }
                        | LoadMode::Igvm { .. }
                        | LoadMode::None => true,
                    };
                    IommuDevices::Smmu(smmu_wiring::setup_smmu(
                        &cfg.pcie_root_complexes,
                        resolved,
                        &mut pcie_host_bridges,
                        &chipset_builder,
                        &gm,
                        acpi_available,
                    )?)
                }
                ResolvedIommu::None => IommuDevices::None,
            },
        };

        // Set up IOAPIC routing. When an x86 IOMMU covers the southbridge
        // IOAPIC (segment 0, bus 0), wrap the hypervisor's IoApicRouting
        // through that IOMMU's interrupt remapping table so IOAPIC-sourced
        // interrupts are translated via the guest's IRTEs and invalidation
        // commands trigger retranslation. The RID and the remapper come from
        // the same IOMMU, so ACPI discovery and runtime remapping agree.
        #[cfg(guest_arch = "x86_64")]
        let ioapic_iommu_rid: Option<u16> = {
            let ioapic_iommu = match &iommu_devices {
                IommuDevices::AmdVi(devices) => devices.ioapic_iommu.as_ref(),
                IommuDevices::IntelVtd(devices) => devices.ioapic_iommu.as_ref(),
                IommuDevices::None => None,
            };
            ioapic_iommu.map(|sel| {
                ioapic_routing.connect_remapper(sel.ioapic_rid, sel.remapper.clone());
                sel.ioapic_rid
            })
        };

        // Wire deferred root complex and switch MSI connections now that
        // IOMMU setup is complete. On x86_64, this applies IOMMU
        // interrupt remapping when the segment is covered.
        for deferred in deferred_msi_conns {
            #[cfg(guest_arch = "x86_64")]
            let iommu = x86_iommu_for_rc(&iommu_devices, deferred.rc_idx);
            pcie_wiring::PcieMsiPlatform {
                partition: partition.as_ref(),
                segment: deferred.segment,
                processor_topology: &processor_topology,
                #[cfg(guest_arch = "x86_64")]
                iommu,
            }
            .wrap_msi()
            .connect_to(&deferred.msi_conn);
        }

        // Resolve PCIe devices concurrently.
        //
        // When ITS is active, the root complex's ITS-wrapped SignalMsi
        // and IrqFd are shared across all devices on that complex. Each
        // device's MsiConnection carries a default BDF derived from the
        // port's AssignedBusRange, which the MsiTarget resolves lazily
        // at interrupt delivery time. When SMMU is enabled, per-device
        // wrappers translate IOVAs and MSI addresses through the emulated SMMU.
        // When the AMD IOMMU is enabled, per-device wrappers translate
        // IOVAs using the port's assigned bus range and remap MSIs using
        // the requester ID supplied by the PCI MSI path.

        try_join_all(cfg.pcie_devices.into_iter().map(|dev_cfg| {
            let chipset_builder = &chipset_builder;
            let driver_source = &driver_source;
            let resolver = &resolver;
            let gm = &gm;
            let partition = &partition;
            let mapper = &mapper;
            let port_info = &port_info;
            let processor_topology = &processor_topology;
            let iommu_devices = &iommu_devices;
            async move {
                let port_name: Arc<str> = dev_cfg.port_name.into();
                let pi = port_info.get(&port_name).ok_or_else(|| {
                    anyhow::anyhow!(
                        "device port '{}' not found in any root complex or switch",
                        port_name
                    )
                })?;

                let msi_conn = pci_core::msi::MsiConnection::new();

                let pcie_ctx =
                    pcie_wiring::build_device_wiring(pcie_wiring::PcieDeviceWiringParams {
                        msi_platform: pcie_wiring::PcieMsiPlatform {
                            partition: partition.as_ref(),
                            segment: pi.segment,
                            processor_topology,
                            #[cfg(guest_arch = "x86_64")]
                            iommu: x86_iommu_for_rc(iommu_devices, pi.rc_idx),
                        },
                        guest_memory: gm,
                        bus_range: &pi.bus_range,
                        msi: &msi_conn,
                        #[cfg(guest_arch = "aarch64")]
                        smmu: smmu_for_rc(iommu_devices, pi.rc_idx),
                    });

                vmm_core::device_builder::build_pcie_device(
                    vmm_core::device_builder::PciDeviceResolveContext {
                        driver_source,
                        resolver,
                        resource: dev_cfg.resource,
                        doorbell_registration: partition
                            .clone()
                            .into_doorbell_registration(Vtl::Vtl0),
                        shared_mem_mapper: Some(mapper),
                    },
                    chipset_builder,
                    port_name.clone(),
                    &pcie_ctx.dma_target,
                )
                .await?;

                pcie_ctx.connect_to(&msi_conn);

                anyhow::Ok(())
            }
        }))
        .await?;

        if let Some(vmbus_cfg) = cfg.vmbus {
            if !cfg.hypervisor.with_hv {
                anyhow::bail!("vmbus required hypervisor enlightements");
            }

            let synic = partition
                .synic()
                .context("failed to get partition synic access for vmbus")?;

            vmbus_redirect = vmbus_cfg.vtl2_redirect;
            let hvsock_channel = HvsockRelayChannel::new();

            let (vtl2_vmbus, vtl2_request_send) = if let Some(vtl2_vmbus_cfg) = cfg.vtl2_vmbus {
                let (server_request_send, server_request_recv) = mesh::channel();
                let vtl2_hvsock_channel = HvsockRelayChannel::new();
                let vtl2_max_version = vtl2_vmbus_cfg
                    .vmbus_max_version
                    .map(vmbus_core::MaxVersionInfo::new);

                let vmbus_driver = driver_source.simple();
                let vtl2_vmbus =
                    VmbusServer::builder(vmbus_driver.clone(), synic.clone(), gm.clone())
                        .vtl(Vtl::Vtl2)
                        .max_version(vtl2_max_version)
                        .max_restore_version(vtl2_max_version)
                        .hvsock_notify(Some(vtl2_hvsock_channel.server_half))
                        .external_requests(Some(server_request_recv))
                        .enable_mnf(true)
                        .build()
                        .context("failed to create VTL2 vmbus server")?;

                let vtl2_vmbus = VmbusServerHandle::new(
                    &vmbus_driver,
                    state_units.add("vtl2_vmbus"),
                    vtl2_vmbus,
                )
                .context("failed to add vmbus state unit")?;

                let relay = HvsockRelay::new(
                    vmbus_driver,
                    vtl2_vmbus.control().clone(),
                    vtl2_hvsock_channel.relay_half,
                    vtl2_vmbus_cfg.vsock_path.map(Into::into),
                    vtl2_vmbus_cfg.vsock_listener,
                )
                .context("failed to create vtl2 hvsock relay")?;

                vtl2_hvsock_relay = Some(relay);

                (Some(vtl2_vmbus), Some(server_request_send))
            } else {
                (None, None)
            };

            let vmbus_max_version = vmbus_cfg
                .vmbus_max_version
                .map(vmbus_core::MaxVersionInfo::new);
            let vmbus_driver = driver_source.simple();
            let vmbus = VmbusServer::builder(vmbus_driver.clone(), synic.clone(), gm.clone())
                .hvsock_notify(Some(hvsock_channel.server_half))
                .external_server(vtl2_request_send)
                .use_message_redirect(vmbus_cfg.vtl2_redirect)
                .max_version(vmbus_max_version)
                .max_restore_version(vmbus_max_version)
                .delay_max_version(matches!(cfg.load_mode, LoadMode::Uefi { .. }))
                .enable_mnf(true)
                .build()
                .context("failed to create vmbus server")?;

            // Start the vmbus kernel proxy if it's in use.
            #[cfg(windows)]
            if let Some(proxy_handle) = vmbus_cfg.vmbusproxy_handle {
                vmbus_proxy =
                    Some(
                        vmbus_server::ProxyIntegration::builder(
                            &vmbus_driver,
                            proxy_handle,
                            vmbus_server::ProxyServerInfo::new(vmbus.control()),
                        )
                        .vtl2_server(vtl2_vmbus.as_ref().map(|server| {
                            vmbus_server::ProxyServerInfo::new(server.control().clone())
                        }))
                        .memory(Some(&gm))
                        .build()
                        .await
                        .context("failed to start the vmbus proxy")?,
                    )
            }

            let vmbus = VmbusServerHandle::new(&vmbus_driver, state_units.add("vmbus"), vmbus)
                .context("failed to add vmbus state unit")?;

            let relay = HvsockRelay::new(
                vmbus_driver,
                vmbus.control().clone(),
                hvsock_channel.relay_half,
                vmbus_cfg.vsock_path.map(Into::into),
                vmbus_cfg.vsock_listener,
            )
            .context("failed to create hvsock relay")?;

            vtl0_hvsock_relay = Some(relay);
            vmbus_server = Some(vmbus);
            vtl2_vmbus_server = vtl2_vmbus;
        }

        #[cfg(all(windows, feature = "virt_whp"))]
        fn make_ids(
            name: &str,
            instance_id: Option<guid::Guid>,
        ) -> (String, String, guid::Guid, u64) {
            let guid = instance_id.unwrap_or_else(guid::Guid::new_random);
            // TODO: clarify how the device ID is constructed
            let device_id = (guid.data2 as u64) << 16 | (guid.data3 as u64 & 0xfff8);
            let vpci_device_name = format!("vpci:{guid}");
            let device_name = format!("{name}:vpci-{guid}");
            (vpci_device_name, device_name, guid, device_id)
        }

        // Synthetic devices
        {
            #[cfg(windows)]
            for nic_config in cfg.kernel_vmnics {
                let mut nic = vmswitch::kernel::KernelVmNic::new(
                    &guid::Guid::new_random(),
                    "nic",
                    "nic",
                    nic_config.mac_address.into(),
                    &nic_config.instance_id,
                    vmbus_proxy
                        .as_ref()
                        .context("missing vmbusproxy handle")?
                        .handle(),
                )
                .context("failed to create a kernel vmnic")?;

                nic.connect(&vmswitch::kernel::SwitchPortId {
                    switch: nic_config.switch_port_id.switch,
                    port: nic_config.switch_port_id.port,
                })
                .context("failed to connect kernel vmnic")?;

                nic.resume().context("failed to resume the kernel vmnic")?;
                kernel_vmnics.push(nic);
            }

            anyhow::ensure!(
                cfg.vpci_devices.is_empty() || partition.supports_virtual_devices(),
                "partition does not support VPCI devices"
            );
            if partition.supports_virtual_devices() {
                for dev_cfg in cfg.vpci_devices {
                    let vmbus = match dev_cfg.vtl {
                        DeviceVtl::Vtl0 => vmbus_server.as_ref().context("vmbus not enabled")?,
                        DeviceVtl::Vtl1 => anyhow::bail!("not supported"),
                        DeviceVtl::Vtl2 => vtl2_vmbus_server
                            .as_ref()
                            .context("VTL2 vmbus not enabled")?,
                    };

                    let vtl = match dev_cfg.vtl {
                        DeviceVtl::Vtl0 => Vtl::Vtl0,
                        DeviceVtl::Vtl1 => Vtl::Vtl1,
                        DeviceVtl::Vtl2 => Vtl::Vtl2,
                    };

                    vmm_core::device_builder::build_vpci_device(
                        vmm_core::device_builder::PciDeviceResolveContext {
                            driver_source: &driver_source,
                            resolver: &resolver,
                            resource: dev_cfg.resource,
                            doorbell_registration: partition
                                .clone()
                                .into_doorbell_registration(vtl),
                            shared_mem_mapper: Some(&mapper),
                        },
                        vmbus.control(),
                        &chipset_builder,
                        VpciBusConfig {
                            instance_id: dev_cfg.instance_id,
                            vtom: None,
                            vnode: dev_cfg
                                .vnode
                                .map(u16::try_from)
                                .transpose()
                                .context("vpci device vnode exceeds 65535")?,
                        },
                        gm.clone(),
                        |device_id| {
                            let hv_device = partition.new_virtual_device(
                                match dev_cfg.vtl {
                                    DeviceVtl::Vtl0 => Vtl::Vtl0,
                                    DeviceVtl::Vtl1 => Vtl::Vtl1,
                                    DeviceVtl::Vtl2 => Vtl::Vtl2,
                                },
                                device_id,
                            )?;
                            Ok((hv_device.clone(), hv_device.interrupt_mapper()))
                        },
                    )
                    .await?;
                }

                #[cfg(all(windows, feature = "virt_whp"))]
                for resource in cfg.vpci_resources {
                    let vmbus = vmbus_server
                        .as_ref()
                        .context("vmbus must be enabled to assign devices")?
                        .control()
                        .as_ref();

                    // TODO: abstract this behind the trait object properly.
                    let pd = &*partition as &dyn std::any::Any;
                    let p = pd.downcast_ref::<virt_whp::WhpPartition>().unwrap();
                    let (vpci_bus_name, device_name, instance_id, device_id) =
                        make_ids("assigned-device", None);

                    let hv_device = Arc::new(
                        p.new_physical_device(Vtl::Vtl0, device_id, resource.0)
                            .context("failed to get physical device for assignment")?,
                    );

                    let device = chipset_builder
                        .arc_mutex_device(device_name)
                        .with_external_pci()
                        .try_add(|services| {
                            virt_whp::device::AssignedPciDevice::new(
                                &mut services.register_mmio(),
                                hv_device.clone(),
                            )
                        })
                        .context("failed to assign device")?;

                    chipset_builder
                        .arc_mutex_device(vpci_bus_name)
                        .try_add_async(async |services| {
                            VpciBus::new(
                                &driver_source,
                                VpciBusConfig {
                                    instance_id,
                                    vtom: None,
                                    vnode: None,
                                },
                                device,
                                &mut services.register_mmio(),
                                vmbus,
                                crate::partition::VpciDevice::interrupt_mapper(hv_device),
                            )
                            .await
                        })
                        .await?;
                }
            }
        }

        // Add vmbus devices.
        let mut vmbus_devices = Vec::new();
        for (vtl, resource) in cfg.vmbus_devices {
            let vmbus = match vtl {
                DeviceVtl::Vtl0 => vmbus_server
                    .as_ref()
                    .context("failed to find vmbus for vtl0"),
                DeviceVtl::Vtl1 => anyhow::bail!("vtl1 scsi controllers unsupported"),
                DeviceVtl::Vtl2 => vtl2_vmbus_server
                    .as_ref()
                    .context("failed to find vmbus for vtl2"),
            }
            .with_context(|| format!("failed to resolve vmbus resource {}", resource.id()))?;
            vmbus_devices.push(
                offer_vmbus_device_handle_unit(
                    &driver_source,
                    &state_units,
                    vmbus,
                    &resolver,
                    resource,
                )
                .await?,
            );
        }

        // add virtio devices

        // Construct virtio devices. Virtio-mmio device addresses are resolved
        // by the memory layout allocator; each slot is a 4 KiB Mmio32
        // allocation indexed by the order of VirtioBus::Mmio devices.
        let mut pci_device_number = 10;
        let mut virtio_mmio_resources = virtio_mmio_devices.iter();
        let mut microvm_virtio_slots =
            microvm::VirtioMmioSlots::new(&cfg.microvm.sandbox_blocks, chipset_mmio, &mem_layout);
        for (bus, device) in cfg.virtio_devices.into_iter() {
            let id = device.id().to_string();
            let control = virtio::VirtioDeviceControl::new();
            let device = resolver
                .resolve(
                    device,
                    VirtioResolveInput {
                        driver_source: &driver_source,
                        control: &control,
                    },
                )
                .await?;
            match bus {
                VirtioBus::Mmio if cfg.machine_profile == MachineProfile::Microvm => {
                    microvm_virtio_slots.add_device(
                        &chipset_builder,
                        &driver_source,
                        &gm,
                        &partition,
                        &id,
                        device,
                        control,
                    )?;
                }
                VirtioBus::Mmio => {
                    let resources = virtio_mmio_resources
                        .next()
                        .expect("virtio-MMIO resources allocated");
                    let mmio_start = resources.base;
                    let id = format!("{id}-{mmio_start}");
                    let gm = gm.clone();
                    chipset_builder.arc_mutex_device(id).try_add(|services| {
                        VirtioMmioDevice::new(
                            device.0,
                            control,
                            &driver_source.simple(),
                            gm,
                            services.new_line(IRQ_LINE_SET, "interrupt", resources.irq_line()),
                            partition.clone().into_doorbell_registration(Vtl::Vtl0),
                            mmio_start,
                            0x1000,
                        )
                    })?;
                }
                VirtioBus::Pci => {
                    let pci_inta_line = pci_inta_line.context("missing PCI INT#A line")?;

                    let device_number = pci_device_number;
                    pci_device_number += 1;
                    pci_legacy_interrupts.push(((device_number, None), pci_inta_line));

                    let bus = if cfg.chipset.with_piix4_pci_bus {
                        pci_bus_id_piix4.clone()
                    } else {
                        pci_bus_id_generic.clone()
                    };

                    chipset_builder
                        .arc_mutex_device(format!("{id}-pci"))
                        .with_pci_addr(0, device_number, 0)
                        .on_pci_bus(bus)
                        .try_add(|services| {
                            VirtioPciDevice::new(
                                device.0,
                                control,
                                &driver_source.simple(),
                                gm.clone(),
                                PciInterruptModel::IntX(
                                    PciInterruptPin::IntA,
                                    services.new_line(IRQ_LINE_SET, "interrupt", pci_inta_line),
                                ),
                                partition.clone().into_doorbell_registration(Vtl::Vtl0),
                                &mut services.register_mmio(),
                                Some(&mapper),
                            )
                        })?;
                }
            }
        }

        let (chipset, devices) = chipset_builder.build()?;
        let (fatal_error_send, _fatal_error_recv) = mesh::channel();
        let chipset = vmm_core::vmotherboard_adapter::AdaptedChipset::new(
            chipset,
            // TODO: Support this being a cmd line option
            vmm_core::vmotherboard_adapter::FatalErrorPolicy::DebugBreak(fatal_error_send),
        );

        // create a new channel to intercept guest resets
        let (halt_send, halt_recv) = mesh::channel();

        let (partition_unit, vp_runners) = PartitionUnit::new(
            driver_source.simple(),
            state_units
                .add(PARTITION_UNIT_NAME)
                .depends_on(devices.chipset_unit())
                .depends_on(vmtime.handle()),
            partition.clone().into_vm_partition(),
            PartitionUnitParams {
                processor_topology: &processor_topology,
                active_vp_count: Some(instantiated_vp_count),
                halt_vps,
                halt_request_recv,
                client_notify_send: halt_send,
                vtl_guest_memory: [
                    Some(&gm),
                    None,
                    cfg.hypervisor.with_vtl2.is_some().then_some(&gm),
                ],
                debugger_rpc: cfg.debugger_rpc,
            },
        )
        .context("failed to create partition unit")?;

        // Start the VP backing threads.
        assert_eq!(
            vps.len(),
            vp_runners.len(),
            "every instantiated VP needs exactly one binder and one runner"
        );
        let vp_thread_bind = openvmm_defs::profile::ProfileSpan::start();
        try_join_all(vps.into_iter().zip(vp_runners).enumerate().map(
            |(vp_index, (mut vp, runner))| {
                let partition = partition.clone();
                let chipset = chipset.clone();
                let (send, recv) = mesh::oneshot();
                thread::Builder::new()
                    .name(format!("vp-{}", vp_index))
                    .spawn(move || {
                        let vp_bind = openvmm_defs::profile::ProfileSpan::start();
                        let bound = vp.bind();
                        complete_vp_bind_profile(vp_bind, vp_index);
                        match bound {
                            Ok(mut vp) => {
                                send.send(Ok(()));
                                block_on_vp(
                                    partition,
                                    VpIndex::new(vp_index as u32),
                                    vp.run(runner, &chipset),
                                )
                            }
                            Err(err) => {
                                send.send(Err(err));
                            }
                        }
                    })
                    .unwrap();

                async move {
                    recv.await
                        .unwrap()
                        .with_context(|| format!("failed to bind vp {vp_index}"))
                }
            },
        ))
        .await?;
        vp_thread_bind.complete("startup", "vp_thread_bind", Default::default());

        let dt_uarts = dt_uarts(&cfg.chipset_capabilities);
        let mut this = LoadedVm {
            state_units,
            running: false,
            snapshot_restore,
            snapshot_boundary: Default::default(),
            inner: LoadedVmInner {
                driver_source,
                resolver,
                partition_unit,
                partition,
                chipset_devices: devices,
                _vmtime: vmtime,
                #[cfg(guest_arch = "x86_64")]
                time_abi: time_abi_state,
                #[cfg(guest_arch = "x86_64")]
                reference_time,
                memory_manager,
                gm,
                vtl0_hvsock_relay,
                vtl2_hvsock_relay,
                vmbus_server,
                vtl2_vmbus_server,
                hypervisor_cfg: cfg.hypervisor,
                disable_guest_memory_locking: cfg.disable_guest_memory_locking,
                numa_cfg: cfg.numa,
                mem_layout,
                processor_topology,
                vmbus_redirect,
                input_distributor,
                vtl2_framebuffer_gpa_base,
                #[cfg(windows)]
                _vmbus_proxy: vmbus_proxy,
                #[cfg(windows)]
                _kernel_vmnics: kernel_vmnics,
                vmbus_devices,
                chipset_cfg: cfg.chipset,
                chipset_capabilities: cfg.chipset_capabilities,
                dt_uarts,
                firmware_event_send: cfg.firmware_event_send,
                machine_profile: cfg.machine_profile,
                load_mode: cfg.load_mode,
                virtio_mmio_devices,
                chipset_mmio,
                pci_legacy_interrupts,
                igvm_file,
                next_igvm_file: None,
                _vmgs_task: vmgs_task,
                vmgs_client_inspect_handle,
                #[cfg(target_os = "linux")]
                vfio_inspect,
                #[cfg(target_os = "linux")]
                vfio_cdev_inspect,
                halt_recv,
                client_notify_send,
                chipset: chipset.chipset.clone(),
                iommu_devices,
                #[cfg(guest_arch = "x86_64")]
                ioapic_iommu_rid,
                pcie_host_bridges,
                pcie_root_complexes,
                acpi_pcie_ejected: (!acpi_pcie_hotplug.is_empty()).then_some(acpi_pcie_ejected),
                acpi_pcie_hotplug,
                generic_initiator_sources,
                pcie_hotplug_devices: Vec::new(),
                dynamic_vpci_devices: Vec::new(),
            },
        };

        let result = async {
            if let Some(saved_state) = saved_state {
                let saved_state_restore = this.begin_snapshot_restore(&saved_state).await?;
                this.restore(saved_state)
                    .await
                    .context("loadedvm restore failed")?;
                this.finish_snapshot_restore(saved_state_restore).await?;
                anyhow::Ok(())
            } else {
                // Assign PCI bus numbers/BARs before building firmware so that
                // the ACPI tables (specifically the SRAT generic-initiator
                // entries) can read the assigned secondary bus numbers from the
                // root ports' bridge registers.
                this.assign_pci_resources().await?;
                this.inner.load_firmware(false).await
            }
        }
        .await;
        if let Err(err) = result {
            // Tear the VM down, as `run` does, instead of dropping it: a failed
            // start, as in the PCI resource assignment, can leave state units
            // running.
            this.teardown().await;
            return Err(err);
        }

        Ok(this)
    }
}

/// Emits the non-exclusive profile milestone of binding VP `vp_index`.
fn complete_vp_bind_profile(span: openvmm_defs::profile::ProfileSpan, vp_index: usize) {
    if vp_index == 0 {
        span.complete_milestone("startup", "vp_bind_bsp", Default::default());
    } else if openvmm_defs::profile::enabled() {
        span.complete_milestone(
            "startup",
            &format!("vp_bind_ap_{vp_index}"),
            Default::default(),
        );
    }
}

impl LoadedVmInner {
    fn slit_info(&self) -> Option<SlitInfo> {
        let num_nodes = self.numa_cfg.nodes.len();
        if num_nodes <= 1 && self.numa_cfg.distances.is_empty() {
            return None;
        }
        Some(SlitInfo {
            num_nodes,
            distances: self
                .numa_cfg
                .distances
                .iter()
                .map(|d| (d.src, d.dst, d.distance))
                .collect(),
        })
    }

    async fn load_firmware(&mut self, vtl2_only: bool) -> anyhow::Result<()> {
        let pcie_hotplug_slots: Vec<_> = self
            .acpi_pcie_hotplug
            .iter()
            .map(|hotplug| hotplug.slot)
            .collect();
        #[cfg(guest_arch = "aarch64")]
        let smmu_configs = match &self.iommu_devices {
            IommuDevices::Smmu(devices) => devices.firmware_configs(),
            IommuDevices::None => Vec::new(),
        };
        let cache_topology = if cfg!(guest_arch = "aarch64") {
            Some(
                cache_topology::CacheTopology::from_host()
                    .context("failed to get cache topology")?,
            )
        } else {
            None
        };
        let slit_info = self.slit_info();
        // Resolve each generic-initiator source to its assigned PCI bus now that
        // PCI resource assignment has programmed the root ports' bridge
        // bus-number registers. The device is function 0 of device 0 on the
        // port's secondary bus.
        let generic_initiators: Vec<GenericInitiator> = self
            .generic_initiator_sources
            .iter()
            .map(|s| {
                let (secondary_bus, _subordinate) = s.bus_range.bus_range();
                GenericInitiator {
                    segment: s.segment,
                    bus: secondary_bus,
                    device: 0,
                    function: 0,
                    vnode: s.vnode,
                }
            })
            .collect();
        let acpi_builder = AcpiTablesBuilder {
            processor_topology: &self.processor_topology,
            mem_layout: &self.mem_layout,
            cache_topology: cache_topology.as_ref(),
            pcie_host_bridges: &self.pcie_host_bridges,
            slit_info: slit_info.as_ref(),
            generic_initiators: &generic_initiators,
            arch: cfg_select! {
                guest_arch = "x86_64" => vmm_core::acpi_builder::AcpiArchConfig::X86 {
                    with_ioapic: self.chipset_capabilities.with_ioapic,
                    with_psp: self.chipset_cfg.with_generic_psp,
                    with_pic: self.chipset_capabilities.with_pic,
                    with_pit: self.chipset_capabilities.with_pit,
                    pm_base: PM_BASE,
                    acpi_irq: SYSTEM_IRQ_ACPI,
                    level_triggered_irqs: microvm::level_triggered_irqs(self.machine_profile),
                    iommu: match &self.iommu_devices {
                        IommuDevices::AmdVi(devices) => {
                            Some(vmm_core::acpi_builder::X86IommuAcpiConfig::AmdVi(
                                vmm_core::acpi_builder::AmdIommuIvrsConfig {
                                    pa_size: amd_iommu::PA_SIZE,
                                    va_size: amd_iommu::VA_SIZE,
                                    iommus: devices.acpi_configs.clone(),
                                    ioapic_rid: self.ioapic_iommu_rid,
                                },
                            ))
                        }
                        IommuDevices::IntelVtd(devices) => {
                            Some(vmm_core::acpi_builder::X86IommuAcpiConfig::IntelVtd(
                                vmm_core::acpi_builder::IntelVtdDmarConfig {
                                    host_address_width: 48,
                                    units: devices.acpi_configs.clone(),
                                    ioapic_rid: self.ioapic_iommu_rid,
                                },
                            ))
                        }
                        IommuDevices::None => None,
                    },
                },
                guest_arch = "aarch64" => vmm_core::acpi_builder::AcpiArchConfig::Aarch64 {
                    hypervisor_vendor_identity: if self.hypervisor_cfg.with_hv {
                        u64::from_le_bytes(*b"MsHyperV")
                    } else {
                        0
                    },
                    virt_timer_ppi: self.processor_topology.virt_timer_ppi(),
                    smmu: smmu_configs.clone(),
                },
            },
        };

        if vtl2_only {
            assert!(matches!(self.load_mode, LoadMode::Igvm { .. }));
        }

        #[cfg_attr(not(guest_arch = "x86_64"), expect(unused_mut))]
        let InitialLoad {
            mut regs,
            page_imports: initial_page_imports,
        } = match &self.load_mode {
            LoadMode::None => return Ok(()),
            #[cfg(guest_arch = "x86_64")]
            &LoadMode::Linux {
                ref kernel,
                ref initrd,
                ref cmdline,
                isolation,
                boot_mode: openvmm_defs::config::LinuxDirectBootMode::MpTable,
                ref smbios,
                ..
            } => microvm::load_linux_x86_mptable(self, kernel, initrd, cmdline, isolation, smbios)?,
            #[cfg(guest_arch = "x86_64")]
            &LoadMode::Linux {
                ref kernel,
                ref initrd,
                ref cmdline,
                enable_serial,
                isolation,
                boot_mode,
                ref smbios,
            } => {
                match boot_mode {
                    openvmm_defs::config::LinuxDirectBootMode::DeviceTree => {
                        anyhow::bail!("device tree boot mode is not supported on x86_64");
                    }
                    openvmm_defs::config::LinuxDirectBootMode::Acpi => {}
                    openvmm_defs::config::LinuxDirectBootMode::MpTable => unreachable!(),
                }
                let isolation = match (isolation, self.hypervisor_cfg.with_isolation) {
                    (
                        openvmm_defs::config::LinuxIsolationConfig::Snp {
                            restricted_injection,
                        },
                        Some(openvmm_defs::config::IsolationType::Snp { .. }),
                    ) => super::vm_loaders::linux::KernelIsolationConfig::Snp(
                        super::vm_loaders::linux::SnpKernelConfig {
                            c_bit: self
                                .partition
                                .caps()
                                .snp_c_bit
                                .context("missing SNP C-bit CPUID information")?,
                            restricted_injection,
                        },
                    ),
                    (
                        openvmm_defs::config::LinuxIsolationConfig::None,
                        Some(openvmm_defs::config::IsolationType::Snp { .. }),
                    ) => anyhow::bail!("SNP partition requires SNP Linux loader configuration"),
                    (openvmm_defs::config::LinuxIsolationConfig::Snp { .. }, _) => {
                        anyhow::bail!("SNP Linux loader configuration requires SNP isolation")
                    }
                    (openvmm_defs::config::LinuxIsolationConfig::None, _) => {
                        super::vm_loaders::linux::KernelIsolationConfig::None
                    }
                };
                let kernel_config = super::vm_loaders::linux::KernelConfig {
                    kernel,
                    initrd,
                    cmdline,
                    mem_layout: &self.mem_layout,
                    isolation,
                    smbios,
                };
                super::vm_loaders::linux::load_linux_x86(
                    &kernel_config,
                    &self.gm,
                    self.partition.caps(),
                    &self.processor_topology.vp_arch(VpIndex::BSP),
                    |gpa| {
                        let tables = acpi_builder.build_acpi_tables_with_pcie_hotplug(
                            gpa,
                            &pcie_hotplug_slots,
                            |dsdt| {
                                add_devices_to_dsdt_x64(
                                    dsdt,
                                    &self.chipset_cfg,
                                    &self.chipset_capabilities,
                                    enable_serial,
                                    self.vmbus_server.is_some(),
                                    &self.chipset_mmio,
                                    &self.virtio_mmio_devices,
                                    &self.pci_legacy_interrupts,
                                )
                            },
                        );

                        loader::linux::AcpiTables {
                            rsdp: tables.rsdp,
                            tables: tables.tables,
                        }
                    },
                )?
            }
            #[cfg(guest_arch = "aarch64")]
            &LoadMode::Linux {
                ref kernel,
                ref initrd,
                ref cmdline,
                enable_serial,
                isolation,
                boot_mode,
                ref smbios,
            } => {
                use openvmm_defs::config::LinuxDirectBootMode;

                if isolation != openvmm_defs::config::LinuxIsolationConfig::None {
                    anyhow::bail!("SNP Linux loader configuration is not supported on aarch64");
                }
                if boot_mode == LinuxDirectBootMode::MpTable {
                    anyhow::bail!("MP-table boot mode is not supported on aarch64");
                }
                let kernel_config = super::vm_loaders::linux::KernelConfig {
                    kernel,
                    initrd,
                    cmdline,
                    mem_layout: &self.mem_layout,
                    isolation: super::vm_loaders::linux::KernelIsolationConfig::None,
                    smbios,
                };

                let build_acpi = if boot_mode == LinuxDirectBootMode::Acpi {
                    Some(|rsdp_gpa: u64| {
                        acpi_builder.build_acpi_tables_with_pcie_hotplug(
                            rsdp_gpa,
                            &pcie_hotplug_slots,
                            |dsdt| {
                                add_devices_to_dsdt_arm64(
                                    dsdt,
                                    &self.chipset_capabilities,
                                    enable_serial,
                                    self.vmbus_server.is_some(),
                                    &self.chipset_mmio,
                                    self.hypervisor_cfg.with_hv,
                                    &self.virtio_mmio_devices,
                                )
                            },
                        )
                    })
                } else {
                    None
                };

                super::vm_loaders::linux::load_linux_arm64(
                    &kernel_config,
                    &self.gm,
                    &self.dt_uarts,
                    linux_arm64_console(&self.dt_uarts, enable_serial),
                    &self.processor_topology,
                    &self.pcie_host_bridges,
                    &smmu_configs,
                    &self.chipset_mmio,
                    &self.virtio_mmio_devices,
                    build_acpi,
                )?
            }
            &LoadMode::Uefi {
                ref firmware,
                enable_debugging,
                enable_memory_protections,
                disable_frontpage,
                tpm_version,
                enable_battery,
                enable_serial,
                enable_vpci_boot,
                uefi_console_mode,
                default_boot_always_attempt,
                ref smbios,
                enable_vmbus,
                force_dma_bounce,
                enable_hv,
                hibernation_enabled,
                force_firmware_version,
            } => {
                let acpi_tables = [
                    // MADT
                    Some(acpi_builder.build_madt()),
                    // SRAT
                    Some(acpi_builder.build_srat()),
                    // SLIT
                    acpi_builder.build_slit(),
                    // MCFG
                    (!self.pcie_host_bridges.is_empty()).then(|| acpi_builder.build_mcfg()),
                    // PPTT
                    cache_topology.is_some().then(|| acpi_builder.build_pptt()),
                    // IORT
                    acpi_builder.build_iort(),
                    // IVRS (AMD IOMMU)
                    acpi_builder.build_ivrs(),
                    // DMAR (Intel VT-d)
                    acpi_builder.build_dmar(),
                    // UEFI supplies its own DSDT; supplement it with our devices.
                    build_ssdt(&self.chipset_capabilities, &self.virtio_mmio_devices),
                ];
                let acpi_tables: Vec<_> =
                    acpi_tables.iter().flatten().map(|t| t.as_ref()).collect();

                let load_settings = super::vm_loaders::uefi::UefiLoadSettings {
                    debugging: enable_debugging,
                    memory_protections: enable_memory_protections,
                    frontpage: !disable_frontpage,
                    tpm: tpm_version.is_some(),
                    tpm_large_buffers: tpm_version.is_some_and(|v| v >= TpmVersion::V185),
                    battery: enable_battery,
                    guest_watchdog: self.chipset_capabilities.with_guest_watchdog,
                    vpci_boot: enable_vpci_boot,
                    serial: enable_serial,
                    uefi_console_mode,
                    default_boot_always_attempt,
                    smbios: (**smbios).clone(),
                    vmbus: enable_vmbus,
                    force_dma_bounce,
                    hv: enable_hv,
                    hibernation: hibernation_enabled,
                    disable_sha1_pcr: tpm_version.is_some_and(|v| v >= TpmVersion::V185),
                    force_firmware_version,
                };
                let regs =
                    super::vm_loaders::uefi::load_uefi(&super::vm_loaders::uefi::LoadUefiParams {
                        firmware,
                        caps: self.partition.caps(),
                        gm: &self.gm,
                        processor_topology: &self.processor_topology,
                        mem_layout: &self.mem_layout,
                        pcie_host_bridges: &self.pcie_host_bridges,
                        pcie_hotplug_slots: &pcie_hotplug_slots,
                        settings: load_settings,
                        chipset_mmio: &self.chipset_mmio,
                        acpi_tables: &acpi_tables,
                    })?;

                InitialLoad {
                    regs,
                    page_imports: Vec::new(),
                }
            }
            #[cfg(guest_arch = "x86_64")]
            LoadMode::Pcat { .. } => {
                let regs = super::vm_loaders::pcat::load_pcat(&self.gm, &self.mem_layout)?;

                InitialLoad {
                    regs,
                    page_imports: Vec::new(),
                }
            }
            &LoadMode::Igvm {
                file: _,
                ref cmdline,
                vtl2_base_address,
                com_serial,
                personality,
            } => {
                let madt = acpi_builder.build_madt();
                let srat = acpi_builder.build_srat();
                let slit = acpi_builder.build_slit();
                const ENTROPY_SIZE: usize = 64;
                let mut entropy = [0u8; ENTROPY_SIZE];
                getrandom::fill(&mut entropy).unwrap();

                let params = crate::worker::vm_loaders::igvm::LoadIgvmParams {
                    igvm_file: self.igvm_file.as_ref().expect("should be already read"),
                    igvm_isolation_type: super::vm_loaders::igvm::igvm_isolation_type(
                        self.hypervisor_cfg
                            .with_isolation
                            .map(Into::into)
                            .unwrap_or(virt::IsolationType::None),
                    ),
                    gm: &self.gm,
                    processor_topology: &self.processor_topology,
                    mem_layout: &self.mem_layout,
                    cmdline,
                    acpi_tables: super::vm_loaders::igvm::AcpiTables {
                        madt: &madt,
                        srat: &srat,
                        slit: slit.as_deref(),
                        pptt: None,
                    },
                    vtl2_base_address,
                    vtl2_framebuffer_gpa_base: self.vtl2_framebuffer_gpa_base,
                    vtl2_only,
                    with_vmbus_redirect: self.vmbus_redirect,
                    dt_uarts: &self.dt_uarts,
                    console: com_serial,
                    entropy: Some(&entropy),
                    chipset_mmio: self.chipset_mmio,
                    pcie_host_bridges: &self.pcie_host_bridges,
                    personality,
                };
                super::vm_loaders::igvm::load_igvm(params)?
            }

            #[expect(clippy::allow_attributes)]
            #[allow(unreachable_patterns)]
            _ => anyhow::bail!("load mode not supported on this platform"),
        };

        // Don't setup variable MTRRs if VTL2 is present. It's expected that
        // VTL2 will setup MTRRs for VTL0 if needed.
        #[cfg(guest_arch = "x86_64")]
        if self.hypervisor_cfg.with_vtl2.is_none() {
            regs.extend(loader::common::compute_variable_mtrrs(
                &self.mem_layout,
                self.partition.caps().physical_address_width,
                self.chipset_mmio.low,
                self.chipset_mmio.high,
            ));
        }

        let initial_regs = initial_regs(
            &regs,
            self.partition.caps(),
            &self.processor_topology.vp_arch(VpIndex::BSP),
        );

        tracing::debug!(?initial_regs, "initial_registers");
        self.partition_unit
            .set_initial_regs(
                if self.hypervisor_cfg.with_vtl2.is_some() {
                    Vtl::Vtl2
                } else {
                    Vtl::Vtl0
                },
                initial_regs,
            )
            .await
            .context("failed to set initial register state")?;

        // Only finalize initial page imports on isolated partitions.
        //
        // TODO: Today with SNP guests, this issues a SNP_LAUNCH_FINISH on the
        // only supported backend KVM, so load the initial registers before
        // finalizing the imported pages. We should revisit this in the future
        // when KVM supports loading VMSA pages, which would probably be
        // imported as a page, not registers, along with revisiting other
        // isolation architectures and backends.
        if self.hypervisor_cfg.with_isolation.is_some() {
            tracing::debug!(?initial_page_imports);
            self.partition_unit
                .accept_initial_pages(initial_page_imports)
                .await
                .context("failed to finalize initial page imports")?;
        }

        Ok(())
    }
}

impl LoadedVm {
    #[tracing::instrument(name = "resume_vm", target = "openvmm::perf", skip_all)]
    async fn resume(&mut self) -> anyhow::Result<bool> {
        if self.running {
            return Ok(false);
        }
        self.start_state_units().await?;
        self.running = true;
        Ok(true)
    }

    /// Starts the state units, first measuring the time ABI's guest TSC
    /// offset, which must follow the TSC writes of a cold boot, a restore, or
    /// a reset and precede any VP run.
    async fn start_units(&mut self) -> anyhow::Result<()> {
        #[cfg(guest_arch = "x86_64")]
        if let Some(time_abi) = &self.inner.time_abi {
            time_abi
                .measure_offset()
                .context("failed to measure the guest TSC offset")?;
        }
        self.state_units.start().await
    }

    /// Pauses the VM, returning true if it was running.
    ///
    /// Fails if a state unit does not stop. The VM no longer runs then, but
    /// state units still may, which [`Self::units_left_running`] reports.
    async fn pause(&mut self) -> anyhow::Result<bool> {
        if !self.running {
            return Ok(false);
        }
        self.running = false;
        self.state_units.stop().await?;
        Ok(true)
    }

    /// Returns true if state units run while the VM does not, as a failed
    /// stop, or a start whose rollback did not stop every unit, leaves them.
    /// They can never start again, so the VM must be torn down.
    fn units_left_running(&self) -> bool {
        self.state_units.is_running() && !self.running
    }

    /// Assign PCI bus numbers and BAR addresses for all boot modes.
    ///
    /// This pre-programs PCI config space (bus numbers, bridge windows,
    /// BAR addresses) before the guest starts. For UEFI, the firmware
    /// is told via a config flag to skip its own PCI enumeration and
    /// use the pre-assigned resources. For Linux direct boot, this is
    /// required since there is no firmware to do PCI enumeration.
    ///
    /// This must only be called on clean boot or reset, not on
    /// snapshot restore (where config space is already populated from
    /// saved state).
    ///
    /// Config space accesses go through device state units (via the ECAM
    /// MMIO path), so devices must be running. This method temporarily
    /// starts state units with VPs held stopped, performs the assignment,
    /// then stops state units again. The caller is responsible for
    /// resuming normally afterward.
    async fn assign_pci_resources(&mut self) -> anyhow::Result<()> {
        if self.inner.pcie_host_bridges.is_empty() {
            return Ok(());
        }

        // Hold VPs so they don't execute when state units start the
        // partition unit.
        let stop_guard = self.inner.partition_unit.temporarily_stop_vps().await;

        // Start state units so device config space is accessible. This also
        // freezes SMMU capabilities before firmware reads them.
        self.start_units()
            .await
            .context("failed to start devices for PCI resource assignment")?;
        let result = ecam_config_access::assign_pci_resources_for_root_complexes(
            &self.inner.chipset,
            &self.inner.pcie_host_bridges,
        )
        .await
        .context("PCI resource assignment failed");

        // Stop state units again; the caller will resume normally.
        let stopped = self
            .state_units
            .stop()
            .await
            .context("failed to stop devices after PCI resource assignment");
        drop(stop_guard);

        // Devices that did not stop can never start again, which outweighs a
        // failed assignment.
        stopped.and(result)
    }

    pub async fn run(
        mut self,
        driver: &impl SpawnDriver,
        mut rpc_recv: mesh::Receiver<VmRpc>,
        mut worker_rpc: mesh::Receiver<WorkerRpc<RestartState>>,
    ) {
        enum Event {
            WorkerRpc(Result<WorkerRpc<RestartState>, mesh::RecvError>),
            VmRpc(Result<VmRpc, mesh::RecvError>),
            Halt(Result<HaltReason, mesh::RecvError>),
            DeviceRemoved,
            AcpiPcieEjected(acpi_pcie::EjectCompletion),
            SnapshotBoundary(microvm::SnapshotBoundaryEvent),
            Restore(restore::RestoreEvent),
        }

        // Start a task to handle state unit inspections by filtering the worker
        // RPC requests. This is done so that inspect on state units works even
        // during state transitions.
        let (worker_rpc_send, worker_rpc_recv) = mesh::channel();
        let _filter_rpc_task = driver.spawn("loaded-vm-worker-rpc-filter", {
            let state_units = self.state_units.inspector();
            async move {
                while let Some(rpc) = worker_rpc.next().await {
                    match rpc {
                        WorkerRpc::Inspect(req) => req.respond(|resp| {
                            resp.merge(&state_units)
                                .merge(inspect::send(&worker_rpc_send, WorkerRpc::Inspect));
                        }),
                        rpc => worker_rpc_send.send(rpc),
                    }
                }
            }
        });
        let mut worker_rpc = worker_rpc_recv;
        let mut device_removal = DeviceRemovalState::default();
        let mut deferred = VecDeque::new();

        loop {
            // A failed stop, or a start whose rollback did not stop every
            // unit, leaves state units running while the VM is paused. They
            // can never start again, so tear the VM down.
            if self.units_left_running() {
                tracing::error!("state units failed to stop; tearing down the VM");
                break;
            }
            let queued = if !device_removal.is_pending() {
                deferred.pop_front()
            } else {
                None
            };
            let event: Event = if let Some(event) = queued {
                event
            } else {
                let a = rpc_recv.recv().map(Event::VmRpc);
                let b = worker_rpc.recv().map(Event::WorkerRpc);
                let c = self.inner.halt_recv.recv().map(Event::Halt);
                let d = device_removal.wait().map(|()| Event::DeviceRemoved);
                let e = async {
                    if let Some(ejected) = &mut self.inner.acpi_pcie_ejected {
                        match ejected.recv().await {
                            Ok(response) => return Event::AcpiPcieEjected(response),
                            Err(error) => tracing::error!(%error, "ACPI PCIe eject channel closed"),
                        }
                        self.inner.acpi_pcie_ejected = None;
                    }
                    std::future::pending().await
                };
                let f = self.snapshot_boundary.recv().map(Event::SnapshotBoundary);
                let g = self.snapshot_restore.next_event(driver).map(Event::Restore);
                (a, b, c, d, e, f, g).race().await
            };

            let event = match event {
                Event::VmRpc(Ok(message)) => match self.filter_vm_rpc(message) {
                    Some(message) => Event::VmRpc(Ok(message)),
                    None => continue,
                },
                Event::WorkerRpc(Ok(message)) => match self.filter_worker_rpc(message) {
                    Some(message) => Event::WorkerRpc(Ok(message)),
                    None => continue,
                },
                event => event,
            };

            let wait_for_removal = match &event {
                Event::WorkerRpc(Ok(WorkerRpc::Restart(_))) => true,
                Event::AcpiPcieEjected(_) => true,
                Event::VmRpc(Ok(rpc)) => !can_run_during_device_removal(rpc),
                _ => false,
            };
            if device_removal.is_pending() && wait_for_removal {
                deferred.push_back(event);
                continue;
            }

            match event {
                Event::DeviceRemoved => {}
                Event::AcpiPcieEjected((index, response)) => {
                    let port = &self.inner.acpi_pcie_hotplug[index as usize].port;
                    if let Some(index) = self.inner.pcie_hotplug_devices.iter()
                        .position(|(name, _, _)| name == port)
                    {
                        let (_, unit, device) = self.inner.pcie_hotplug_devices.remove(index);
                        device_removal.start(driver, async move {
                            unit.remove().await;
                            drop(device);
                            if let Some(response) = response {
                                response.complete(Ok(()));
                            }
                        });
                    } else {
                        let error = anyhow::anyhow!("ACPI PCIe eject on '{port}' has no tracked device");
                        tracing::error!(%error);
                        if let Some(response) = response {
                            response.complete(Err(RemoteError::new(error)));
                        }
                    }
                }
                Event::WorkerRpc(Err(_)) => break,
                Event::WorkerRpc(Ok(message)) => match message {
                    WorkerRpc::Stop => break,
                    WorkerRpc::Restart(rpc) => {
                        let mut stopped = false;
                        let mut stop_failed = false;
                        // First run the non-destructive operations.
                        let r = async {
                            let shared_memory = self.inner.memory_manager.shared_memory_backing();
                            if shared_memory.is_none() {
                                anyhow::bail!(
                                    "restart requires a single exportable file-backed memory backing"
                                );
                            }
                            if self.running {
                                if let Err(error) = self.state_units.stop().await {
                                    stop_failed = true;
                                    return Err(error);
                                }
                                stopped = true;
                            }
                            let saved_state = self.save().await?;
                            anyhow::Ok((shared_memory, saved_state))
                        }
                        .await;
                        match r {
                            Ok((shared_memory, saved_state)) => {
                                rpc.complete(Ok(self
                                    .serialize(rpc_recv, shared_memory, saved_state)
                                    .await));

                                return;
                            }
                            Err(err) => {
                                if stop_failed {
                                    // The state units that did not stop can
                                    // never start again, so tear the VM down.
                                    rpc.complete(Err(RemoteError::new(err.context(
                                        "worker restart failed and the VM could not stop",
                                    ))));
                                    break;
                                }
                                if stopped {
                                    if let Err(start_error) = self.start_units().await {
                                        rpc.complete(Err(RemoteError::new(start_error.context(
                                            "worker restart failed and the VM could not resume",
                                        ))));
                                        break;
                                    }
                                }
                                rpc.complete(Err(RemoteError::new(err)));
                            }
                        }
                    }
                    WorkerRpc::Inspect(deferred) => deferred.respond(|resp| {
                        resp.field("device_removal_pending", device_removal.is_pending())
                            .field("memory", &self.inner.memory_manager)
                            .field("memory_layout", &self.inner.mem_layout)
                            .field("resolver", &self.inner.resolver)
                            .field("vmgs", &self.inner.vmgs_client_inspect_handle);
                        #[cfg(target_os = "linux")]
                        resp.field("vfio", &self.inner.vfio_inspect)
                            .field("vfio_cdev", &self.inner.vfio_cdev_inspect);
                    }),
                },
                Event::VmRpc(Err(_)) => break,
                Event::VmRpc(Ok(message)) => match message {
                    VmRpc::Reset(rpc) => {
                        let result = self.reset(true).await;
                        // State units that run while the VM is paused were left
                        // by a failed start, and can never start again. Tear
                        // the VM down, as after a failed restart. A reset that
                        // the partition does not support fails before it
                        // pauses the VM, and leaves the VM running.
                        let start_failed =
                            result.is_err() && !self.running && self.state_units.is_running();
                        rpc.complete(result.map_err(RemoteError::new));
                        if start_failed {
                            break;
                        }
                    }
                    VmRpc::ClearHalt(rpc) => {
                        rpc.handle(async |()| self.inner.partition_unit.clear_halt().await)
                            .await
                    }
                    VmRpc::Resume(rpc) => match self.resume().await {
                        Ok(resumed) => rpc.complete(Ok(resumed)),
                        Err(error) => {
                            rpc.complete(Err(RemoteError::new(
                                error.context("failed to resume VM"),
                            )));
                            // A failed start that left state units running
                            // left units that can never start again. Tear the
                            // VM down, as after a failed restart. One that
                            // stopped every unit again, as a failed start
                            // confirmation does, leaves the VM paused, and a
                            // later resume can start it again.
                            if self.state_units.is_running() {
                                break;
                            }
                        }
                    },
                    VmRpc::Pause(rpc) => {
                        rpc.handle_failable(async |()| self.pause().await).await
                    }
                    VmRpc::Save(rpc) => {
                        rpc.handle_failable(async |()| self.save().await.map(ProtobufMessage::new))
                            .await
                    }
                    VmRpc::QuiesceForSnapshot(rpc) => {
                        rpc.handle(async |()| self.quiesce_for_snapshot().await)
                            .await;
                    }
                    VmRpc::ResumeAfterFailedSnapshot(rpc) => {
                        rpc.handle_failable(async |()| self.resume_after_failed_snapshot().await)
                            .await;
                    }
                    VmRpc::ReleaseSnapshotBoundary(rpc) => {
                        rpc.handle_failable(async |()| self.release_snapshot_boundary().await)
                            .await
                    }
                    VmRpc::Nmi(rpc) => rpc.handle_sync(|vpindex| {
                        if vpindex < self.inner.processor_topology.vp_count() {
                            // Send an NMI MSI to the processor. We could raise
                            // LINT1 instead, which would allow the guest to
                            // reconfigure the LINT to do something other than
                            // an NMI. Since this is for diagnostics, that
                            // doesn't seem like what we want.
                            //
                            // AARCH64-TODO: is there an equivalent?
                            #[cfg(guest_arch = "x86_64")]
                            self.inner.partition.request_apic_interrupt(
                                Vtl::Vtl0,
                                virt::irqcon::ApicInterrupt::new(
                                    virt::irqcon::DeliveryMode::NMI,
                                    self.inner
                                        .processor_topology
                                        .vp_arch(VpIndex::new(vpindex))
                                        .apic_id,
                                    0,
                                ),
                            );
                        }
                    }),
                    VmRpc::AddVmbusDevice(rpc) => {
                        rpc.handle_failable(async |(vtl, resource)| {
                            let vmbus = match vtl {
                                DeviceVtl::Vtl0 => self.inner.vmbus_server.as_ref(),
                                DeviceVtl::Vtl1 => None,
                                DeviceVtl::Vtl2 => self.inner.vtl2_vmbus_server.as_ref(),
                            }
                            .context("no vmbus available")?;
                            let device = offer_vmbus_device_handle_unit(
                                &self.inner.driver_source,
                                &self.state_units,
                                vmbus,
                                &self.inner.resolver,
                                resource,
                            )
                            .await?;
                            if let Err(error) = self.state_units.start_stopped_units().await {
                                // Dropping the channel unit revokes the channel.
                                drop(device.remove().await);
                                return Err(error);
                            }
                            self.inner.vmbus_devices.push(device);
                            anyhow::Ok(())
                        })
                        .await
                    }
                    VmRpc::ConnectHvsock(rpc) => {
                        let ((mut ctx, service_id, vtl), response) = rpc.split();
                        if let Some(relay) = self.hvsock_relay(vtl) {
                            let fut = relay.connect(&mut ctx, service_id);
                            driver
                                .spawn("vmrpc-hvsock-connect", async move {
                                    response.complete(fut.await.map_err(RemoteError::new))
                                })
                                .detach();
                        } else {
                            response.complete(Err(RemoteError::new(anyhow::anyhow!(
                                "hvsock is not available"
                            ))));
                        }
                    }
                    VmRpc::AddHvsockListener(rpc) => {
                        rpc.handle_failable_sync(|(vtl, service_id, listener)| {
                            self.hvsock_relay_mut(vtl)
                                .context("hvsock is not available")?
                                .add_service_listener(service_id, listener)
                        })
                    }
                    VmRpc::RemoveHvsockListener(rpc) => {
                        rpc.handle(async |(vtl, service_id)| {
                            let relay = self
                                .hvsock_relay_mut(vtl)
                                .context("hvsock is not available")
                                .map_err(RemoteError::new)?;
                            relay
                                .remove_service_listener(service_id)
                                .await
                                .map_err(RemoteError::new)
                        })
                        .await
                    }
                    VmRpc::PulseSaveRestore(rpc) => {
                        rpc.handle(async |()| {
                            if !self.inner.partition.supports_reset() {
                                return Err(PulseSaveRestoreError::ResetNotSupported);
                            }
                            self.ensure_acpi_pcie_slots_idle_for_save()?;
                            let paused = self.pause().await?;
                            self.save_reset_restore().await?;

                            if paused {
                                self.resume()
                                    .await
                                    .context("failed to resume VM after save and restore")?;
                            }
                            Ok(())
                        })
                        .await;
                        // State units that run while the VM is paused were left
                        // by a failed resume, and can never start again. Tear
                        // the VM down, as after a failed reset.
                        if !self.running && self.state_units.is_running() {
                            break;
                        }
                    }
                    VmRpc::StartReloadIgvm(rpc) => {
                        rpc.handle_failable_sync(|file| self.start_reload_igvm(&file))
                    }
                    VmRpc::CompleteReloadIgvm(rpc) => {
                        rpc.handle_failable(async |complete| {
                            self.complete_reload_igvm(complete).await
                        })
                        .await
                    }
                    VmRpc::ReadMemory(rpc) => {
                        rpc.handle_failable_sync(|(gpa, size)| {
                            read_memory::read_guest_memory(&self.inner.gm, gpa, size)
                        });
                    }
                    VmRpc::WriteMemory(rpc) => rpc.handle_failable_sync(|(gpa, bytes)| {
                        self.inner.gm.write_at(gpa, bytes.as_slice())
                    }),
                    VmRpc::UpdateCliParams(rpc) => {
                        rpc.handle_failable_sync(|params| match &mut self.inner.load_mode {
                            LoadMode::Igvm { cmdline, .. } => {
                                *cmdline = params;
                                Ok(())
                            }
                            _ => anyhow::bail!(
                                "Updating command line parameters is only supported for Igvm load mode"
                            ),
                        })
                    }
                    VmRpc::AddPcieDevice(rpc) => {
                        rpc.handle_failable(async |(port_name, resource)| {
                            let acpi_slot = self.inner.acpi_pcie_hotplug.iter()
                                .find(|slot| slot.port == port_name);
                            if acpi_slot.is_some() {
                                anyhow::ensure!(
                                    !self.inner.pcie_hotplug_devices.iter().any(|(name, _, _)| name == &port_name),
                                    "ACPI PCIe slot '{port_name}' is occupied or awaiting cleanup"
                                );
                                acpi_pcie::validate_endpoint(resource.id())?;
                            }
                            let (rc_idx, rc, bus_range) = self.inner.pcie_root_complexes.iter()
                                .enumerate()
                                .find_map(|(idx, rc)| {
                                    rc.lock()
                                        .downstream_ports()
                                        .into_iter()
                                        .find(|port| port.name.as_ref() == port_name)
                                        .map(|port| (idx, rc, port.bus_range))
                                })
                                .ok_or_else(|| anyhow::anyhow!("port '{}' not found in any root complex", port_name))?;

                            let segment = self.inner.pcie_host_bridges[rc_idx].segment;
                            let msi_conn = pci_core::msi::MsiConnection::new();

                            let pcie_ctx = pcie_wiring::build_device_wiring(
                                pcie_wiring::PcieDeviceWiringParams {
                                    msi_platform: pcie_wiring::PcieMsiPlatform {
                                        partition: self.inner.partition.as_ref(),
                                        segment,
                                        processor_topology: &self.inner.processor_topology,
                                        #[cfg(guest_arch = "x86_64")]
                                        iommu: x86_iommu_for_rc(
                                            &self.inner.iommu_devices,
                                            rc_idx,
                                        ),
                                    },
                                    guest_memory: &self.inner.gm,
                                    bus_range: &bus_range,
                                    msi: &msi_conn,
                                    #[cfg(guest_arch = "aarch64")]
                                    smmu: smmu_for_rc(&self.inner.iommu_devices, rc_idx),
                                },
                            );

                            let mapper = self.inner.memory_manager.device_memory_mapper();
                            let mut supports_forced_removal = false;
                            let resolve = async |register_mmio: &mut (dyn chipset_device::mmio::RegisterMmioIntercept + Send)| {
                                    self.inner.resolver
                                        .resolve(
                                            resource,
                                            pci_resources::ResolvePciDeviceHandleParams {
                                                dma_target: &pcie_ctx.dma_target,
                                                register_mmio,
                                                driver_source: &self.inner.driver_source,
                                                // ACPI eject can only revoke intercepted MMIO.
                                                doorbell_registration: if acpi_slot.is_none() {
                                                    self.inner.partition.clone().into_doorbell_registration(Vtl::Vtl0)
                                                } else {
                                                    None
                                                },
                                                shared_mem_mapper: acpi_slot.is_none().then_some(&mapper),
                                            },
                                        )
                                        .await
                                        .map(|r| {
                                            supports_forced_removal = r.supports_forced_removal();
                                            r.0
                                        })
                                        .map_err(|e| anyhow::anyhow!(e))
                            };
                            let name = format!("pcie-hotplug:{port_name}");
                            let (unit, device, revoker) = if acpi_slot.is_some() {
                                let (unit, device, revoker) = self.inner.chipset_devices.add_dyn_device_with_revocable_mmio(
                                    &self.inner.driver_source, &self.state_units, name, resolve,
                                ).await?;
                                (unit, device, Some(revoker))
                            } else {
                                let (unit, device) = self.inner.chipset_devices.add_dyn_device(
                                    &self.inner.driver_source, &self.state_units, name, resolve,
                                ).await?;
                                (unit, device, None)
                            };

                            // Connect the signal_msi and irqfd (possibly
                            // ITS-wrapped and/or SMMU-wrapped).
                            pcie_ctx.connect_to(&msi_conn);

                            // Wrap the device as a GenericPciBusDevice for the port.
                            // Keep a strong Arc to the device so the Weak stays valid.
                            let weak_dev: std::sync::Weak<closeable_mutex::CloseableMutex<dyn chipset_device::ChipsetDevice>> = Arc::downgrade(&(device.clone() as Arc<closeable_mutex::CloseableMutex<dyn chipset_device::ChipsetDevice>>));
                            let bus_device = Box::new(WeakMutexPciBusDevice(weak_dev));

                            self.inner.pcie_hotplug_devices.push((port_name.clone(), unit, device));

                            if let Err(error) = self.state_units.start_stopped_units().await {
                                let (_, unit, _) = self
                                    .inner
                                    .pcie_hotplug_devices
                                    .pop()
                                    .expect("device was just pushed");
                                unit.remove().await;
                                return Err(error);
                            }

                            let result = if let Some((slot, revoker)) = acpi_slot.zip(revoker) {
                                slot.device.lock().attach(bus_device, revoker, supports_forced_removal)
                            } else {
                                rc.lock().hotplug_add_device(&port_name, "hotplug-device", bus_device)
                            };
                            if let Err(e) = result {
                                // Clean up the device unit on failure
                                let (_, unit, _) = self.inner.pcie_hotplug_devices.pop().unwrap();
                                device_removal.start(driver, unit.remove());
                                return Err(e);
                            }
                            anyhow::Ok(())
                        })
                        .await
                    }
                    VmRpc::EjectPcieDevice(rpc) => {
                        let ((port, timeout), response) = rpc.split();
                        let result = (|| {
                            anyhow::ensure!(self.running, "VM must be running for ACPI PCIe eject");
                            self.inner.acpi_pcie_hotplug.iter()
                                .find(|slot| slot.port == port)
                                .context("port is not managed by ACPI PCIe hotplug")
                        })();
                        match result {
                            Ok(slot) => slot.device.lock().request_eject(
                                self.inner.driver_source.simple(), timeout, response,
                            ),
                            Err(error) => response.complete(Err(RemoteError::new(error))),
                        }
                    }
                    VmRpc::ForceRemovePcieDevice(rpc) => {
                        let (port, response) = rpc.split();
                        let result = self.inner.acpi_pcie_hotplug.iter()
                            .find(|slot| slot.port == port)
                            .context("port is not managed by ACPI PCIe hotplug");
                        match result {
                            Ok(slot) => slot.device.lock().force_remove(response),
                            Err(error) => response.complete(Err(RemoteError::new(error))),
                        }
                    }
                    VmRpc::RemovePcieDevice(rpc) => {
                        let (port_name, response) = rpc.split();
                        let device = (|| {
                            anyhow::ensure!(
                                !self.inner.acpi_pcie_hotplug.iter().any(|slot| slot.port == port_name),
                                "use orderly eject for the ACPI PCIe port"
                            );
                            // Only allow removing dynamically hot-added devices.
                            // Statically-attached devices don't have a tracked unit
                            // and removing them would leave their state unit/MMIO
                            // registrations running.
                            let idx = self.inner.pcie_hotplug_devices.iter()
                                .position(|(name, _, _)| name == &port_name)
                                .ok_or_else(|| anyhow::anyhow!(
                                    "no hot-added device on port '{}' (only dynamically added devices can be hot-removed)",
                                    port_name
                                ))?;

                            // Find the root complex containing the target port
                            let rc = self.inner.pcie_root_complexes.iter()
                                .find(|rc| {
                                    rc.lock().downstream_ports().iter().any(|p| p.name.as_ref() == port_name.as_str())
                                })
                                .ok_or_else(|| anyhow::anyhow!("port '{}' not found in any root complex", port_name))?;

                            rc.lock().hotplug_remove_device(&port_name)?;

                            // Remove and stop the device unit
                            let (_, unit, device) = self.inner.pcie_hotplug_devices.remove(idx);
                            anyhow::Ok((unit, device))
                        })();
                        match device {
                            Ok((unit, device)) => device_removal.start(driver, async move {
                                unit.remove().await;
                                drop(device);
                                response.complete(Ok(()));
                            }),
                            Err(error) => response.complete(Err(RemoteError::new(error))),
                        }
                    }
                    VmRpc::AddVpciDevice(rpc) => {
                        rpc.handle_failable(async |(instance_id, resource)| {
                            anyhow::ensure!(
                                !self
                                    .inner
                                    .dynamic_vpci_devices
                                    .iter()
                                    .any(|entry| entry.instance_id == instance_id),
                                "a dynamically added VPCI device with instance ID '{instance_id}' already exists"
                            );
                            anyhow::ensure!(
                                self.inner.partition.supports_virtual_devices(),
                                "partition does not support VPCI devices"
                            );

                            let vmbus = self
                                .inner
                                .vmbus_server
                                .as_ref()
                                .context("VTL0 VMBus is not available")?;
                            let mapper = self.inner.memory_manager.device_memory_mapper();
                            let device = vmm_core::device_builder::build_dynamic_vpci_device(
                                vmm_core::device_builder::PciDeviceResolveContext {
                                    driver_source: &self.inner.driver_source,
                                    resolver: &self.inner.resolver,
                                    resource,
                                    doorbell_registration: self
                                        .inner
                                        .partition
                                        .clone()
                                        .into_doorbell_registration(Vtl::Vtl0),
                                    shared_mem_mapper: Some(&mapper),
                                },
                                vmbus.control(),
                                &self.inner.chipset_devices,
                                &mut self.state_units,
                                VpciBusConfig {
                                    instance_id,
                                    vtom: None,
                                    vnode: None,
                                },
                                self.inner.gm.clone(),
                                |device_id| {
                                    let hv_device = self
                                        .inner
                                        .partition
                                        .new_virtual_device(Vtl::Vtl0, device_id)?;
                                    Ok((hv_device.clone(), hv_device.interrupt_mapper()))
                                },
                            )
                            .await?;

                            self.inner
                                .dynamic_vpci_devices
                                .push(DynamicVpciDeviceEntry {
                                    instance_id,
                                    device,
                                });
                            anyhow::Ok(())
                        })
                        .await
                    }
                    VmRpc::RemoveVpciDevice(rpc) => {
                        let (instance_id, response) = rpc.split();
                        let Some(index) = self.inner.dynamic_vpci_devices.iter()
                            .position(|entry| entry.instance_id == instance_id)
                        else {
                            response.complete(Err(RemoteError::new(anyhow::anyhow!(
                                "no dynamically added VPCI device with instance ID '{instance_id}'"
                            ))));
                            continue;
                        };
                        let entry = self.inner.dynamic_vpci_devices.remove(index);
                        let running = self.running;
                        let device_driver = self.inner.driver_source.simple();
                        device_removal.start(driver, async move {
                            if running {
                                let eject_result = wait_for_vpci_eject(
                                    &device_driver,
                                    entry.device.eject(),
                                    VPCI_EJECT_GRACE_PERIOD,
                                )
                                .await;
                                match eject_result {
                                    VpciEjectResult::Complete(Ok(())) => {}
                                    VpciEjectResult::Complete(Err(error)) => tracing::warn!(
                                        %instance_id,
                                        error = <anyhow::Error as AsRef<
                                            dyn std::error::Error + Send + Sync,
                                        >>::as_ref(&error),
                                        "VPCI eject failed; forcing removal"
                                    ),
                                    VpciEjectResult::TimedOut => tracing::warn!(
                                        %instance_id,
                                        timeout_ms = VPCI_EJECT_GRACE_PERIOD.as_millis() as u64,
                                        "VPCI eject timed out; forcing removal"
                                    ),
                                }
                            }
                            entry.device.remove().await;
                            response.complete(Ok(()));
                        });
                    }
                    VmRpc::DumpState(rpc) => {
                        rpc.handle_failable(async |file| self.dump_state(file).await)
                            .await;
                        // State units that run while the VM is paused were left
                        // by a failed resume, and can never start again. Tear
                        // the VM down, as after a failed reset.
                        if !self.running && self.state_units.is_running() {
                            break;
                        }
                    }
                },
                Event::Halt(Err(_)) => break,
                Event::Halt(Ok(reason)) => {
                    self.inner.client_notify_send.send(reason);
                }
                Event::SnapshotBoundary(event) => {
                    if !self.handle_snapshot_boundary(event).await {
                        break;
                    }
                }
                Event::Restore(restore::RestoreEvent::GateExpired) => {
                    self.handle_restore_gate_timeout().await;
                    break;
                }
                Event::Restore(restore::RestoreEvent::PacketSelected) => {
                    self.snapshot_restore.restore_packet_selected();
                }
            }
        }

        device_removal.drain().await;
        self.teardown().await;
    }

    /// Tears the VM down: stops the state units, then tears down the devices,
    /// the partition, and VMBus.
    async fn teardown(mut self) {
        // Stop the state units whenever they run, not only when the VM does: a
        // failed start, as in a reset, or a failed stop can leave units running
        // while the VM is paused, and such a unit may not answer its stop.
        if self.state_units.is_running() {
            self.state_units.stop_for_teardown().await;
        }
        self.teardown_chipset_devices().await;
        self.inner.partition_unit.teardown().await;
        if let Some(vmbus) = self.inner.vmbus_server {
            vmbus.remove().await.shutdown().await;
        }
    }

    async fn teardown_chipset_devices(&mut self) {
        while let Some((_, unit, device)) = self.inner.pcie_hotplug_devices.pop() {
            unit.remove().await;
            drop(device);
        }
        while let Some(entry) = self.inner.dynamic_vpci_devices.pop() {
            entry.device.remove().await;
        }
        self.inner.chipset_devices.teardown().await;
    }

    fn start_reload_igvm(&mut self, file: &File) -> anyhow::Result<()> {
        // Clear any previously staged IGVM file.
        self.inner.next_igvm_file = None;

        // Load the new IGVM file into memory.
        let isolation = self
            .inner
            .hypervisor_cfg
            .with_isolation
            .map(Into::into)
            .unwrap_or(virt::IsolationType::None);
        let igvm_file = super::vm_loaders::igvm::read_igvm_file(
            file,
            super::vm_loaders::igvm::igvm_isolation_type(isolation),
        )
        .context("reading igvm file failed")?;

        self.inner.next_igvm_file = Some(igvm_file);
        Ok(())
    }

    async fn complete_reload_igvm(&mut self, complete: bool) -> anyhow::Result<()> {
        if !complete {
            self.inner.next_igvm_file = None;
            return Ok(());
        }

        // Grab the staged IGVM file.
        let next_igvm_file = self
            .inner
            .next_igvm_file
            .take()
            .context("no staged igvm file")?;

        // Stop the partition and VTL2 vmbus so that we can reset vmbus and
        // reset the VTL2 register state.
        //
        // When these units will be resumed when `stopped_units` is dropped.
        let vtl2_vmbus = self
            .inner
            .vtl2_vmbus_server
            .as_ref()
            .context("missing vtl2 vmbus")?;

        // Stop the VPs so that VTL2 state can be replaced.
        let stop_vps = self.inner.partition_unit.temporarily_stop_vps().await;

        // Reset vmbus VTL2 state so that all DMA transactions to VTL2
        // memory stop. We don't need to reset the individual devices, since
        // resetting vmbus will close all the channels.
        //
        // This must be done after the VPs have been stopped to avoid
        // confusing VTL2 and to ensure that VTL2 does not send any
        // additional vmbus messages.
        vtl2_vmbus
            .control()
            .force_reset()
            .await
            .context("failed to reset vtl2 vmbus")?;

        // Reload the VTL2 firmware.
        //
        // When the initial registers are set, this will implicitly reset VTL2
        // state as well.
        let _old_igvm_file = self.inner.igvm_file.replace(next_igvm_file);
        self.inner
            .load_firmware(true)
            .await
            .context("failed to reload VTL2 firmware")?;

        // OK to resume the VPs now.
        drop(stop_vps);
        Ok(())
    }

    /// Get the associated hvsock relay for a given vtl, if any.
    fn hvsock_relay(&self, vtl: DeviceVtl) -> Option<&HvsockRelay> {
        match vtl {
            DeviceVtl::Vtl0 => self.inner.vtl0_hvsock_relay.as_ref(),
            DeviceVtl::Vtl1 => None,
            DeviceVtl::Vtl2 => self.inner.vtl2_hvsock_relay.as_ref(),
        }
    }

    fn hvsock_relay_mut(&mut self, vtl: DeviceVtl) -> Option<&mut HvsockRelay> {
        match vtl {
            DeviceVtl::Vtl0 => self.inner.vtl0_hvsock_relay.as_mut(),
            DeviceVtl::Vtl1 => None,
            DeviceVtl::Vtl2 => self.inner.vtl2_hvsock_relay.as_mut(),
        }
    }

    fn ensure_acpi_pcie_slots_idle_for_save(&self) -> anyhow::Result<()> {
        for hotplug in &self.inner.acpi_pcie_hotplug {
            anyhow::ensure!(
                !self
                    .inner
                    .pcie_hotplug_devices
                    .iter()
                    .any(|(port, _, _)| port == &hotplug.port),
                "cannot save while ACPI PCIe slot '{}' is occupied or awaiting eject cleanup",
                hotplug.port,
            );
        }
        Ok(())
    }

    /// Saves the VM's processor, partition, and device state.
    ///
    /// TODO: virtio & vmbus unsupported.
    async fn save(&mut self) -> anyhow::Result<SavedState> {
        self.ensure_acpi_pcie_slots_idle_for_save()?;
        Ok(SavedState {
            units: self.state_units.save().await?,
            inventory: self.state_units.inventory(),
        })
    }

    /// Restore state on the VM.
    async fn restore(&mut self, state: SavedState) -> anyhow::Result<()> {
        restore::validate_inventory(&self.state_units, &state)?;
        self.state_units.restore(state.units).await?;
        Ok(())
    }

    /// Do a save, reset, restore.
    async fn save_reset_restore(&mut self) -> anyhow::Result<()> {
        let state = self.save().await?;
        self.reset(false).await?;
        self.restore(state).await?;
        Ok(())
    }

    /// Prepares for restart, serializing the worker's state.
    async fn serialize(
        mut self,
        rpc: mesh::Receiver<VmRpc>,
        shared_memory: Option<SharedMemoryBacking>,
        saved_state: SavedState,
    ) -> RestartState {
        self.teardown_chipset_devices().await;
        let notify = self.inner.partition_unit.teardown().await;
        let input = self.inner.input_distributor.remove().await.into_inner();

        if let Some(vmbus_server) = self.inner.vmbus_server.take() {
            vmbus_server.remove().await.shutdown().await;
        }

        let manifest = Manifest {
            machine_profile: self.inner.machine_profile,
            microvm: Default::default(), // TODO
            load_mode: self.inner.load_mode,
            floppy_disks: vec![],            // TODO
            ide_disks: vec![],               // TODO
            pcie_root_complexes: vec![],     // TODO
            pcie_ecam_below_4gb: false,      // TODO
            pcie_devices: vec![],            // TODO
            pcie_switches: vec![],           // TODO
            pcie_generic_initiators: vec![], // TODO
            vpci_devices: vec![],            // TODO
            numa: self.inner.numa_cfg,
            disable_guest_memory_locking: self.inner.disable_guest_memory_locking,
            processor_topology: self.inner.processor_topology.to_config(),
            chipset: self.inner.chipset_cfg,
            vmbus: None,      // TODO
            vtl2_vmbus: None, // TODO
            hypervisor: self.inner.hypervisor_cfg,
            #[cfg(windows)]
            kernel_vmnics: vec![], // TODO
            input,
            framebuffer: None,      // TODO
            vga_firmware: None,     // TODO
            vtl2_gfx: false,        // TODO
            virtio_devices: vec![], // TODO
            #[cfg(all(windows, feature = "virt_whp"))]
            vpci_resources: vec![], // TODO
            vmgs: None,             // TODO
            firmware_event_send: self.inner.firmware_event_send,
            debugger_rpc: None,          // TODO
            vmbus_devices: vec![],       // TODO
            chipset_devices: vec![],     // TODO
            pci_chipset_devices: vec![], // TODO
            isa_dma_controller: None,    // TODO
            chipset_capabilities: self.inner.chipset_capabilities,
            layout: vmm_core_defs::LayoutConfig {
                chipset_low_mmio_size: 0,
                chipset_high_mmio_size: 0,
                vtl2_chipset_mmio_size: 0,
            }, // TODO
            rtc_delta_milliseconds: 0, // TODO
        };
        #[expect(unreachable_code, reason = "TODO")]
        RestartState {
            manifest,
            running: self.running,
            saved_state,
            shared_memory,
            rpc,
            notify,
            hypervisor: todo!("TODO: RestartState serialization is broken"),
        }
    }

    async fn reset(&mut self, reload_firmware: bool) -> anyhow::Result<()> {
        anyhow::ensure!(self.inner.partition.supports_reset(), "reset not supported");
        let resume = self.pause().await?;

        self.state_units.reset().await?;
        // TODO: _vmnic
        // TODO: gdb?

        // Load again
        if reload_firmware {
            // Assign PCI resources before rebuilding firmware so the ACPI
            // tables reflect the freshly assigned bus numbers.
            self.assign_pci_resources().await?;
            self.inner.load_firmware(false).await?;
        }

        if resume {
            self.resume()
                .await
                .context("failed to resume VM after reset")?;
        }
        Ok(())
    }
}

fn build_ssdt(
    capabilities: &VmChipsetCapabilities,
    virtio_mmio_devices: &[VirtioMmioResource],
) -> Option<Vec<u8>> {
    if capabilities.acpi_power_button_gsi.is_none() && virtio_mmio_devices.is_empty() {
        return None;
    }
    let mut ssdt = acpi::ssdt::Ssdt::new();
    if let Some(gsi) = capabilities.acpi_power_button_gsi {
        ssdt.add_power_button(gsi, ACPI_POWER_BUTTON_MMIO_BASE);
    }
    for (index, resources) in virtio_mmio_devices.iter().enumerate() {
        ssdt.add_object(&resources.acpi_device(index));
    }
    Some(ssdt.to_bytes())
}

#[cfg_attr(not(guest_arch = "x86_64"), expect(dead_code))]
fn add_devices_to_dsdt_x64(
    dsdt: &mut dsdt::Dsdt,
    cfg: &BaseChipsetManifest,
    capabilities: &VmChipsetCapabilities,
    serial_uarts: bool,
    with_vmbus: bool,
    chipset_mmio: &ChipsetMmioRanges,
    virtio_mmio_devices: &[VirtioMmioResource],
    pci_legacy_interrupts: &[((u8, Option<u8>), u32)], // ((device, function), interrupt)
) {
    dsdt.add_apic();
    if let Some(gsi) = capabilities.acpi_power_button_gsi {
        dsdt.add_power_button(gsi, ACPI_POWER_BUTTON_MMIO_BASE);
    }

    // Any serial port configured means all are enabled.
    if serial_uarts {
        for (name, com_port, ddn, uid) in [
            (b"\\_SB.UAR1", ComPort::Com1, b"COM1", 1),
            (b"\\_SB.UAR2", ComPort::Com2, b"COM2", 2),
            (b"\\_SB.UAR3", ComPort::Com3, b"COM3", 3),
            (b"\\_SB.UAR4", ComPort::Com4, b"COM4", 4),
        ]
        .iter()
        .copied()
        {
            dsdt.add_uart(name, ddn, uid, com_port.io_port(), com_port.irq().into());
        }
    }

    for (index, resources) in virtio_mmio_devices.iter().enumerate() {
        dsdt.add_object(&resources.acpi_device(index));
    }

    // The chipset MMIO module or PCI bus describes the chipset low/high
    // MMIO regions to the guest. Either range may be empty (e.g. when
    // VMBus is disabled, chipset high MMIO is not allocated).
    if cfg.with_generic_pci_bus || capabilities.with_i440bx_host_pci_bridge {
        // TODO: actually plumb through legacy PCI interrupts
        dsdt.add_pci(chipset_mmio.low, chipset_mmio.high, pci_legacy_interrupts);
    } else {
        dsdt.add_mmio_module(chipset_mmio.low, chipset_mmio.high);
    }

    if with_vmbus {
        dsdt.add_vmbus(
            cfg.with_generic_pci_bus || capabilities.with_i440bx_host_pci_bridge,
            None,
        );
    }
    dsdt.add_rtc();
}

#[cfg(guest_arch = "aarch64")]
fn add_devices_to_dsdt_arm64(
    dsdt: &mut dsdt::Dsdt,
    capabilities: &VmChipsetCapabilities,
    enable_serial: bool,
    with_vmbus: bool,
    chipset_mmio: &ChipsetMmioRanges,
    with_hv: bool,
    virtio_mmio_devices: &[VirtioMmioResource],
) {
    if let Some(gsi) = capabilities.acpi_power_button_gsi {
        dsdt.add_power_button(gsi, ACPI_POWER_BUTTON_MMIO_BASE);
    }
    for (index, resources) in virtio_mmio_devices.iter().enumerate() {
        dsdt.add_object(&resources.acpi_device(index));
    }
    // VMBus GIC INTID (PPI 2 = INTID 16 + 2 = 18), matching the DT path.
    const VMBUS_INTID: u32 = openvmm_defs::config::DEFAULT_VMBUS_PPI;
    use serial_pl011_resources::PL011_SERIAL_SIZE;
    use serial_pl011_resources::PL011_SERIAL0_BASE;
    use serial_pl011_resources::PL011_SERIAL0_SPI;
    use serial_pl011_resources::PL011_SERIAL1_BASE;
    use serial_pl011_resources::PL011_SERIAL1_SPI;
    // UART GSIVs (SPI 1 = INTID 33, SPI 2 = INTID 34).
    const PL011_SERIAL0_GSIV: u32 = 32 + PL011_SERIAL0_SPI;
    const PL011_SERIAL1_GSIV: u32 = 32 + PL011_SERIAL1_SPI;

    if with_hv {
        dsdt.add_mmio_module(chipset_mmio.low, chipset_mmio.high);
    }

    if with_vmbus {
        // VMBus on ARM64 ACPI needs a per-CPU interrupt (PPI) in _CRS.
        // Always place under VMOD, not PCI0 — ARM64 doesn't use the x86
        // PCI0 DSDT node.
        dsdt.add_vmbus(false, Some(VMBUS_INTID));
    }

    if enable_serial {
        dsdt.add_sbsa_uart(
            b"\\_SB.UAR0",
            0,
            PL011_SERIAL0_BASE,
            PL011_SERIAL_SIZE,
            PL011_SERIAL0_GSIV,
        );
        dsdt.add_sbsa_uart(
            b"\\_SB.UAR1",
            1,
            PL011_SERIAL1_BASE,
            PL011_SERIAL_SIZE,
            PL011_SERIAL1_GSIV,
        );
    }
}

/// Returns the UARTs that the device tree describes.
fn dt_uarts(capabilities: &VmChipsetCapabilities) -> Vec<UartId> {
    let ports = [ComPort::Com1, ComPort::Com2, ComPort::Com3, ComPort::Com4];
    let mut uarts = std::iter::zip(ports, capabilities.dt_com_ports)
        .filter_map(|(port, described)| described.then_some(UartId::Com(port)))
        .collect::<Vec<_>>();
    if capabilities.dt_pl011_uarts {
        uarts.extend([UartId::Pl0110, UartId::Pl0111]);
    }
    uarts
}

#[cfg(any(guest_arch = "aarch64", test))]
fn linux_arm64_console(dt_uarts: &[UartId], enable_serial: bool) -> Option<UartId> {
    (enable_serial && dt_uarts.contains(&UartId::Pl0110)).then_some(UartId::Pl0110)
}

#[cfg(test)]
mod firmware_tests {
    use super::*;
    use acpi::dsdt::AmlObject;
    use test_with_tracing::test;

    fn capabilities() -> VmChipsetCapabilities {
        VmChipsetCapabilities {
            with_ioapic: false,
            with_pic: false,
            with_pit: false,
            with_generic_isa_dma: false,
            with_psp: false,
            with_guest_watchdog: false,
            acpi_power_button_gsi: None,
            with_i440bx_host_pci_bridge: false,
            dt_com_ports: [false; 4],
            dt_pl011_uarts: false,
        }
    }

    #[test]
    fn virtio_mmio_acpi_enumeration() {
        let mut capabilities = capabilities();
        let chipset_mmio = ChipsetMmioRanges {
            low: MemoryRange::EMPTY,
            high: MemoryRange::EMPTY,
            vtl2: MemoryRange::EMPTY,
        };
        let devices = [
            VirtioMmioResource {
                base: 0xe000_0000,
                gsi: 988,
            },
            VirtioMmioResource {
                base: 0xe000_1000,
                gsi: 989,
            },
        ];
        assert!(build_ssdt(&capabilities, &[]).is_none());
        for power_button in [None, Some(40)] {
            capabilities.acpi_power_button_gsi = power_button;
            let ssdt = build_ssdt(&capabilities, &devices).unwrap();
            assert_eq!(&ssdt[..4], b"SSDT");
            assert_eq!(ssdt.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)), 0);

            let mut dsdt = dsdt::Dsdt::new();
            cfg_select! {
                guest_arch = "aarch64" => add_devices_to_dsdt_arm64(
                    &mut dsdt, &capabilities, false, false, &chipset_mmio, false, &devices,
                ),
                guest_arch = "x86_64" => add_devices_to_dsdt_x64(
                    &mut dsdt, &BaseChipsetManifest::empty(), &capabilities,
                    false, false, &chipset_mmio, &devices, &[],
                ),
            }
            let dsdt = dsdt.to_bytes();
            for (index, resources) in devices.iter().enumerate() {
                let expected = resources.acpi_device(index).to_bytes();
                for table in [&ssdt, &dsdt] {
                    assert_eq!(
                        table
                            .windows(expected.len())
                            .filter(|bytes| *bytes == expected)
                            .count(),
                        1
                    );
                }
            }
        }
    }

    #[test]
    fn native_arm_console_requires_opt_in() {
        let dt_uarts = [UartId::Pl0110, UartId::Pl0111];
        assert_eq!(linux_arm64_console(&dt_uarts, false), None);
        assert_eq!(linux_arm64_console(&dt_uarts, true), Some(UartId::Pl0110));
    }

    #[test]
    fn native_arm_console_requires_first_uart() {
        assert_eq!(linux_arm64_console(&[], true), None);
        assert_eq!(linux_arm64_console(&[UartId::Pl0111], true), None);
    }

    #[test]
    fn dt_uarts_follow_capabilities() {
        let mut capabilities = VmChipsetCapabilities {
            with_ioapic: false,
            with_pic: false,
            with_pit: false,
            with_generic_isa_dma: false,
            with_psp: false,
            with_guest_watchdog: false,
            acpi_power_button_gsi: None,
            with_i440bx_host_pci_bridge: false,
            dt_com_ports: [true, true, false, true],
            dt_pl011_uarts: false,
        };
        assert_eq!(
            dt_uarts(&capabilities),
            [
                UartId::Com(ComPort::Com1),
                UartId::Com(ComPort::Com2),
                UartId::Com(ComPort::Com4),
            ]
        );
        capabilities.dt_com_ports = [false; 4];
        capabilities.dt_pl011_uarts = true;
        assert_eq!(dt_uarts(&capabilities), [UartId::Pl0110, UartId::Pl0111]);
    }
}

struct WatchdogTimeout {
    halt_vps: Arc<Halt>,
    watchdog_send: Option<mesh::Sender<()>>,
}

#[async_trait::async_trait]
impl WatchdogCallback for WatchdogTimeout {
    async fn on_timeout(&mut self) {
        // Report the timeout as its own halt reason; the VMM's guest-watchdog
        // action decides whether to reset (default), halt, or exit.
        self.halt_vps.halt(HaltReason::Watchdog);

        if let Some(watchdog_send) = &self.watchdog_send {
            watchdog_send.send(());
        }
    }
}

#[derive(MeshPayload, Clone)]
struct OpenVmmRemoteDynamicResolvers {
    vmgs: Option<vmgs_broker::VmgsClient>,
}

impl chipset_device_worker::RemoteDynamicResolvers for OpenVmmRemoteDynamicResolvers {
    const WORKER_ID_STR: &str = "openvmm_remote_chipset_worker";

    async fn register_remote_dynamic_resolvers(
        self,
        resolver: &mut ResourceResolver,
    ) -> anyhow::Result<()> {
        if let Some(vmgs) = self.vmgs {
            resolver.add_resolver(vmgs);
        }
        Ok(())
    }
}

mesh_worker::register_workers! {
    chipset_device_worker::worker::RemoteChipsetDeviceWorker<OpenVmmRemoteDynamicResolvers>
}

/// Wrapper around `Weak<CloseableMutex<dyn ChipsetDevice>>` that implements
/// [`GenericPciBusDevice`] for PCIe hotplug devices.
struct WeakMutexPciBusDevice(
    std::sync::Weak<closeable_mutex::CloseableMutex<dyn chipset_device::ChipsetDevice>>,
);

impl pci_bus::GenericPciBusDevice for WeakMutexPciBusDevice {
    fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> Option<IoResult> {
        Some(
            self.0
                .upgrade()?
                .lock_if_open()?
                .supports_pci()?
                .pci_cfg_read(offset, value),
        )
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> Option<IoResult> {
        Some(
            self.0
                .upgrade()?
                .lock_if_open()?
                .supports_pci()?
                .pci_cfg_write(offset, value),
        )
    }

    fn pci_cfg_read_with_routing(
        &mut self,
        access_type: PciConfigAccessType,
        address: PciConfigAddress,
        value: ByteEnabledDwordRead<'_>,
    ) -> Option<IoResult> {
        Some(
            self.0
                .upgrade()?
                .lock_if_open()?
                .supports_pci()?
                .pci_cfg_read_with_routing(access_type, address, value),
        )
    }

    fn pci_cfg_write_with_routing(
        &mut self,
        access_type: PciConfigAccessType,
        address: PciConfigAddress,
        value: ByteEnabledDwordWrite,
    ) -> Option<IoResult> {
        Some(
            self.0
                .upgrade()?
                .lock_if_open()?
                .supports_pci()?
                .pci_cfg_write_with_routing(access_type, address, value),
        )
    }
}
