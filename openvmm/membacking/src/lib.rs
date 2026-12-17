// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! This implements OpenVMM's memory manager.
//!
//! Externally, this is managed by the [`GuestMemoryManager`] object.
//!
//! Internally, guest memory is made up of a set of _regions_, each of which has
//! a fixed length and can be dynamically mapped and unmapped into guest
//! physical address space. Regions have priority--if a higher priority region
//! overlaps a lower priority one, the higher priority region will be mapped
//! into the VM.
//!
//! Each region contains a set of _mappings_, which specify the mapping of
//! portion of an OS mappable object (file descriptor on Unix, section handle on
//! Windows) to an offset within the region. Many regions will have exactly one
//! mapping, but some may have a dynamic set of mappings; for example, virtiofs
//! dynamically maps and unmaps files into a pre-allocated MMIO region to
//! support DAX.
//!
//! The regions and their mappings are maintained by the region manager
//! (`RegionManager`). Its job is to determine the currently active set of
//! mappings, which it sends to the mapping manager (`MappingManager`).
//! RAM reclaim lets the host discard the pages backing an unplugged range
//! without removing that range from the guest address space. When enabled via
//! [`GuestMemoryBuilder::ram_reclaim`], all ordinary RAM, including boot RAM,
//! is reclaimable in units of the configured plug granule; device mappings
//! are not. The region manager resolves a GPA range to its underlying
//! allocations and owns the plug state. Enabling a region installs
//! its current state with the mapping; hiding it removes the view, not that
//! state. Device-specific address limits belong to the caller.
//!
//! The mapping manager tracks the virtual address space mappers (`VaMapper`),
//! which are used to maintain a linear virtual address space for guest memory
//! access by VMM processes. The mapping manager is responsible for keeping
//! track of which VA mappers have which mappings, to send mappings to the
//! mappers upon request, and to send requests to tear down those mappings when
//! the set of active mappings changes.
//!
//! The VA mappers implement the
//! [`GuestMemoryAccess`](guestmem::GuestMemoryAccess) trait and can be
//! used to back [`GuestMemory`](guestmem::GuestMemory).
//!
//! The region manager also keeps a list of partition memory mappers. These are
//! used to map and unmap regions from GPA space. The partitions do not care
//! about the individual mappings but instead just reference the linear virtual
//! address space maintained by a VA mapper.
//!
//! Unplug returns busy for a long-lived pin, then drains cached readers before
//! discarding backing. On Linux the VA stays writable; an ordinary access by
//! a non-cooperating guest can repopulate the pages.
//!
//! TODO: Define which device mappings and legacy x86 PAM-controlled RAM regions
//! may be page-locked. Remapping a device or changing RAM visibility can change
//! the backing or permissions at a locked VA. Draining cached readers does not
//! protect that pointer. Either guarantee a stable mapping for the lock or
//! refuse a conflicting operation; do not wait for a potentially lifelong pin.
//!
//! Guest VSM (multiple VTLs) is not supported. There is some basic support
//! for mapping memory into both a VTL0 and a VTL2 partition, and for mapping
//! a VTL0 alias map into VTL2, but there is no support for page protections
//! or per-VTL [`GuestMemory`](guestmem::GuestMemory) objects.
//!
//! Supporting this could be implemented via separate VA spaces for VTL0 and
//! VTL2 memory. However, eventually we will use the hypervisor's
//! implementation of a combined partition for VTL0 and VTL2 (and VTL1), which
//! will require handling this very differently.
//!
//! # Optional features
//!
//! The `write-observation` feature lets a local memory manager report writes,
//! mapping changes, and discarded pages to a `guestmem` observer. It enables
//! the matching `guestmem` feature and is off by default. Observation does not
//! stop native VPs, track their stores, or keep a mapping alive.

// UNSAFETY: Mapping guest and device memory and implementing raw memory access traits.
#![expect(unsafe_code)]

mod mapping_manager;
mod memory_manager;
mod partition_mapper;
mod region_manager;
mod write_observation;

mod sys {
    cfg_select! {
        windows => {
            pub type RemoteProcess =
                Box<dyn 'static + std::os::windows::io::AsHandle + Send + Sync>;
        }
        unix => {
            pub enum RemoteProcess {}
        }
    }
}

/// A remote process handle.
///
/// This is used when specifying the process to use for mapping memory into a
/// partition. This is necessary because on Windows, it is not possible to map
/// memory from a single process into multiple partitions.
///
/// On Unix, this is an empty (uninhabitable) enum.
pub type RemoteProcess = sys::RemoteProcess;

pub use mapping_manager::FileMappingMode;

/// Invalid or unsupported configurations for local, eagerly mapped write observation.
#[derive(Debug, thiserror::Error)]
pub enum MemoryObservationError {
    /// Alias addresses are not translated into canonical observed addresses.
    #[error("write observation does not support VTL0 alias mappings")]
    AliasMap,
    /// Fault-driven mapping work can wait for this write's RCU reader.
    #[error("write observation does not support memory fault resolution")]
    FaultResolution,
    /// Existing backing may have writers outside the observer.
    #[error("write observation does not support existing memory backing")]
    ExistingBacking,
    /// Device backing can be modified through the original mapping.
    #[error("write observation does not support externally backed device memory")]
    DeviceMemory,
    /// DMA writers cannot notify the local observer.
    #[error("write observation does not support DMA targets")]
    Dma,
    /// Fault-driven host access is not supported.
    #[error("write observation does not support fault-driven host access")]
    HostAccess,
    /// The fixed notification bitmap could not be created.
    #[cfg(feature = "write-observation")]
    #[error("creating write notification bitmap")]
    Bitmap(#[source] guestmem::WriteNotifierError),
    /// The callback cannot be serialized or installed in a secondary mapper.
    #[error("write observation requires the original cached local mapper")]
    SecondaryMapper,
}

pub use mapping_manager::Mappable;
pub use memory_manager::DeviceMemoryMapper;
pub use memory_manager::GuestMemoryBuilder;
pub use memory_manager::GuestMemoryClient;
pub use memory_manager::GuestMemoryManager;
pub use memory_manager::MemoryBuildError;
pub use memory_manager::PartitionAttachError;
pub use memory_manager::RamBackingRequest;
pub use memory_manager::RamVisibility;
pub use memory_manager::RamVisibilityControl;
pub use memory_manager::SharedMemoryBacking;
pub use memory_manager::dynamic_ram::DynamicRamClient;
pub use memory_manager::dynamic_ram::RamError;
pub use memory_manager::dynamic_ram::RamRangeState;
pub use region_manager::DmaMapRequest;
pub use region_manager::DmaMapperClient;
pub use region_manager::DmaMapperHandle;
pub use region_manager::DmaTarget;
pub use region_manager::MappingType;
