// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! OpenVMM's memory manager.

mod device_memory;
pub(crate) mod dynamic_ram;

pub use device_memory::DeviceMemoryMapper;

use crate::MemoryObservationError;
use crate::RemoteProcess;
use crate::mapping_manager::FileMappingMode;
use crate::mapping_manager::Mappable;
use crate::mapping_manager::MappingBacking;
use crate::mapping_manager::MappingManager;
use crate::mapping_manager::MappingManagerClient;
use crate::mapping_manager::MappingManagerConfig;
use crate::mapping_manager::MemoryPolicy;
use crate::mapping_manager::VaMapper;
use crate::mapping_manager::VaMapperError;
use crate::partition_mapper::PartitionMapper;
use crate::region_manager::MapParams;
use crate::region_manager::RegionHandle;
use crate::region_manager::RegionManager;
use crate::write_observation::WriteObservation;
use guestmem::GuestMemory;
use hvdef::Vtl;
use inspect::Inspect;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use pal_async::DefaultPool;
use sparse_mmap::SparseMapping;
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use thiserror::Error;

/// The OpenVMM memory manager.
#[derive(Debug, Inspect)]
pub struct GuestMemoryManager {
    /// Guest RAM allocations. One per backing request. Empty only when
    /// there are no backing requests (no RAM at all).
    #[inspect(skip)]
    guest_ram: Vec<RamBacking>,

    #[inspect(skip)]
    ram_regions: Arc<Vec<RamRegion>>,

    #[inspect(flatten)]
    mapping_manager: MappingManager,

    #[inspect(flatten)]
    region_manager: RegionManager,

    #[inspect(flatten)]
    va_mapper: Arc<VaMapper>,

    #[inspect(skip)]
    _thread: JoinHandle<()>,

    vtl0_alias_map_offset: Option<u64>,
    pin_mappings: bool,
    /// Whether the partition delivers guest-memory-access faults to the VMM,
    /// enabling on-demand fault resolution via [`VaMapper`]. Recorded here for
    /// lazy-commit gating.
    supports_memory_fault_resolution: bool,
    #[inspect(skip)]
    dynamic_ram: Option<dynamic_ram::DynamicRamClient>,
}

/// A single RAM backing allocation — one memfd or anonymous region.
#[derive(Debug)]
struct RamBacking {
    /// The file-backed memory handle. `None` for private (anonymous) backings.
    mappable: Option<Mappable>,
    /// How `mappable` is mapped. Always [`FileMappingMode::Shared`] for
    /// private (anonymous) backings.
    file_mapping_mode: FileMappingMode,
    /// GPA ranges covered by this backing.
    ranges: Vec<MemoryRange>,
    /// Prefetch pages at build time.
    prefetch: bool,
    /// THP is enabled for this backing.
    transparent_hugepages: bool,
    /// Host NUMA node for this backing. `None` means OS default placement.
    host_numa_node: Option<u32>,
    /// Explicit Linux hugetlb page size, independent of reclaim.
    hugetlb_page_size: Option<u64>,
}

#[derive(Debug)]
struct RamRegion {
    range: MemoryRange,
    handle: RegionHandle,
}

/// Errors when attaching a partition to a [`GuestMemoryManager`].
#[derive(Error, Debug)]
pub enum PartitionAttachError {
    /// The attachment would permit writes outside the observer.
    #[error(transparent)]
    WriteObservation(#[from] MemoryObservationError),
    /// Failure to allocate a VA mapper.
    #[error("failed to reserve VA range for partition mapping")]
    VaMapper(#[source] VaMapperError),
    /// Failure to map memory into a partition.
    #[error("failed to attach partition to memory manager")]
    PartitionMapper(#[source] crate::partition_mapper::PartitionMapperError),
}

/// Errors creating a [`GuestMemoryManager`].
#[derive(Error, Debug)]
pub enum MemoryBuildError {
    /// The configuration cannot provide complete local write observation.
    #[error(transparent)]
    WriteObservation(#[from] MemoryObservationError),
    /// Unsupported dynamic RAM geometry or backing policy.
    #[error("invalid dynamic RAM configuration")]
    DynamicRam(#[source] anyhow::Error),
    /// RAM too large.
    #[error("ram size {0} is too large")]
    RamTooLarge(MemorySize),
    /// Couldn't allocate RAM.
    #[error("failed to allocate memory")]
    AllocationFailed(#[source] io::Error),
    /// Couldn't allocate hugetlb-backed RAM.
    #[error(
        "failed to reserve {page_count} hugetlb pages of {hugepage_size} each ({size} total); increase the hugetlb pool or reduce guest memory size"
    )]
    HugepageAllocationFailed {
        /// Total RAM backing size.
        size: MemorySize,
        /// Requested or default hugepage size.
        hugepage_size: MemorySize,
        /// Number of hugepages required.
        page_count: usize,
        /// The allocation error.
        #[source]
        error: io::Error,
    },
    /// Couldn't establish the policy for a Linux hugetlb allocation.
    #[cfg(target_os = "linux")]
    #[error(
        "failed to prepare hugetlb allocation for RAM range {range} on host NUMA node {node:?}"
    )]
    HugepageAllocationSetup {
        /// The guest range being allocated.
        range: MemoryRange,
        /// Requested host NUMA node, if any.
        node: Option<u32>,
        /// The setup error.
        #[source]
        error: io::Error,
    },
    /// Couldn't allocate VA mapper.
    #[error("failed to create VA mapper")]
    VaMapper(#[source] VaMapperError),
    /// Failed to map RAM into VA space.
    #[error("failed to map RAM range {range}")]
    RamMapping {
        /// The GPA range that failed to map.
        range: MemoryRange,
        /// The mapping error.
        #[source]
        error: mesh::error::RemoteError,
    },
    /// Failed to enable RAM region.
    #[error("failed to enable RAM region {range}")]
    RamRegionEnable {
        /// The GPA range that failed.
        range: MemoryRange,
        /// The error.
        #[source]
        error: mesh::error::RemoteError,
    },
    /// Memory layout incompatible with VTL0 alias map.
    #[error("not enough guest address space available for the vtl0 alias map")]
    AliasMapWontFit,
    /// Memory layout incompatible with x86 legacy support.
    #[error("x86 support requires RAM to start at 0 and contain at least 1MB")]
    InvalidRamForX86,
    /// Private memory is incompatible with x86 legacy support.
    #[error("private memory is incompatible with x86 legacy support")]
    PrivateMemoryWithLegacy,
    /// Private memory is incompatible with an existing memory backing.
    #[error("private memory is incompatible with an existing memory backing")]
    PrivateMemoryWithExistingBacking,
    /// Hugepage size is too large.
    #[error("hugepage size {0} is too large")]
    HugepageSizeTooLarge(MemorySize),
    /// Hugepages are only supported on Linux and Windows.
    #[error("hugepages are only supported on Linux and Windows")]
    HugepagesUnsupportedPlatform,
    /// Host NUMA node binding is only supported on Linux and Windows.
    #[error("host NUMA node binding is only supported on Linux and Windows")]
    HostNumaNodeUnsupportedPlatform,
    /// Hugepages require shared memory mode.
    #[error("hugepages require shared memory mode")]
    HugepagesWithPrivateMemory,
    /// Hugepages are incompatible with existing memory backing.
    #[error("hugepages are incompatible with existing memory backing")]
    HugepagesWithExistingBacking,
    /// Hugepages are incompatible with x86 legacy RAM splitting.
    #[error("hugepages are incompatible with x86 legacy RAM splitting")]
    HugepagesWithLegacy,
    /// Copy-on-write mappings require an existing file backing.
    #[error("copy-on-write file mapping requires an existing memory backing")]
    CopyOnWriteWithoutExistingBacking,
    /// Copy-on-write mappings are incompatible with x86 legacy support.
    #[error("copy-on-write file mapping is incompatible with x86 legacy support")]
    CopyOnWriteWithLegacy,
    /// Invalid hugepage size.
    #[error("hugepage size {0} must be a power of two and at least the host page size")]
    InvalidHugepageSize(MemorySize),
    /// RAM size is not aligned to the hugepage size.
    #[error(
        "RAM size {ram_size} is not aligned to {hugepage_size} hugepages; choose a memory size that is a multiple of the hugepage size"
    )]
    HugepageRamSizeUnaligned {
        /// Total RAM backing size.
        ram_size: MemorySize,
        /// Required hugepage alignment.
        hugepage_size: MemorySize,
    },
    /// A RAM range is not aligned to the hugepage size.
    #[error(
        "RAM range {range} ({range_size}) is not aligned to {hugepage_size} hugepages; range start and size must both be multiples of the hugepage size"
    )]
    HugepageRamRangeUnaligned {
        /// The unaligned RAM range.
        range: MemoryRange,
        /// The RAM range size.
        range_size: MemorySize,
        /// Required hugepage alignment.
        hugepage_size: MemorySize,
    },
}

const DEFAULT_HUGEPAGE_SIZE: u64 = 2 * 1024 * 1024;

/// A request for one RAM backing covering one or more GPA ranges.
#[derive(Debug)]
pub struct RamBackingRequest {
    ranges: Vec<MemoryRange>,
    prefetch: bool,
    private_memory: bool,
    transparent_hugepages: bool,
    hugepages: bool,
    hugepage_size: Option<u64>,
    existing_mappable: Option<Mappable>,
    file_mapping_mode: FileMappingMode,
    host_numa_node: Option<u32>,
}

impl RamBackingRequest {
    /// Creates a new backing request covering the given GPA ranges.
    ///
    /// The backing's allocation size is the sum of the range lengths.
    /// Defaults to shared file-backed memory with no prefetch.
    pub fn new(ranges: Vec<MemoryRange>) -> Self {
        Self {
            ranges,
            prefetch: false,
            private_memory: false,
            transparent_hugepages: false,
            hugepages: false,
            hugepage_size: None,
            existing_mappable: None,
            file_mapping_mode: FileMappingMode::Shared,
            host_numa_node: None,
        }
    }

    /// Prefetch (pre-fault) all pages at build time.
    pub fn prefetch(mut self, enable: bool) -> Self {
        self.prefetch = enable;
        self
    }

    /// Use private anonymous memory instead of shared file-backed memory.
    pub fn private_memory(mut self, enable: bool) -> Self {
        self.private_memory = enable;
        self
    }

    /// Enable Transparent Huge Pages for guest RAM (Linux only, best-effort).
    ///
    /// Applies to both shared (memfd) and private (anonymous) backings. The
    /// kernel treats `madvise(MADV_HUGEPAGE)` as advisory and may accept it
    /// without allocating huge pages. Advice failures are logged but do not
    /// fail the build. This has no effect on non-Linux hosts or explicit
    /// hugetlb (`hugepages`) backings, which are already huge.
    pub fn transparent_hugepages(mut self, enable: bool) -> Self {
        self.transparent_hugepages = enable;
        self
    }

    /// Enable explicit hugetlb memfd backing with an optional size
    /// override (default: 2 MB). Incompatible with `private_memory`.
    pub fn hugepages(mut self, size: Option<u64>) -> Self {
        self.hugepages = true;
        self.hugepage_size = size;
        self
    }

    /// Reuse an existing file-backed memory handle (restore path).
    /// When set, no new allocation is performed for this backing.
    pub fn existing_mappable(mut self, mappable: Mappable) -> Self {
        self.existing_mappable = Some(mappable);
        self
    }

    /// Selects how the [`existing_mappable`](Self::existing_mappable) backing
    /// is mapped. Defaults to [`FileMappingMode::Shared`].
    ///
    /// With [`FileMappingMode::CopyOnWrite`], the guest reads the file's
    /// contents, but its writes go to pages private to this process and never
    /// reach the file, so one file can back several VMs without being copied
    /// first. `sparse_mmap::new_mappable_from_file_copy_on_write` creates a
    /// suitable mappable from a file.
    ///
    /// Like private memory, copy-on-write RAM exists only in this process's
    /// address space. The memory manager therefore allows a single VA mapper
    /// while it is present and does not share it with other processes: DMA
    /// targets reach it only by host VA, and
    /// [`GuestMemoryManager::shared_memory_backing`] does not return it.
    /// Copy-on-write requires an existing backing and is incompatible with x86
    /// legacy support, which remaps legacy RAM regions as their visibility
    /// changes and would discard the guest's writes to them.
    pub fn file_mapping_mode(mut self, mode: FileMappingMode) -> Self {
        self.file_mapping_mode = mode;
        self
    }

    /// Bind this backing's memory to a specific host NUMA node
    /// (Linux: `mbind(MPOL_BIND)`, Windows: `CreateFileMappingNuma` for
    /// large-page sections and `MemExtendedParameterNumaNode` otherwise).
    ///
    /// Only supported on Linux and Windows; returns
    /// [`MemoryBuildError::HostNumaNodeUnsupportedPlatform`] at build time on
    /// other targets.
    pub fn host_numa_node(mut self, node: Option<u32>) -> Self {
        self.host_numa_node = node;
        self
    }
}

fn validate_hugepage_size(size: u64) -> Result<usize, MemoryBuildError> {
    if !size.is_power_of_two() || size < SparseMapping::page_size() as u64 {
        return Err(MemoryBuildError::InvalidHugepageSize(MemorySize(size)));
    }
    size.try_into()
        .map_err(|_| MemoryBuildError::HugepageSizeTooLarge(MemorySize(size)))
}

/// A byte count displayed in a human-readable format in error messages.
#[derive(Debug, Copy, Clone)]
pub struct MemorySize(
    /// The size in bytes.
    pub u64,
);

impl std::fmt::Display for MemorySize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const KB: u64 = 1024;
        const MB: u64 = 1024 * KB;
        const GB: u64 = 1024 * MB;
        const TB: u64 = 1024 * GB;

        for (unit, suffix) in [(TB, "TB"), (GB, "GB"), (MB, "MB"), (KB, "KB")] {
            if self.0 != 0 && self.0.is_multiple_of(unit) {
                return write!(f, "{} {suffix}", self.0 / unit);
            }
        }

        write!(f, "{} bytes", self.0)
    }
}

fn validate_hugepage_ram_alignment(
    ram_size: u64,
    ram_ranges: &[MemoryRange],
    hugepage_size: u64,
) -> Result<(), MemoryBuildError> {
    if !ram_size.is_multiple_of(hugepage_size) {
        return Err(MemoryBuildError::HugepageRamSizeUnaligned {
            ram_size: MemorySize(ram_size),
            hugepage_size: MemorySize(hugepage_size),
        });
    }
    for &range in ram_ranges {
        if !range.start().is_multiple_of(hugepage_size)
            || !range.len().is_multiple_of(hugepage_size)
        {
            return Err(MemoryBuildError::HugepageRamRangeUnaligned {
                range,
                range_size: MemorySize(range.len()),
                hugepage_size: MemorySize(hugepage_size),
            });
        }
    }
    Ok(())
}

fn allocate_large_page_backing(
    req: &RamBackingRequest,
    size: usize,
    name: &str,
    reclaim: Option<&dynamic_ram::DynamicRam>,
) -> Result<Mappable, MemoryBuildError> {
    let page_size = validate_hugepage_size(req.hugepage_size.unwrap_or(DEFAULT_HUGEPAGE_SIZE))?;
    validate_hugepage_ram_alignment(size as u64, &req.ranges, page_size as u64)?;

    #[cfg(target_os = "linux")]
    {
        use sparse_mmap::HugepageAllocationError;

        let file = sparse_mmap::alloc_shared_memory_hugetlb_sparse(size, name, Some(page_size))
            .map_err(MemoryBuildError::AllocationFailed)?;
        let mut file_offset = 0;
        for &range in &req.ranges {
            let state = reclaim.map(|reclaim| reclaim.initial_state(range));
            let runs = state
                .iter()
                .flat_map(|state| state.runs(range))
                .chain(state.is_none().then_some((range, true)));
            for (run, plugged) in runs {
                let offset = file_offset + (run.start() - range.start());
                if !offset.is_multiple_of(page_size as u64)
                    || !run.len().is_multiple_of(page_size as u64)
                {
                    return Err(MemoryBuildError::DynamicRam(anyhow::anyhow!(
                        "initial plug state splits a hugepage at {run}"
                    )));
                }
                if !plugged {
                    continue;
                }
                sparse_mmap::allocate_shared_memory_hugetlb_range(
                    &file,
                    offset,
                    run.len(),
                    req.host_numa_node,
                )
                .map_err(|error| match error {
                    HugepageAllocationError::Allocation(error) => {
                        MemoryBuildError::HugepageAllocationFailed {
                            size: MemorySize(run.len()),
                            hugepage_size: MemorySize(page_size as u64),
                            page_count: run.len() as usize / page_size,
                            error,
                        }
                    }
                    HugepageAllocationError::Setup(error) => {
                        MemoryBuildError::HugepageAllocationSetup {
                            range: run,
                            node: req.host_numa_node,
                            error,
                        }
                    }
                })?;
            }
            file_offset += range.len();
        }
        Ok(file.into())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = reclaim;
        // TODO: When mapping this SEC_LARGE_PAGES section into the guest VA,
        // use MEM_LARGE_PAGES so the view itself uses large pages. Released
        // versions of Windows do not support combining MEM_LARGE_PAGES with
        // the placeholder reservations that sparse_mmap relies on, so the
        // mapping omits the flag for now.
        sparse_mmap::alloc_shared_memory_large_pages(
            size,
            name,
            Some(page_size),
            req.host_numa_node,
        )
        .map(Mappable::from)
        .map_err(|error| MemoryBuildError::HugepageAllocationFailed {
            size: MemorySize(size as u64),
            hugepage_size: MemorySize(page_size as u64),
            page_count: size / page_size,
            error,
        })
    }
}

/// A builder for [`GuestMemoryManager`].
pub struct GuestMemoryBuilder {
    vtl0_alias_map: Option<u64>,
    pin_mappings: bool,
    x86_legacy_support: bool,
    supports_memory_fault_resolution: bool,
    backing_requests: Vec<RamBackingRequest>,
    supports_locking: bool,
    observation: WriteObservation,
    reclaim: Option<dynamic_ram::DynamicRam>,
}

impl GuestMemoryBuilder {
    /// Returns a new builder.
    pub fn new() -> Self {
        Self {
            vtl0_alias_map: None,
            pin_mappings: false,
            x86_legacy_support: false,
            supports_memory_fault_resolution: false,
            backing_requests: Vec::new(),
            supports_locking: true,
            observation: WriteObservation::default(),
            reclaim: None,
        }
    }

    /// Specifies the offset of the VTL0 alias map, if enabled for VTL2. This is
    /// a mirror of VTL0 memory into a high portion of the VM's physical address
    /// space.
    pub fn vtl0_alias_map(mut self, offset: Option<u64>) -> Self {
        self.vtl0_alias_map = offset;
        self
    }

    /// Specify whether to pin mappings in memory. This is used to support
    /// device assignment for devices that require the IOMMU to be programmed
    /// for all addresses.
    pub fn pin_mappings(mut self, enable: bool) -> Self {
        self.pin_mappings = enable;
        self
    }

    /// Enables legacy x86 support.
    ///
    /// When set, create separate RAM regions for the various low memory ranges
    /// that are special on x86 platforms. Specifically:
    ///
    /// 1. Create a separate RAM region for the VGA VRAM window:
    ///    0xa0000-0xbffff.
    /// 2. Create separate RAM regions within 0xc0000-0xfffff for control by PAM
    ///    registers.
    ///
    /// The caller can use [`RamVisibilityControl`] to adjust the visibility of
    /// these ranges.
    pub fn x86_legacy_support(mut self, enable: bool) -> Self {
        self.x86_legacy_support = enable;
        self
    }

    /// Records whether the partition delivers guest-memory-access faults to the
    /// VMM, enabling on-demand fault resolution (soft large pages, lazy commit)
    /// via [`GuestMemoryManager::memory_fault_resolver`].
    pub fn supports_memory_fault_resolution(mut self, enable: bool) -> Self {
        self.supports_memory_fault_resolution = enable;
        self
    }

    /// Reports writes and backing changes to `tracker` using guest physical
    /// addresses. Clones and subranges report the same GPA for the same byte.
    ///
    /// Keep the original local mapper alive and map memory eagerly. Mesh
    /// clients carry the requirement to notify, not the callback itself.
    /// A client that cannot reuse the original mapper fails rather than
    /// creating a second mapper that could bypass the tracker.
    ///
    /// Observation does not support backing or VTL0 aliases, existing backing,
    /// device mappings, DMA targets, or fault-driven access. It also disables
    /// shared backing export, raw guest-memory access, and page locking.
    #[cfg(feature = "write-observation")]
    pub fn write_tracker(mut self, tracker: Option<guestmem::WriteTracker>) -> Self {
        self.observation = WriteObservation::new(tracker);
        self
    }

    /// Adds a RAM backing request. Call once per backing (one per NUMA node,
    /// or once for a non-NUMA VM).
    pub fn add_backing(mut self, request: RamBackingRequest) -> Self {
        self.backing_requests.push(request);
        self
    }

    /// Records backing locking support before constructing any guest-memory view.
    pub fn supports_locking(mut self, supports: bool) -> Self {
        self.supports_locking = supports;
        self
    }

    /// Enables Linux reclaim across all ordinary RAM. The granule must be a
    /// power of two at least as large as a host page. Each backing extent's
    /// guest-physical base and length must be multiples of the granule.
    /// All RAM starts plugged except `initially_unplugged`; these ranges need
    /// not follow backing boundaries and do not limit what may be unplugged later.
    pub fn ram_reclaim(mut self, plug_granule: u64, initially_unplugged: Vec<MemoryRange>) -> Self {
        self.reclaim = Some(dynamic_ram::DynamicRam::new(
            plug_granule,
            initially_unplugged,
        ));
        self
    }

    /// Builds the memory backing, allocating one memfd or anonymous region
    /// per backing request.
    ///
    /// Each [`RamBackingRequest`] produces one RAM backing. File-backed
    /// requests allocate a memfd (or reuse `existing_mappable` if set);
    /// private requests use anonymous pages.
    pub async fn build(self, max_addr: u64) -> Result<GuestMemoryManager, MemoryBuildError> {
        let backing_requests = self.backing_requests;

        if self.observation.is_observed() {
            if self.vtl0_alias_map.is_some() {
                return Err(MemoryObservationError::AliasMap.into());
            }
            if self.supports_memory_fault_resolution {
                return Err(MemoryObservationError::FaultResolution.into());
            }
            if backing_requests
                .iter()
                .any(|req| req.existing_mappable.is_some())
            {
                return Err(MemoryObservationError::ExistingBacking.into());
            }
        }
        let mut reclaim = self.reclaim;
        if let Some(reclaim) = &mut reclaim {
            if !cfg!(target_os = "linux")
                || self.vtl0_alias_map.is_some()
                || self.pin_mappings
                || backing_requests
                    .iter()
                    .any(|r| r.prefetch || r.existing_mappable.is_some())
            {
                return Err(MemoryBuildError::DynamicRam(anyhow::anyhow!(
                    "RAM reclaim is VM-wide and requires Linux RAM on every node, without prefetch, aliases, permanent pins or existing backing"
                )));
            }
            let ranges = backing_requests
                .iter()
                .flat_map(|r| r.ranges.iter().copied())
                .collect();
            reclaim
                .validate(ranges, max_addr)
                .map_err(MemoryBuildError::DynamicRam)?;
        }

        // Validate per-request constraints.
        for req in &backing_requests {
            if req.private_memory && self.x86_legacy_support {
                return Err(MemoryBuildError::PrivateMemoryWithLegacy);
            }
            if req.private_memory && req.existing_mappable.is_some() {
                return Err(MemoryBuildError::PrivateMemoryWithExistingBacking);
            }
            if req.file_mapping_mode == FileMappingMode::CopyOnWrite {
                if req.existing_mappable.is_none() {
                    return Err(MemoryBuildError::CopyOnWriteWithoutExistingBacking);
                }
                if self.x86_legacy_support {
                    return Err(MemoryBuildError::CopyOnWriteWithLegacy);
                }
            }
            if req.host_numa_node.is_some()
                && cfg!(not(any(target_os = "linux", target_os = "windows")))
            {
                return Err(MemoryBuildError::HostNumaNodeUnsupportedPlatform);
            }
            if req.hugepages {
                if !cfg!(any(target_os = "linux", target_os = "windows")) {
                    return Err(MemoryBuildError::HugepagesUnsupportedPlatform);
                }
                if req.private_memory {
                    return Err(MemoryBuildError::HugepagesWithPrivateMemory);
                }
                if req.existing_mappable.is_some() {
                    return Err(MemoryBuildError::HugepagesWithExistingBacking);
                }
                if self.x86_legacy_support {
                    return Err(MemoryBuildError::HugepagesWithLegacy);
                }
            }
        }

        // Validate x86 legacy support: at least one backing must contain a
        // range starting at GPA 0 and covering at least 1MB.
        if self.x86_legacy_support {
            let has_low_mem = backing_requests.iter().any(|req| {
                req.ranges
                    .iter()
                    .any(|r| r.start() == 0 && r.end() >= 0x100000)
            });
            if !has_low_mem {
                return Err(MemoryBuildError::InvalidRamForX86);
            }
        }

        // Compute the maximum hugepage size across all backings (used for
        // VA alignment in the MappingManager).
        let max_hugepage_size = {
            let mut max: Option<usize> = None;
            for req in &backing_requests {
                if req.hugepages {
                    let size =
                        validate_hugepage_size(req.hugepage_size.unwrap_or(DEFAULT_HUGEPAGE_SIZE))?;
                    max = Some(max.map_or(size, |m: usize| m.max(size)));
                }
            }
            max
        };

        // Allocate per-backing memory.
        let num_backings = backing_requests.len();
        let mut backings = Vec::with_capacity(num_backings);
        for (i, req) in backing_requests.into_iter().enumerate() {
            let size: u64 = req.ranges.iter().map(|r| r.len()).sum();
            let hugetlb_page_size = (cfg!(target_os = "linux") && req.hugepages)
                .then(|| req.hugepage_size.unwrap_or(DEFAULT_HUGEPAGE_SIZE));
            if req.private_memory {
                backings.push(RamBacking {
                    mappable: None,
                    file_mapping_mode: FileMappingMode::Shared,
                    ranges: req.ranges,
                    prefetch: req.prefetch,
                    transparent_hugepages: req.transparent_hugepages,
                    host_numa_node: req.host_numa_node,
                    hugetlb_page_size: None,
                });
                continue;
            }

            // Shared (file-backed) backing: reuse existing or allocate fresh.
            let mappable = if let Some(existing) = req.existing_mappable {
                existing
            } else {
                let backing_size: usize = size
                    .try_into()
                    .map_err(|_| MemoryBuildError::RamTooLarge(MemorySize(size)))?;
                let name = if num_backings == 1 {
                    "guest-ram".into()
                } else {
                    format!("guest-ram-{i}")
                };
                if req.hugepages {
                    allocate_large_page_backing(&req, backing_size, &name, reclaim.as_ref())?
                } else {
                    sparse_mmap::alloc_shared_memory(backing_size, &name)
                        .map_err(MemoryBuildError::AllocationFailed)?
                        .into()
                }
            };

            backings.push(RamBacking {
                mappable: Some(mappable),
                file_mapping_mode: req.file_mapping_mode,
                ranges: req.ranges,
                // On Windows, hugepage (SEC_LARGE_PAGES) backing only yields 2 MB
                // SLAT entries when the SLAT is populated in >= 512-page batches;
                // lazy per-page demand faults produce 4 KB entries. Prefetching
                // populates each region up front in large contiguous batches, so
                // force it on for hugepage-backed RAM. (Linux hugetlb faults the
                // whole large page on first touch, so this is not needed there.)
                prefetch: req.prefetch || (cfg!(windows) && req.hugepages),
                // Transparent huge pages are advisory and best-effort; they
                // apply to shmem (memfd) mappings on Linux. Explicit hugetlb
                // backings are already huge, so suppress THP there.
                transparent_hugepages: req.transparent_hugepages && !req.hugepages,
                host_numa_node: req.host_numa_node,
                hugetlb_page_size,
            });
        }

        // Spawn a thread to handle memory requests.
        //
        // FUTURE: move this to a task once the GuestMemory deadlocks are resolved.
        let (thread, spawner) = DefaultPool::spawn_on_thread("memory_manager");

        let vtl0_alias_map_offset = if let Some(offset) = self.vtl0_alias_map {
            if max_addr > offset {
                return Err(MemoryBuildError::AliasMapWontFit);
            }
            Some(offset)
        } else {
            None
        };

        // The primary mapper is created as part of `MappingManager::new`: it is
        // the loader's target and the partition's fault resolver.
        let config = MappingManagerConfig {
            supports_memory_fault_resolution: self.supports_memory_fault_resolution,
            supports_locking: self.supports_locking,
            supports_reclaim: reclaim.is_some(),
        };
        let (mapping_manager, va_mapper) = MappingManager::new(
            &spawner,
            max_addr,
            max_hugepage_size,
            config,
            self.observation,
        )
        .await
        .map_err(MemoryBuildError::VaMapper)?;

        let plug_granule = reclaim.as_ref().map(|ram| ram.granule);
        let region_manager =
            RegionManager::new(&spawner, mapping_manager.client().clone(), reclaim);

        // Build RAM regions from each backing's ranges.
        let mut ram_regions = Vec::new();
        let dynamic_ram = plug_granule.map(|granule| {
            dynamic_ram::DynamicRamClient::new(granule, region_manager.client().clone())
        });
        for backing in &backings {
            let mut file_offset = 0u64;
            for range in &backing.ranges {
                // Split for x86 legacy PAM/VGA regions if needed.
                let sub_ranges =
                    if self.x86_legacy_support && range.start() == 0 && range.end() >= 0x100000 {
                        let range_end = range.end();
                        let range_starts = [
                            0u64, 0xa0000, 0xc0000, 0xc4000, 0xc8000, 0xcc000, 0xd0000, 0xd4000,
                            0xd8000, 0xdc000, 0xe0000, 0xe4000, 0xe8000, 0xec000, 0xf0000,
                            0x100000, range_end,
                        ];
                        range_starts
                            .array_windows()
                            .map(|&[s, e]| MemoryRange::new(s..e))
                            .collect::<Vec<_>>()
                    } else {
                        vec![*range]
                    };

                for sub_range in &sub_ranges {
                    let region = region_manager
                        .client()
                        .new_region(
                            "ram".into(),
                            *sub_range,
                            RAM_PRIORITY,
                            crate::region_manager::MappingType::Ram,
                        )
                        .await
                        .expect("regions cannot overlap yet");

                    // Register the mapping with the region. File-backed RAM
                    // passes its `Mappable` so the mapping manager mmaps it,
                    // shared or, for copy-on-write RAM, privately.
                    // Private/anonymous RAM passes `MappingBacking::Private`:
                    // the mapping manager commits its anonymous pages directly
                    // (there is no fd to mmap), but it still participates in the
                    // region-driven DMA machinery (mapped by host VA). Without
                    // this, an assigned device DMAing to private RAM would take
                    // IOMMU faults (silent DMA failure).
                    let backing_kind = match (
                        &backing.mappable,
                        backing.file_mapping_mode,
                        backing.hugetlb_page_size,
                    ) {
                        (Some(mappable), FileMappingMode::Shared, Some(page_size)) => {
                            MappingBacking::Hugetlb {
                                mappable: mappable.clone(),
                                file_offset,
                                page_size,
                            }
                        }
                        (Some(mappable), FileMappingMode::Shared, None) => MappingBacking::File {
                            mappable: mappable.clone(),
                            file_offset,
                        },
                        (Some(mappable), FileMappingMode::CopyOnWrite, _) => {
                            MappingBacking::CopyOnWriteFile {
                                mappable: mappable.clone(),
                                file_offset,
                            }
                        }
                        (None, _, _) => MappingBacking::Private,
                    };
                    region
                        .add_mapping(
                            MemoryRange::new(0..sub_range.len()),
                            backing_kind,
                            true,
                            MemoryPolicy {
                                numa_node: backing.host_numa_node,
                                transparent_hugepages: backing.transparent_hugepages,
                                prefetch: backing.prefetch,
                            },
                        )
                        .await
                        .map_err(|error| MemoryBuildError::RamMapping {
                            range: *sub_range,
                            error,
                        })?;

                    region
                        .map(MapParams {
                            writable: true,
                            executable: true,
                            prefetch: backing.prefetch,
                        })
                        .await
                        .map_err(|error| MemoryBuildError::RamRegionEnable {
                            range: *sub_range,
                            error,
                        })?;

                    ram_regions.push(RamRegion {
                        range: *sub_range,
                        handle: region,
                    });
                    file_offset += sub_range.len();
                }
            }
        }

        let gm = GuestMemoryManager {
            guest_ram: backings,
            _thread: thread,
            ram_regions: Arc::new(ram_regions),
            mapping_manager,
            region_manager,
            va_mapper,
            vtl0_alias_map_offset,
            pin_mappings: self.pin_mappings,
            supports_memory_fault_resolution: self.supports_memory_fault_resolution,
            dynamic_ram,
        };
        Ok(gm)
    }
}

/// The backing objects used to transfer guest memory between processes.
#[derive(Debug, MeshPayload)]
pub struct SharedMemoryBacking {
    guest_ram: Mappable,
}

impl SharedMemoryBacking {
    /// Create a SharedMemoryBacking from a mappable handle/fd.
    pub fn from_mappable(guest_ram: Mappable) -> Self {
        Self { guest_ram }
    }

    /// Returns the mappable, consuming this backing.
    pub fn into_mappable(self) -> Mappable {
        self.guest_ram
    }
}

/// A mesh-serializable object for providing access to guest memory.
#[derive(Debug, MeshPayload)]
pub struct GuestMemoryClient {
    mapping_manager: MappingManagerClient,
}

impl GuestMemoryClient {
    /// Retrieves a [`GuestMemory`] object to access guest memory from this
    /// process.
    ///
    /// This call will ensure only one VA mapper is allocated per process, so
    /// this is safe to call many times without allocating tons of virtual
    /// address space.
    pub async fn guest_memory(&self) -> Result<GuestMemory, VaMapperError> {
        Ok(GuestMemory::new(
            "ram",
            self.mapping_manager.new_mapper(false).await?,
        ))
    }
}

// The region priority for RAM. Overrides anything else.
const RAM_PRIORITY: u8 = 255;

// The region priority for device memory.
const DEVICE_PRIORITY: u8 = 0;

impl GuestMemoryManager {
    /// Range-based RAM control, if reclaim was enabled for this VM.
    pub fn dynamic_ram(&self) -> Option<&dynamic_ram::DynamicRamClient> {
        self.dynamic_ram.as_ref()
    }

    /// Restores RAM to its initial plug state after devices have stopped.
    /// Boot RAM that remained plugged keeps its contents.
    ///
    /// If an extent is busy it remains unchanged. Earlier extents may already
    /// have been restored.
    pub async fn reset_dynamic_ram(&self) -> Result<(), dynamic_ram::RamError> {
        if let Some(control) = &self.dynamic_ram {
            control.reset().await?;
        }
        Ok(())
    }

    /// Returns an object to access guest memory.
    pub fn client(&self) -> GuestMemoryClient {
        GuestMemoryClient {
            mapping_manager: self.mapping_manager.client().clone(),
        }
    }

    /// Returns a resolver that prepares guest-memory backing on demand in
    /// response to partition memory-access faults (soft large pages, lazy
    /// commit).
    ///
    /// Intended for backends that report
    /// [`virt::ProtoPartition::supports_memory_fault_resolution`]; supply the
    /// returned resolver via [`virt::PartitionConfig::fault_resolver`].
    pub fn memory_fault_resolver(&self) -> Arc<dyn virt::ResolveMemoryFault> {
        self.va_mapper.clone()
    }

    /// Returns an object to map device memory into the VM.
    pub fn device_memory_mapper(&self) -> DeviceMemoryMapper {
        DeviceMemoryMapper::new(
            self.region_manager.client().clone(),
            self.mapping_manager.client().is_observed(),
        )
    }

    /// Returns a client for registering DMA mappers (VFIO, iommufd), unless
    /// the guest backing forbids I/O exports.
    pub fn dma_mapper_client(&self) -> Option<crate::region_manager::DmaMapperClient> {
        if !self.va_mapper.supports_locking() {
            return None;
        }
        Some(crate::region_manager::DmaMapperClient::new(
            self.region_manager.client(),
        ))
    }

    /// Returns an object for manipulating the visibility state of different RAM
    /// regions.
    pub fn ram_visibility_control(&self) -> RamVisibilityControl {
        RamVisibilityControl {
            regions: self.ram_regions.clone(),
        }
    }

    /// Returns the shared memory resources that can be used to reconstruct the
    /// memory backing.
    ///
    /// The returned mappable can be passed back via
    /// [`RamBackingRequest::existing_mappable`] to create a new memory
    /// manager with the same memory state. Only one instance of this type
    /// should be managing a given memory backing at a time, though, or the
    /// guest may see unpredictable results.
    ///
    /// Requires exactly one shared file backing with reclaim and observation
    /// disabled. An exported file cannot express RAM plug state, participate
    /// in withdrawal or guarantee write notification.
    pub fn shared_memory_backing(&self) -> Option<SharedMemoryBacking> {
        if !self.va_mapper.supports_locking() {
            return None;
        }
        if self.mapping_manager.client().is_observed() {
            return None;
        }
        // Require exactly one backing, and it must be file-backed.
        if self.guest_ram.len() != 1 || self.dynamic_ram.is_some() {
            return None;
        }
        // The guest's writes to a copy-on-write backing never reach its file,
        // so the file cannot reconstruct the memory state.
        if self.guest_ram[0].file_mapping_mode != FileMappingMode::Shared {
            return None;
        }
        Some(SharedMemoryBacking {
            guest_ram: self.guest_ram[0].mappable.clone()?,
        })
    }

    /// Attaches the guest memory to a partition, mapping it to the guest
    /// physical address space.
    ///
    /// If `process` is provided, then allocate a VA range in that process for
    /// the guest memory, and map the memory into the partition from that
    /// process. This is necessary to work around WHP's lack of support for
    /// mapping multiple partitions from a single process.
    ///
    /// `host_access` configures fault-driven host access on the primary VTL0
    /// mapper. It must be `None` when attaching any other VTL.
    ///
    /// `supports_device_memory` is a fixed partition capability. Unsupported
    /// device regions are rejected before changing mappings, including when
    /// replaying existing inactive regions.
    ///
    /// TODO: currently, all VTLs will get the same mappings--no support for
    /// per-VTL memory protections is supported.
    pub async fn attach_partition(
        &mut self,
        vtl: Vtl,
        partition: &Arc<dyn virt::PartitionMemoryMap>,
        process: Option<RemoteProcess>,
        host_access: Option<Arc<dyn virt::PartitionHostAccess>>,
        supports_device_memory: bool,
    ) -> Result<(), PartitionAttachError> {
        if self.mapping_manager.client().is_observed() && host_access.is_some() {
            return Err(MemoryObservationError::HostAccess.into());
        }
        if let Some(host_access) = host_access {
            assert_eq!(
                vtl,
                Vtl::Vtl0,
                "host access must be installed while attaching VTL0"
            );
            self.va_mapper.install_host_access(host_access);
        }

        let va_mapper = if let Some(process) = process {
            self.mapping_manager
                .client()
                .new_remote_mapper(process)
                .await
                .map_err(PartitionAttachError::VaMapper)?
        } else {
            self.va_mapper.clone()
        };

        if vtl == Vtl::Vtl2 {
            if let Some(offset) = self.vtl0_alias_map_offset {
                let partition = PartitionMapper::new(
                    partition,
                    va_mapper.clone(),
                    offset,
                    crate::partition_mapper::PartitionMapperOptions {
                        pin_mappings: self.pin_mappings,
                        supports_device_memory,
                    },
                );
                self.region_manager
                    .client()
                    .add_partition(partition)
                    .await
                    .map_err(PartitionAttachError::PartitionMapper)?;
            }
        }

        let partition = PartitionMapper::new(
            partition,
            va_mapper,
            0,
            crate::partition_mapper::PartitionMapperOptions {
                pin_mappings: self.pin_mappings,
                supports_device_memory,
            },
        );
        self.region_manager
            .client()
            .add_partition(partition)
            .await
            .map_err(PartitionAttachError::PartitionMapper)?;
        Ok(())
    }
}

/// A client to the [`GuestMemoryManager`] used to control the visibility of
/// RAM regions.
#[derive(Clone)]
pub struct RamVisibilityControl {
    regions: Arc<Vec<RamRegion>>,
}

/// The RAM visibility for use with [`RamVisibilityControl::set_ram_visibility`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RamVisibility {
    /// RAM is unmapped, so reads and writes will go to device memory or MMIO.
    Unmapped,
    /// RAM is read-only. Writes will go to device memory or MMIO.
    ///
    /// Note that writes will take exits even if there is mapped device memory.
    ReadOnly,
    /// RAM is read-write by the guest.
    ReadWrite,
}

/// An error returned by [`RamVisibilityControl::set_ram_visibility`].
#[derive(Debug, Error)]
pub enum RamVisibilityError {
    /// The range is not a controllable RAM region.
    #[error("{0} is not a controllable RAM range")]
    InvalidRange(MemoryRange),
    /// Failed to map the region.
    #[error("failed to map RAM range {range}")]
    Map {
        /// The range that failed.
        range: MemoryRange,
        /// The error.
        #[source]
        error: mesh::error::RemoteError,
    },
}

impl RamVisibilityControl {
    /// Sets the visibility of a RAM region.
    ///
    /// A whole region's visibility must be controlled at once, or an error will
    /// be returned. [`GuestMemoryBuilder::x86_legacy_support`] can be used to
    /// ensure that there are RAM regions corresponding to x86 memory ranges
    /// that need to be controlled.
    pub async fn set_ram_visibility(
        &self,
        range: MemoryRange,
        visibility: RamVisibility,
    ) -> Result<(), RamVisibilityError> {
        let region = self
            .regions
            .iter()
            .find(|region| region.range == range)
            .ok_or(RamVisibilityError::InvalidRange(range))?;

        match visibility {
            RamVisibility::ReadWrite | RamVisibility::ReadOnly => {
                region
                    .handle
                    .map(MapParams {
                        writable: matches!(visibility, RamVisibility::ReadWrite),
                        executable: true,
                        prefetch: false,
                    })
                    .await
                    .map_err(|error| RamVisibilityError::Map { range, error })?;
            }
            RamVisibility::Unmapped => region.handle.unmap().await,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::AccessType;
    use pal_async::async_test;
    use std::error::Error as _;
    use std::io::Read;
    use std::io::Seek;
    use std::io::Write;
    use test_with_tracing::test;

    #[cfg(feature = "write-observation")]
    mod observation {
        use super::*;
        use guestmem::MemoryMapper;
        use guestmem::WriteObserver;
        use guestmem::WriteTracker;
        use parking_lot::Mutex;
        use std::ops::Range;
        use test_with_tracing::test;

        #[derive(Default)]
        struct ObservedWrites(Mutex<Vec<Range<u64>>>);

        impl WriteObserver for ObservedWrites {
            fn notify_write(&self, range: Range<u64>) {
                self.0.lock().push(range);
            }
        }

        #[async_test]
        async fn test_observed_views_and_mapping_changes() {
            let page = SparseMapping::page_size() as u64;
            let range = MemoryRange::new(0..4 * page);
            let observer = Arc::new(ObservedWrites::default());
            let tracker = WriteTracker::new(observer.clone());
            let _registration = tracker
                .register(Range::from(range), |registration| registration)
                .unwrap();
            let mgr = GuestMemoryBuilder::new()
                .write_tracker(Some(tracker))
                .add_backing(RamBackingRequest::new(vec![range]))
                .build(range.end())
                .await
                .unwrap();

            // The initial mapping is observed before the first GuestMemory exists.
            assert_eq!(*observer.0.lock(), [Range::from(range)]);
            observer.0.lock().clear();
            let first = mgr.client().guest_memory().await.unwrap();
            let client: GuestMemoryClient =
                mesh::payload::SerializedMessage::from_message(mgr.client())
                    .into_message()
                    .unwrap();
            let second = client.guest_memory().await.unwrap();
            let nested = second
                .clone()
                .subrange(page, 2 * page, true)
                .unwrap()
                .subrange(8, 16, true)
                .unwrap();
            for view in [&first, &second, &nested] {
                assert!(!view.supports_kernel_lock());
                assert!(!view.supports_user_lock());
                assert!(view.lock_kernel_gpns(AccessType::Write, &[0]).is_err());
                assert!(view.lock_user_gpns(AccessType::Write, &[0]).is_err());
                assert!(view.full_mapping().is_none());
                assert!(view.sharing().is_none());
            }
            assert!(mgr.shared_memory_backing().is_none());
            assert!(
                mgr.device_memory_mapper()
                    .new_region(page as usize, "test".into())
                    .is_err()
            );

            first.write_at(4, &[1, 2]).unwrap();
            second.write_at(6, &[3]).unwrap();
            nested.write_at(2, &[4, 5]).unwrap();
            let mut bytes = [0; 2];
            first.read_at(page + 10, &mut bytes).unwrap();
            assert_eq!(bytes, [4, 5]);
            assert_eq!(*observer.0.lock(), [4..6, 6..7, page + 10..page + 12]);
            observer.0.lock().clear();

            let control = mgr.ram_visibility_control();
            control
                .set_ram_visibility(range, RamVisibility::Unmapped)
                .await
                .unwrap();
            assert_eq!(*observer.0.lock(), [Range::from(range)]);
            assert!(first.read_at(4, &mut bytes).is_err());
            observer.0.lock().clear();
            control
                .set_ram_visibility(range, RamVisibility::ReadWrite)
                .await
                .unwrap();
            assert_eq!(*observer.0.lock(), [Range::from(range)]);
            first.read_at(4, &mut bytes).unwrap();
            assert_eq!(bytes, [1, 2]);
        }

        #[async_test]
        async fn test_observed_client_writes_do_not_wait_for_registration() {
            use std::sync::mpsc;
            use std::time::Duration;

            let page = SparseMapping::page_size() as u64;
            let observer = Arc::new(ObservedWrites::default());
            let tracker = WriteTracker::new(observer.clone());
            let mgr = GuestMemoryBuilder::new()
                .write_tracker(Some(tracker.clone()))
                .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..page)]))
                .build(page)
                .await
                .unwrap();
            let first = mgr.client().guest_memory().await.unwrap();
            let second = mgr.client().guest_memory().await.unwrap();
            observer.0.lock().clear();
            let (done_send, done_recv) = mpsc::channel();
            let (_registration, writer, wrote_during_publication) = tracker
                .register(0..page, |registration| {
                    let writer = std::thread::spawn(move || {
                        second.write_at(0, &[42]).unwrap();
                        done_send.send(()).unwrap();
                    });
                    let completed = done_recv.recv_timeout(Duration::from_secs(5)).is_ok();
                    (registration, writer, completed)
                })
                .unwrap();
            writer.join().unwrap();
            assert!(wrote_during_publication);
            assert_eq!(first.read_plain::<u8>(0).unwrap(), 42);
            assert_eq!(*observer.0.lock(), [0..1]);
        }

        #[async_test]
        async fn test_observed_builder_validates_full_translated_reservation() {
            let page = SparseMapping::page_size() as u64;
            for (len, offset) in [(page, u64::MAX - page + 1), (2 * page, u64::MAX - page)] {
                let tracker = WriteTracker::new(Arc::new(ObservedWrites::default()))
                    .with_offset(offset)
                    .unwrap();
                let error = GuestMemoryBuilder::new()
                    .write_tracker(Some(tracker))
                    .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..page)]))
                    .build(len)
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error,
                    MemoryBuildError::VaMapper(VaMapperError::WriteObservation(
                        MemoryObservationError::AddressOverflow
                    ))
                ));
            }

            let tracker = WriteTracker::new(Arc::new(ObservedWrites::default()))
                .with_offset(u64::MAX - 2 * page)
                .unwrap();
            let manager = GuestMemoryBuilder::new()
                .write_tracker(Some(tracker))
                .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..page)]))
                .build(2 * page)
                .await
                .unwrap();
            let memory = manager.client().guest_memory().await.unwrap();
            memory.write_plain(0, &42u8).unwrap();
            assert_eq!(memory.read_plain::<u8>(0).unwrap(), 42);
        }

        #[async_test]
        async fn test_observed_builder_rejects_untracked_modes() {
            let tracker = WriteTracker::new(Arc::new(ObservedWrites::default()));
            for (alias, faults, expected) in [(true, false, "alias"), (false, true, "fault")] {
                let error = GuestMemoryBuilder::new()
                    .write_tracker(Some(tracker.clone()))
                    .vtl0_alias_map(alias.then_some(0x10000))
                    .supports_memory_fault_resolution(faults)
                    .build(0x1000)
                    .await
                    .unwrap_err();
                assert!(matches!(
                    (&error, expected),
                    (
                        MemoryBuildError::WriteObservation(MemoryObservationError::AliasMap),
                        "alias"
                    ) | (
                        MemoryBuildError::WriteObservation(MemoryObservationError::FaultResolution),
                        "fault"
                    )
                ));
            }
            let page = SparseMapping::page_size();
            let mappable = sparse_mmap::alloc_shared_memory(page, "observed-test").unwrap();
            let error = GuestMemoryBuilder::new()
                .write_tracker(Some(tracker))
                .add_backing(
                    RamBackingRequest::new(vec![MemoryRange::new(0..page as u64)])
                        .existing_mappable(mappable.into()),
                )
                .build(page as u64)
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                MemoryBuildError::WriteObservation(MemoryObservationError::ExistingBacking)
            ));
        }
    }

    /// Build a GuestMemoryManager with the given backing range groups,
    /// and return a GuestMemory handle for read/write testing.
    async fn build_and_get_memory(
        backing_ranges: &[&[MemoryRange]],
    ) -> (GuestMemoryManager, GuestMemory) {
        let max_addr = backing_ranges
            .iter()
            .flat_map(|ranges| ranges.iter())
            .map(|r| r.end())
            .max()
            .unwrap_or(0);

        let mut builder = GuestMemoryBuilder::new();
        for ranges in backing_ranges {
            builder = builder.add_backing(RamBackingRequest::new(ranges.to_vec()));
        }
        let mgr = builder.build(max_addr).await.unwrap();
        let gm = mgr.client().guest_memory().await.unwrap();
        (mgr, gm)
    }

    #[async_test]
    async fn test_hugepages_with_existing_backing_rejected() {
        const SIZE: u64 = 2 * 1024 * 1024;
        let mappable = sparse_mmap::alloc_shared_memory(SIZE as usize, "test").unwrap();
        let backing = RamBackingRequest::new(vec![MemoryRange::new(0..SIZE)])
            .hugepages(None)
            .existing_mappable(mappable.into());
        let err = GuestMemoryBuilder::new()
            .add_backing(backing)
            .build(SIZE)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            MemoryBuildError::HugepagesWithExistingBacking
        ));
    }

    #[cfg(target_os = "linux")]
    #[async_test]
    async fn reclaim_rejects_prefetch_on_boot_backing() {
        const BLOCK: u64 = 2 << 20;
        let boot = MemoryRange::new(0..BLOCK);
        let window = MemoryRange::new(BLOCK..2 * BLOCK);
        let error = GuestMemoryBuilder::new()
            .add_backing(RamBackingRequest::new(vec![boot]).prefetch(true))
            .add_backing(RamBackingRequest::new(vec![window]))
            .ram_reclaim(BLOCK, vec![window])
            .build(window.end())
            .await
            .unwrap_err();
        assert!(matches!(error, MemoryBuildError::DynamicRam(ref cause)
            if cause.to_string().contains("RAM reclaim is VM-wide")));
    }

    /// Guest RAM mapped copy-on-write from a file reads the file's contents,
    /// keeps the guest's writes private, and is never exported.
    #[async_test]
    async fn test_copy_on_write_existing_backing_is_private() {
        let size = SparseMapping::page_size() as u64;
        let original = vec![0x5a_u8; size as usize];
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&original).unwrap();
        file.sync_all().unwrap();
        let mappable = sparse_mmap::new_mappable_from_file_copy_on_write(&file).unwrap();
        let backing = RamBackingRequest::new(vec![MemoryRange::new(0..size)])
            .existing_mappable(mappable.into())
            .file_mapping_mode(FileMappingMode::CopyOnWrite);
        let manager = GuestMemoryBuilder::new()
            .add_backing(backing)
            .build(size)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();

        assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0x5a);
        memory.write_at(0, &[0xa5]).unwrap();
        assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0xa5);
        assert_eq!(memory.read_plain::<u8>(1).unwrap(), 0x5a);

        assert!(manager.shared_memory_backing().is_none());
        assert!(memory.sharing().is_none());

        file.rewind().unwrap();
        let mut file_bytes = Vec::new();
        file.read_to_end(&mut file_bytes).unwrap();
        assert_eq!(file_bytes, original);
    }

    /// A copy-on-write backing and a private anonymous backing can back one VM
    /// together, each keeping its own contents.
    #[async_test]
    async fn test_copy_on_write_and_private_backings_are_independent() {
        let page = SparseMapping::page_size() as u64;
        let original = vec![0x5a_u8; page as usize];
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&original).unwrap();
        file.sync_all().unwrap();
        let mappable = sparse_mmap::new_mappable_from_file_copy_on_write(&file).unwrap();

        let manager = GuestMemoryBuilder::new()
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(0..page)])
                    .existing_mappable(mappable.into())
                    .file_mapping_mode(FileMappingMode::CopyOnWrite),
            )
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(page..2 * page)]).private_memory(true),
            )
            .build(2 * page)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();

        assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0x5a);
        assert_eq!(memory.read_plain::<u8>(page).unwrap(), 0);
        memory.write_at(0, &[0xa5]).unwrap();
        memory.write_at(page, &[0xcc]).unwrap();
        assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0xa5);
        assert_eq!(memory.read_plain::<u8>(page).unwrap(), 0xcc);

        file.rewind().unwrap();
        let mut file_bytes = Vec::new();
        file.read_to_end(&mut file_bytes).unwrap();
        assert_eq!(file_bytes, original);
    }

    #[async_test]
    async fn test_copy_on_write_without_existing_backing_rejected() {
        let size = SparseMapping::page_size() as u64;
        let backing = RamBackingRequest::new(vec![MemoryRange::new(0..size)])
            .file_mapping_mode(FileMappingMode::CopyOnWrite);
        let err = GuestMemoryBuilder::new()
            .add_backing(backing)
            .build(size)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            MemoryBuildError::CopyOnWriteWithoutExistingBacking
        ));
    }

    /// x86 legacy support remaps the legacy RAM regions as their visibility
    /// changes, which would discard the guest's writes to copy-on-write RAM.
    #[async_test]
    async fn test_copy_on_write_with_legacy_rejected() {
        const SIZE: u64 = 0x200000;
        let file = tempfile::tempfile().unwrap();
        file.set_len(SIZE).unwrap();
        let mappable = sparse_mmap::new_mappable_from_file_copy_on_write(&file).unwrap();
        let backing = RamBackingRequest::new(vec![MemoryRange::new(0..SIZE)])
            .existing_mappable(mappable.into())
            .file_mapping_mode(FileMappingMode::CopyOnWrite);
        let err = GuestMemoryBuilder::new()
            .x86_legacy_support(true)
            .add_backing(backing)
            .build(SIZE)
            .await
            .unwrap_err();
        assert!(matches!(err, MemoryBuildError::CopyOnWriteWithLegacy));
    }

    #[test]
    fn test_validate_hugepage_size() {
        let page_size = SparseMapping::page_size() as u64;
        assert!(validate_hugepage_size(page_size).is_ok());
        assert!(matches!(
            validate_hugepage_size(page_size / 2),
            Err(MemoryBuildError::InvalidHugepageSize(_))
        ));
        assert!(matches!(
            validate_hugepage_size(3 * 1024 * 1024),
            Err(MemoryBuildError::InvalidHugepageSize(_))
        ));
    }

    #[test]
    fn test_validate_hugepage_ram_alignment() {
        const HUGEPAGE_SIZE: u64 = 2 * 1024 * 1024;

        validate_hugepage_ram_alignment(
            4 * 1024 * 1024,
            &[
                MemoryRange::new(0..HUGEPAGE_SIZE),
                MemoryRange::new(2 * HUGEPAGE_SIZE..3 * HUGEPAGE_SIZE),
            ],
            HUGEPAGE_SIZE,
        )
        .unwrap();

        assert!(matches!(
            validate_hugepage_ram_alignment(3 * 1024 * 1024, &[], HUGEPAGE_SIZE),
            Err(MemoryBuildError::HugepageRamSizeUnaligned { .. })
        ));
        assert!(matches!(
            validate_hugepage_ram_alignment(
                HUGEPAGE_SIZE,
                &[MemoryRange::new(0..1024 * 1024)],
                HUGEPAGE_SIZE,
            ),
            Err(MemoryBuildError::HugepageRamRangeUnaligned { .. })
        ));
    }

    #[test]
    fn test_hugepage_ram_size_alignment_error_message() {
        let error =
            validate_hugepage_ram_alignment(257 * 1024 * 1024, &[], 2 * 1024 * 1024).unwrap_err();

        assert_eq!(
            error.to_string(),
            "RAM size 257 MB is not aligned to 2 MB hugepages; choose a memory size that is a multiple of the hugepage size"
        );
    }

    #[test]
    fn test_hugepage_ram_range_alignment_error_message() {
        let error = validate_hugepage_ram_alignment(
            2 * 1024 * 1024,
            &[MemoryRange::new(0..1024 * 1024)],
            2 * 1024 * 1024,
        )
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            "RAM range 0x0-0x100000 (1 MB) is not aligned to 2 MB hugepages; range start and size must both be multiples of the hugepage size"
        );
    }

    #[test]
    fn test_hugepage_allocation_error_message() {
        let error = MemoryBuildError::HugepageAllocationFailed {
            size: MemorySize(1024 * 1024 * 1024),
            hugepage_size: MemorySize(2 * 1024 * 1024),
            page_count: 512,
            error: io::Error::new(io::ErrorKind::OutOfMemory, "Cannot allocate memory"),
        };

        assert_eq!(
            error.to_string(),
            "failed to reserve 512 hugetlb pages of 2 MB each (1 GB total); increase the hugetlb pool or reduce guest memory size"
        );
        assert_eq!(
            error.source().unwrap().to_string(),
            "Cannot allocate memory"
        );
    }

    #[test]
    fn test_single_backing() {
        DefaultPool::run_with(async |_| {
            let page = SparseMapping::page_size() as u64;
            let r = MemoryRange::new(0..4 * page);
            let (_mgr, gm) = build_and_get_memory(&[&[r]]).await;

            let pattern = vec![0xAB; page as usize];
            gm.write_at(0, &pattern).unwrap();
            let mut buf = vec![0u8; page as usize];
            gm.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, pattern);

            // Second page should be zeroed.
            gm.read_at(page, &mut buf).unwrap();
            assert_eq!(buf, vec![0u8; page as usize]);
        });
    }

    #[test]
    fn test_two_backings() {
        DefaultPool::run_with(async |_| {
            let page = SparseMapping::page_size() as u64;
            let r0 = MemoryRange::new(0..2 * page);
            let r1 = MemoryRange::new(2 * page..4 * page);
            let (_mgr, gm) = build_and_get_memory(&[&[r0], &[r1]]).await;

            // Write distinct patterns into each backing's region.
            let pattern_a = vec![0xAA; page as usize];
            let pattern_b = vec![0xBB; page as usize];
            gm.write_at(0, &pattern_a).unwrap();
            gm.write_at(2 * page, &pattern_b).unwrap();

            let mut buf = vec![0u8; page as usize];
            gm.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, pattern_a, "backing 0 should have pattern_a");

            gm.read_at(2 * page, &mut buf).unwrap();
            assert_eq!(buf, pattern_b, "backing 1 should have pattern_b");

            // Unwritten pages within each backing should be zeroed.
            gm.read_at(page, &mut buf).unwrap();
            assert_eq!(buf, vec![0u8; page as usize]);
            gm.read_at(3 * page, &mut buf).unwrap();
            assert_eq!(buf, vec![0u8; page as usize]);
        });
    }

    #[test]
    fn test_two_backings_different_sizes() {
        DefaultPool::run_with(async |_| {
            let page = SparseMapping::page_size() as u64;
            let r0 = MemoryRange::new(0..page);
            let r1 = MemoryRange::new(page..4 * page);
            let (_mgr, gm) = build_and_get_memory(&[&[r0], &[r1]]).await;

            let pattern_a = vec![0x11; page as usize];
            let pattern_b = vec![0x22; page as usize];
            gm.write_at(0, &pattern_a).unwrap();
            gm.write_at(page, &pattern_b).unwrap();

            let mut buf = vec![0u8; page as usize];
            gm.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, pattern_a);
            gm.read_at(page, &mut buf).unwrap();
            assert_eq!(buf, pattern_b);

            // Last page of backing 1.
            let pattern_c = vec![0x33; page as usize];
            gm.write_at(3 * page, &pattern_c).unwrap();
            gm.read_at(3 * page, &mut buf).unwrap();
            assert_eq!(buf, pattern_c);

            // Middle page of backing 1 should be zeroed.
            gm.read_at(2 * page, &mut buf).unwrap();
            assert_eq!(buf, vec![0u8; page as usize]);
        });
    }

    #[test]
    fn test_two_backings_with_gap() {
        DefaultPool::run_with(async |_| {
            let page = SparseMapping::page_size() as u64;
            let r0 = MemoryRange::new(0..2 * page);
            let r1 = MemoryRange::new(4 * page..6 * page);

            let mgr = GuestMemoryBuilder::new()
                .add_backing(RamBackingRequest::new(vec![r0]))
                .add_backing(RamBackingRequest::new(vec![r1]))
                .build(r1.end())
                .await
                .unwrap();
            let gm = mgr.client().guest_memory().await.unwrap();

            let pattern_a = vec![0xCC; page as usize];
            let pattern_b = vec![0xDD; page as usize];
            gm.write_at(0, &pattern_a).unwrap();
            gm.write_at(4 * page, &pattern_b).unwrap();

            let mut buf = vec![0u8; page as usize];
            gm.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, pattern_a);
            gm.read_at(4 * page, &mut buf).unwrap();
            assert_eq!(buf, pattern_b);
        });
    }

    /// Builds a manager with a single THP-enabled shared RAM backing and
    /// returns a [`GuestMemory`] over the **primary** mapper. Soft large pages
    /// (the Windows deferred-protect scheme that maps guest RAM read-only until
    /// the first write) apply only to the primary mapper, so locking behavior
    /// must be exercised through it rather than through
    /// [`GuestMemoryClient::guest_memory`], which hands out a secondary mapper.
    async fn build_thp_primary_memory(size: u64) -> (GuestMemoryManager, GuestMemory) {
        let mgr = GuestMemoryBuilder::new()
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(0..size)]).transparent_hugepages(true),
            )
            .build(size)
            .await
            .unwrap();
        let primary = GuestMemory::new("test-primary", mgr.va_mapper.clone());
        (mgr, primary)
    }

    /// Locking guest RAM for write must make it writable through the returned
    /// raw pointer, even when the backing is only lazily made writable on the
    /// first write (Windows soft large pages map primary-mapper guest RAM
    /// read-only until then). The write here goes through the locked pointer
    /// directly, bypassing the fault-handling `write_*` path, so if the lock
    /// had only faulted the page in for read the store would access-violate.
    /// This is the regression guard for read-only-locking a page that is then
    /// written via zero-copy DMA.
    #[async_test]
    async fn test_lock_for_write_makes_page_writable() {
        use std::sync::atomic::Ordering;

        const SIZE: u64 = 2 * 1024 * 1024;
        let (_mgr, gm) = build_thp_primary_memory(SIZE).await;

        let locked = gm.lock_user_gpns(AccessType::Write, &[0]).unwrap();
        // Store directly through the locked pointer (not via `write_at`, which
        // would fault the page in on its own).
        locked.pages()[0][0].store(0xAB, Ordering::SeqCst);
        locked.pages()[0][1].store(0xCD, Ordering::SeqCst);
        drop(locked);

        // The stores must be visible through a normal read.
        assert_eq!(gm.read_plain::<u8>(0).unwrap(), 0xAB);
        assert_eq!(gm.read_plain::<u8>(1).unwrap(), 0xCD);
    }

    /// A read-only lock succeeds and reads back the freshly zeroed page without
    /// forcing the page writable.
    #[async_test]
    async fn test_lock_for_read_succeeds() {
        use std::sync::atomic::Ordering;

        const SIZE: u64 = 2 * 1024 * 1024;
        let (_mgr, gm) = build_thp_primary_memory(SIZE).await;

        let locked = gm.lock_user_gpns(AccessType::Read, &[0]).unwrap();
        assert_eq!(locked.pages()[0][0].load(Ordering::SeqCst), 0);
        drop(locked);
    }
}
