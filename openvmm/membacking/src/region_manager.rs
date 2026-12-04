// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implements the region manager, which tracks regions and their mappings, as
//! well as partitions to map the regions into.

// UNSAFETY: Calling unsafe DmaTarget::map_dma with validated VA pointers.
#![expect(unsafe_code)]

use crate::mapping_manager::Mappable;
use crate::mapping_manager::MappingBacking;
use crate::mapping_manager::MappingManagerClient;
use crate::mapping_manager::MappingParams;
use crate::mapping_manager::MemoryPolicy;
use crate::mapping_manager::VaMapper;
use crate::partition_mapper::PartitionMapper;
use anyhow::Context as _;
use futures::StreamExt;
use inspect::Inspect;
use inspect::InspectMut;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::rpc::FailableRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use std::cmp::Ordering;
use std::sync::Arc;
use thiserror::Error;
use vmcore::local_only::LocalOnly;

/// The type of memory backing a region or mapping.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Inspect, MeshPayload)]
pub enum MappingType {
    /// Guest RAM or similar shareable memory. IOMMU mapping failures are
    /// fatal. Exposed via `GuestMemorySharing` (vhost-user).
    Ram,
    /// Device memory (e.g., a PCI BAR). IOMMU mapping failures are
    /// non-fatal — they only affect peer-to-peer DMA to this region.
    /// Not exposed via `GuestMemorySharing`.
    Device,
}

/// Parameters for a DMA mapping request.
pub struct DmaMapRequest<'a> {
    /// The guest physical address range to map.
    pub range: MemoryRange,
    /// Host virtual address of the mapping.
    pub host_va: *const u8,
    /// The backing object (fd or handle) for the mapping, when one exists.
    /// `None` for anonymous/private RAM, which has no backing fd and is
    /// mapped purely by host VA.
    pub mappable: Option<&'a Mappable>,
    /// Offset within `mappable` where the mapping starts. Ignored (and always
    /// zero) when `mappable` is `None`, since private/anonymous RAM has no
    /// backing object to offset into.
    pub file_offset: u64,
    /// Whether the mapping should allow writes. When `false`, the IOMMU
    /// entry should be read-only.
    pub writable: bool,
    /// The type of memory being mapped.
    pub mapping_type: MappingType,
}

/// A consumer of IOMMU-granularity DMA mapping events.
///
/// Unlike [`PartitionMemoryMap`](virt::PartitionMemoryMap), which maps entire
/// regions by VA pointer for lazy SLAT resolution, this trait receives
/// individual sub-mapping events with the backing fd + offset, suitable for
/// explicit IOMMU programming (VFIO type1, iommufd, etc.).
///
/// DMA targets receive notifications for **all** active sub-mappings,
/// including device BAR memory ([`MappingType::Device`] regions). The
/// mapping type controls whether a region is exposed via
/// `GuestMemorySharing` (for vhost-user) and whether IOMMU mapping
/// failures are fatal; IOMMU consumers need the full GPA→backing map
/// to program identity mappings for all guest-visible memory.
///
/// Implementations must be `Send + Sync` because they are stored behind `Arc`
/// in the region manager task.
pub trait DmaTarget: Send + Sync {
    /// Program an IOMMU mapping.
    ///
    /// # Safety
    /// `request.host_va` always points to backed memory that must not be
    /// unmapped for the duration of the resulting IOMMU mapping. The caller
    /// (the crate-internal `DmaMapper`) guarantees this by holding an
    /// [`Arc<VaMapper>`] whose mappings are established eagerly by the mapping
    /// manager. The IOMMU mapping will be torn down (via `unmap_dma`) before
    /// the `VaMapper` releases the VA range.
    unsafe fn map_dma(&self, request: DmaMapRequest<'_>) -> anyhow::Result<()>;

    /// Remove IOMMU mappings within `range`.
    ///
    /// The region manager may call this with a range that covers multiple
    /// prior `map_dma` calls (e.g., unmapping an entire region at once even
    /// though individual sub-mappings were mapped separately). The range
    /// will always be aligned to mapping boundaries — it will not bisect
    /// any prior mapping. Gaps within the range (unmapped sub-ranges) are
    /// expected and must not cause errors.
    fn unmap_dma(&self, range: MemoryRange) -> anyhow::Result<()>;
}

/// Wraps a [`DmaTarget`] for use by the region manager.
///
/// Holds the [`VaMapper`] used to provide host VA pointers for IOMMU
/// programming. Mappings in the VaMapper are established eagerly by the
/// mapping manager.
struct DmaMapper {
    id: DmaMapperId,
    target: Arc<dyn DmaTarget>,
    va_mapper: Arc<VaMapper>,
    /// When `true`, every mapping presented to this target must have a backing
    /// fd. Backing-less mappings (private/anonymous RAM, exposed only by host
    /// VA) are rejected at registration and mapping-creation time, since such
    /// a target cannot consume a VA-only mapping.
    needs_fd: bool,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct DmaMapperId(u64);

/// A sub-mapping the region manager hands to a [`DmaMapper`]. The host VA is
/// deliberately absent: it is filled in by [`DmaMapper::map_dma`] from the
/// mapper's eager `VaMapper`.
struct SubMapping<'a> {
    range: MemoryRange,
    backing: &'a MappingBacking,
    writable: bool,
    mapping_type: MappingType,
}

impl DmaMapper {
    /// Map a sub-mapping into the IOMMU.
    fn map_dma(&self, mapping: SubMapping<'_>) -> anyhow::Result<()> {
        // The region manager always maintains an eager VaMapper, so a host VA
        // is always available and free to hand out (the backing is already
        // established).
        //
        // SAFETY: range.start() is within the VA reservation, and the eager
        // mapper has already established the backing.
        let host_va = unsafe {
            self.va_mapper
                .as_ptr()
                .add(mapping.range.start() as usize)
                .cast_const()
        };
        let request = DmaMapRequest {
            range: mapping.range,
            host_va,
            mappable: mapping.backing.mappable(),
            file_offset: mapping.backing.file_offset(),
            writable: mapping.writable,
            mapping_type: mapping.mapping_type,
        };
        // SAFETY: The VaMapper is eager and the mapping has been established.
        // The VaMapper is held alive by this DmaMapper (via Arc). The IOMMU
        // mapping will be torn down (via unmap_dma) before the VaMapper
        // releases the VA range.
        unsafe { self.target.map_dma(request) }
    }

    /// Unmap a range from the IOMMU.
    fn unmap_dma(&self, range: MemoryRange) {
        if let Err(e) = self.target.unmap_dma(range) {
            tracing::warn!(
                error = &*e as &dyn std::error::Error,
                %range,
                "DMA unmap failed"
            );
        }
    }
}

/// The region manager.
#[derive(Debug, Inspect)]
pub struct RegionManager {
    #[inspect(
        flatten,
        with = "|x| inspect::send(&x.req_send, RegionRequest::Inspect)"
    )]
    client: RegionManagerClient,
}

/// Provides access to the region manager.
#[derive(Debug, MeshPayload, Clone)]
pub struct RegionManagerClient {
    req_send: mesh::Sender<RegionRequest>,
}

struct Region {
    id: RegionId,
    map_params: Option<MapParams>,
    is_active: bool,
    params: RegionParams,
    mappings: Vec<RegionMapping>,
}

#[derive(Debug, MeshPayload)]
struct RegionParams {
    name: String,
    range: MemoryRange,
    priority: u8,
    /// The type of memory in this region.
    mapping_type: MappingType,
}

#[derive(Copy, Clone, Debug, MeshPayload, PartialEq, Eq, Inspect)]
pub struct MapParams {
    pub writable: bool,
    pub executable: bool,
    pub prefetch: bool,
}

impl Region {
    fn active_range(&self) -> Option<MemoryRange> {
        if self.is_active {
            Some(self.params.range)
        } else {
            None
        }
    }
}

/// The task object for the region manager.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub struct RegionId(u64);

#[derive(InspectMut)]
struct RegionManagerTask {
    #[inspect(with = "inspect_regions")]
    regions: Vec<Region>,
    #[inspect(skip)]
    next_region_id: u64,
    #[inspect(skip)]
    inner: RegionManagerTaskInner,
}

fn inspect_regions(regions: &Vec<Region>) -> impl '_ + Inspect {
    inspect::adhoc(move |req| {
        let mut resp = req.respond();
        for region in regions {
            resp.field(
                &format!("{}:{}", region.params.range, region.params.name),
                inspect::adhoc(|req| {
                    req.respond()
                        .field("map_params", region.map_params)
                        .field("is_active", region.is_active)
                        .field("priority", region.params.priority)
                        .field(
                            "mappings",
                            inspect::adhoc(|req| {
                                inspect_mappings(req, region.params.range.start(), &region.mappings)
                            }),
                        );
                }),
            );
        }
    })
}

fn inspect_mappings(req: inspect::Request<'_>, region_start: u64, mappings: &[RegionMapping]) {
    let mut resp = req.respond();
    for mapping in mappings {
        let range = MemoryRange::new(
            region_start + mapping.params.range_in_region.start()
                ..region_start + mapping.params.range_in_region.end(),
        )
        .to_string();

        resp.field(
            &range,
            inspect::adhoc(|req| {
                req.respond()
                    .field("writable", mapping.params.writable)
                    .field("backed_by_fd", mapping.params.backing.mappable().is_some())
                    .hex("file_offset", mapping.params.backing.file_offset());
            }),
        );
    }
}

struct RegionManagerTaskInner {
    partitions: Vec<PartitionMapper>,
    dma_mappers: Vec<DmaMapper>,
    next_dma_mapper_id: u64,
    mapping_manager: MappingManagerClient,
}

#[derive(MeshPayload)]
enum RegionRequest {
    AddRegion(Rpc<RegionParams, Result<RegionId, AddRegionError>>),
    RemoveRegion(Rpc<RegionId, ()>),
    MapRegion(FailableRpc<(RegionId, MapParams), ()>),
    UnmapRegion(Rpc<RegionId, ()>),
    AddMapping(FailableRpc<(RegionId, RegionMappingParams), ()>),
    RemoveMappings(Rpc<(RegionId, MemoryRange), ()>),
    AddPartition(
        LocalOnly<Rpc<PartitionMapper, Result<(), crate::partition_mapper::PartitionMapperError>>>,
    ),
    AddDmaMapper(LocalOnly<Rpc<(Arc<dyn DmaTarget>, bool), anyhow::Result<DmaMapperId>>>),
    RemoveDmaMapper(LocalOnly<DmaMapperId>),
    Inspect(inspect::Deferred),
}

struct RegionMapping {
    params: RegionMappingParams,
}

#[derive(MeshPayload)]
struct RegionMappingParams {
    range_in_region: MemoryRange,
    /// How the mapping is backed by host memory. File-backed RAM carries a
    /// [`Mappable`]; private/anonymous RAM uses [`MappingBacking::Private`],
    /// which has no backing fd (the mapping manager commits its anonymous
    /// pages directly and it is exposed to DMA targets only by host VA).
    backing: MappingBacking,
    writable: bool,
    policy: MemoryPolicy,
}

fn range_within(outer: MemoryRange, inner: MemoryRange) -> MemoryRange {
    assert!(inner.end() <= outer.len());
    MemoryRange::new(outer.start() + inner.start()..outer.start() + inner.end())
}

#[derive(Debug, Error, MeshPayload)]
pub enum AddRegionError {
    #[error("memory region {new} overlaps with existing region {existing}")]
    OverlapError { existing: String, new: String },
}

impl RegionManagerTask {
    fn new(mapping_manager: MappingManagerClient) -> Self {
        Self {
            regions: Vec::new(),
            next_region_id: 1,
            inner: RegionManagerTaskInner {
                mapping_manager,
                partitions: Vec::new(),
                dma_mappers: Vec::new(),
                next_dma_mapper_id: 0,
            },
        }
    }

    async fn run(&mut self, req_recv: &mut mesh::Receiver<RegionRequest>) {
        while let Some(req) = req_recv.next().await {
            match req {
                RegionRequest::AddMapping(rpc) => {
                    rpc.handle_failable(async |(id, params)| self.add_mapping(id, params).await)
                        .await
                }
                RegionRequest::RemoveMappings(rpc) => {
                    rpc.handle(async |(id, range)| self.remove_mappings(id, range).await)
                        .await
                }
                RegionRequest::AddPartition(LocalOnly(rpc)) => {
                    rpc.handle(async |partition| self.add_partition(partition).await)
                        .await
                }
                RegionRequest::AddDmaMapper(LocalOnly(rpc)) => {
                    let ((target, needs_fd), rpc) = rpc.split();
                    let result = self.add_dma_mapper(target, needs_fd).await;
                    rpc.complete(result);
                }
                RegionRequest::RemoveDmaMapper(LocalOnly(id)) => {
                    self.remove_dma_mapper(id);
                }
                RegionRequest::AddRegion(rpc) => rpc.handle_sync(|params| self.add_region(params)),
                RegionRequest::RemoveRegion(rpc) => {
                    rpc.handle(async |id| self.unmap_region(id, true).await)
                        .await
                }
                RegionRequest::MapRegion(rpc) => {
                    rpc.handle_failable(async |(id, params)| self.map_region(id, params).await)
                        .await
                }
                RegionRequest::UnmapRegion(rpc) => {
                    rpc.handle(async |id| self.unmap_region(id, false).await)
                        .await
                }
                RegionRequest::Inspect(deferred) => {
                    deferred.inspect(&mut *self);
                }
            }
        }
    }

    async fn add_partition(
        &mut self,
        partition: PartitionMapper,
    ) -> Result<(), crate::partition_mapper::PartitionMapperError> {
        // Include inactive regions: they may be scheduled beneath an overlay.
        for region in &self.regions {
            partition.validate_region(region.params.range, region.params.mapping_type)?;
        }

        // Map existing regions. On failure, all regions will be unmapped by the
        // region mapper's drop impl, so don't worry about that.
        for region in &self.regions {
            if region.is_active {
                partition
                    .map_region(
                        region.params.range,
                        region.map_params.unwrap(),
                        region.params.mapping_type,
                    )
                    .await?;
                for mapping in &region.mappings {
                    let mut params = region.map_params.unwrap();
                    params.writable &= mapping.params.writable;
                    partition
                        .map_backing(
                            range_within(region.params.range, mapping.params.range_in_region),
                            &mapping.params.backing,
                            params,
                        )
                        .await?;
                }
            }
        }
        self.inner.partitions.push(partition);
        Ok(())
    }

    async fn add_dma_mapper(
        &mut self,
        target: Arc<dyn DmaTarget>,
        needs_fd: bool,
    ) -> anyhow::Result<DmaMapperId> {
        // A host VA is always available and free to hand out, so always
        // maintain an eager VaMapper for this target.
        let va_mapper = self.inner.mapping_manager.new_mapper(true).await?;
        assert!(
            va_mapper.is_eager(),
            "DMA mapper requires an eager VaMapper"
        );

        // A target that requires a backing fd cannot consume backing-less
        // mappings (private/anonymous RAM, which is exposed only by host VA).
        // Reject registration if any such mapping already exists.
        if needs_fd {
            if let Some(region) = self.regions.iter().find(|r| {
                r.mappings
                    .iter()
                    .any(|m| m.params.backing.mappable().is_none())
            }) {
                anyhow::bail!(
                    "cannot register a DMA mapper that requires a backing fd: \
                     region {} contains a mapping with no backing fd (private RAM)",
                    region.params.range
                );
            }
        }

        let id = DmaMapperId(self.inner.next_dma_mapper_id);
        self.inner.next_dma_mapper_id += 1;

        let mapper = DmaMapper {
            id,
            target,
            va_mapper,
            needs_fd,
        };

        // Replay existing active sub-mappings so the new IOMMU consumer
        // gets the current state.
        for region in &self.regions {
            if region.is_active {
                for mapping in &region.mappings {
                    let range = range_within(region.params.range, mapping.params.range_in_region);
                    let writable = mapping.params.writable && region.map_params.unwrap().writable;
                    mapper.map_dma(SubMapping {
                        range,
                        backing: &mapping.params.backing,
                        writable,
                        mapping_type: region.params.mapping_type,
                    })?;
                }
            }
        }

        self.inner.dma_mappers.push(mapper);
        Ok(id)
    }

    fn remove_dma_mapper(&mut self, id: DmaMapperId) {
        if let Some(pos) = self.inner.dma_mappers.iter().position(|m| m.id == id) {
            let mapper = &self.inner.dma_mappers[pos];
            // Unmap all active sub-mappings from this mapper before removing it.
            for region in &self.regions {
                if region.is_active {
                    for mapping in &region.mappings {
                        let range =
                            range_within(region.params.range, mapping.params.range_in_region);
                        mapper.unmap_dma(range);
                    }
                }
            }
            self.inner.dma_mappers.swap_remove(pos);
        }
    }

    fn region_index(&self, id: RegionId) -> usize {
        self.regions.iter().position(|r| r.id == id).unwrap()
    }

    fn add_region(&mut self, params: RegionParams) -> Result<RegionId, AddRegionError> {
        // Ensure that this fully overlaps everything at lower priority, and
        // everything at higher priority fully overlaps this.
        let range = params.range;
        for other_region in &self.regions {
            let other_range = other_region.params.range;
            if !range.overlaps(&other_range) {
                continue;
            };
            let ok = match params.priority.cmp(&other_region.params.priority) {
                Ordering::Less => other_range.contains(&range),
                Ordering::Equal => other_range == range,
                Ordering::Greater => range.contains(&other_range),
            };
            if !ok {
                return Err(AddRegionError::OverlapError {
                    existing: other_region.params.name.clone(),
                    new: params.name,
                });
            }
        }

        tracing::debug!(
            range = %params.range,
            name = params.name,
            priority = params.priority,
            "new region"
        );

        let id = RegionId(self.next_region_id);
        self.next_region_id += 1;
        self.regions.push(Region {
            id,
            map_params: None,
            is_active: false,
            params,
            mappings: Vec::new(),
        });
        Ok(id)
    }

    /// Enables the highest priority region in `range`. Panics if any regions in
    /// `range` are already enabled.
    async fn enable_best_region(&mut self, mut range: MemoryRange) -> anyhow::Result<()> {
        while !range.is_empty() {
            // Pick the highest priority region with the lowest startest address
            // in the range. Since lower priority ranges must be fully contained
            // in higher priority ones, we can make the chosen region without
            // overlapping with a higher priority region.
            if let Some(region) = self
                .regions
                .iter_mut()
                .filter_map(|region| {
                    region.map_params?;
                    if !range.contains(&region.params.range) {
                        assert!(
                            !range.overlaps(&region.params.range),
                            "no overlap invariant violated"
                        );
                        return None;
                    }
                    assert!(!region.is_active);
                    Some(region)
                })
                .min_by_key(|region| {
                    (
                        region.params.range.start(),
                        u8::MAX - region.params.priority,
                    )
                })
            {
                self.inner.enable_region(region).await?;
                range = MemoryRange::new(region.params.range.end()..range.end());
            } else {
                range = MemoryRange::EMPTY;
            }
        }
        Ok(())
    }

    async fn map_region(&mut self, id: RegionId, map_params: MapParams) -> anyhow::Result<()> {
        let index = self.region_index(id);
        let region = &mut self.regions[index];
        let range = region.params.range;
        let priority = region.params.priority;
        self.inner
            .validate_region(range, region.params.mapping_type)?;
        if region.map_params == Some(map_params) && region.is_active {
            return Ok(());
        }

        tracing::debug!(
            name = region.params.name,
            range = %region.params.range,
            writable = map_params.writable,
            "mapping region"
        );

        // Disable any overlapping active regions if they are lower priority. If
        // they are higher priority, stop now since the active mappings won't change.
        let mut enable = true;
        for (other_index, other_region) in self.regions.iter_mut().enumerate() {
            if !other_region.is_active || !other_region.params.range.overlaps(&range) {
                continue;
            }
            if other_region.params.priority > priority
                || (other_region.params.priority == priority && other_index < index)
            {
                enable = false;
            } else {
                assert!(enable);
                // Overlay disable: a higher/equal-priority region is taking
                // over this range, so the disabled region may be re-enabled
                // later. This is transient.
                self.inner.disable_region(other_region, true).await;
            }
        }

        self.regions[index].map_params = Some(map_params);
        if enable {
            self.enable_best_region(range).await?;
        }
        Ok(())
    }

    async fn unmap_region(&mut self, id: RegionId, remove: bool) {
        let index = self.region_index(id);
        let region = &mut self.regions[index];
        tracing::debug!(
            name = region.params.name,
            range = %region.params.range,
            remove,
            "unmapping region"
        );

        let active_range = region.is_active.then_some(region.params.range);
        if active_range.is_some() {
            // A removal is a permanent teardown; keeping the region registered
            // (remove == false) is transient, since a re-map can re-enable it.
            self.inner.disable_region(region, !remove).await;
        }

        if remove {
            self.regions.remove(index);
        } else {
            region.map_params = None;
        }
        if let Some(range) = active_range {
            self.enable_best_region(range).await.expect(
                "failed to re-enable region after unmap; \
                 this should not fail because the region was previously active",
            );
        }
    }

    async fn add_mapping(
        &mut self,
        id: RegionId,
        params: RegionMappingParams,
    ) -> anyhow::Result<()> {
        // A backing-less mapping (private/anonymous RAM) is exposed to DMA
        // targets only by host VA. A target registered with `needs_fd` cannot
        // consume it, so reject the mapping up front rather than silently
        // skipping that target.
        if params.backing.mappable().is_none() && self.inner.dma_mappers.iter().any(|m| m.needs_fd)
        {
            anyhow::bail!(
                "cannot add a mapping with no backing fd: a registered DMA mapper requires one"
            );
        }

        let index = self.region_index(id);
        let region = &mut self.regions[index];

        // TODO: split and remove existing mappings, atomically. This is
        // technically required by virtiofs DAX support.
        assert!(
            !region
                .mappings
                .iter()
                .any(|m| m.params.range_in_region.overlaps(&params.range_in_region))
        );

        if let Some(region_range) = region.active_range() {
            let range = range_within(region_range, params.range_in_region);
            let writable = params.writable && region.map_params.unwrap().writable;
            // Register the mapping with the mapping manager. File-backed RAM is
            // mmap'd; private/anonymous RAM has its anonymous pages committed
            // directly. Either way the eager VaMapper ends up with backed pages
            // that drive the DMA targets below by host VA.
            self.inner
                .mapping_manager
                .add_mapping(MappingParams {
                    range,
                    backing: params.backing.clone(),
                    writable,
                    mapping_type: region.params.mapping_type,
                    policy: params.policy,
                })
                .await?;

            for (dma_idx, dma_mapper) in self.inner.dma_mappers.iter().enumerate() {
                if let Err(e) = dma_mapper.map_dma(SubMapping {
                    range,
                    backing: &params.backing,
                    writable,
                    mapping_type: region.params.mapping_type,
                }) {
                    // Roll back: unmap from DMA mappers that already
                    // succeeded, then remove the VA mapping.
                    for dm in &self.inner.dma_mappers[..dma_idx] {
                        dm.unmap_dma(range);
                    }
                    self.inner.mapping_manager.remove_mappings(range).await;
                    return Err(e);
                }
            }

            let mut map_params = region.map_params.unwrap();
            map_params.writable = writable;
            for (index, partition) in self.inner.partitions.iter().enumerate() {
                if let Err(err) = partition
                    .map_backing(range, &params.backing, map_params)
                    .await
                {
                    for partition in &mut self.inner.partitions[..index] {
                        partition.unmap_backing(range);
                    }
                    for mapper in &self.inner.dma_mappers {
                        mapper.unmap_dma(range);
                    }
                    self.inner.mapping_manager.remove_mappings(range).await;
                    return Err(err.into());
                }
            }
        }

        region.mappings.push(RegionMapping { params });
        Ok(())
    }

    async fn remove_mappings(&mut self, id: RegionId, range_in_region: MemoryRange) {
        let index = self.region_index(id);
        let region = &mut self.regions[index];
        let active_range = region.active_range();

        let removed_ranges: Vec<MemoryRange> = region
            .mappings
            .extract_if(.., |mapping| {
                if range_in_region.contains(&mapping.params.range_in_region) {
                    return true;
                }
                assert!(
                    !range_in_region.overlaps(&mapping.params.range_in_region),
                    "no partial unmappings allowed"
                );
                false
            })
            .map(|mapping| mapping.params.range_in_region)
            .collect();
        if let Some(region_range) = active_range {
            // Unmap DMA mappers first — IOMMU entries must be removed before
            // the VA mappings are torn down (same ordering as disable_region).
            for &removed in &removed_ranges {
                let removed = range_within(region_range, removed);
                for partition in &mut self.inner.partitions {
                    partition.unmap_backing(removed);
                }
                for dma_mapper in &self.inner.dma_mappers {
                    dma_mapper.unmap_dma(removed);
                }
            }

            self.inner
                .mapping_manager
                .remove_mappings(range_within(region_range, range_in_region))
                .await;

            // VA-only partitions observe backing removal through kernel
            // invalidations; backing-aware partitions were unmapped above.
        }
    }
}

impl RegionManagerTaskInner {
    fn validate_region(&self, range: MemoryRange, mapping_type: MappingType) -> anyhow::Result<()> {
        for partition in &self.partitions {
            partition.validate_region(range, mapping_type)?;
        }
        Ok(())
    }

    async fn enable_region(&mut self, region: &mut Region) -> anyhow::Result<()> {
        assert!(!region.is_active);
        self.validate_region(region.params.range, region.params.mapping_type)?;
        let map_params = region.map_params.unwrap();

        tracing::debug!(
            name = region.params.name,
            range = %region.params.range,
            writable = map_params.writable,
            "enabling region"
        );

        // Add the mappings for the region. On failure, roll back any
        // sub-mappings that were successfully added.
        for (mapped_count, mapping) in region.mappings.iter().enumerate() {
            // Register the mapping with the mapping manager. File-backed RAM is
            // mmap'd; private/anonymous RAM has its anonymous pages committed
            // directly. Either way the eager VaMapper ends up with backed pages
            // that drive the DMA targets below by host VA.
            if let Err(e) = self
                .mapping_manager
                .add_mapping(MappingParams {
                    range: range_within(region.params.range, mapping.params.range_in_region),
                    backing: mapping.params.backing.clone(),
                    writable: mapping.params.writable && map_params.writable,
                    mapping_type: region.params.mapping_type,
                    policy: mapping.params.policy,
                })
                .await
            {
                // Roll back: remove sub-mappings that were already added.
                for prev in &region.mappings[..mapped_count] {
                    let range = range_within(region.params.range, prev.params.range_in_region);
                    for dma_mapper in &self.dma_mappers {
                        dma_mapper.unmap_dma(range);
                    }
                }
                self.mapping_manager
                    .remove_mappings(region.params.range)
                    .await;
                return Err(e).context(format!(
                    "failed to map {} during region enable",
                    range_within(region.params.range, mapping.params.range_in_region),
                ));
            }

            // Map into DMA mappers.
            let range = range_within(region.params.range, mapping.params.range_in_region);
            let writable = mapping.params.writable && map_params.writable;
            for (dma_idx, dma_mapper) in self.dma_mappers.iter().enumerate() {
                if let Err(e) = dma_mapper.map_dma(SubMapping {
                    range,
                    backing: &mapping.params.backing,
                    writable,
                    mapping_type: region.params.mapping_type,
                }) {
                    // Roll back the current sub-mapping from DMA mappers
                    // that already succeeded (before the failing one).
                    for dm in &self.dma_mappers[..dma_idx] {
                        dm.unmap_dma(range);
                    }
                    // Roll back all previous sub-mappings from all DMA
                    // mappers.
                    for prev in &region.mappings[..mapped_count] {
                        let prev_range =
                            range_within(region.params.range, prev.params.range_in_region);
                        for dm in &self.dma_mappers {
                            dm.unmap_dma(prev_range);
                        }
                    }
                    self.mapping_manager
                        .remove_mappings(region.params.range)
                        .await;
                    return Err(e).context(format!(
                        "DMA mapper failed to map {range} during region enable"
                    ));
                }
            }
        }

        // Map the region into the partitions.
        // TODO: Restore region selection after unwinding failed mappings, or
        // stop the VM if recovery cannot restore safe state.
        let result = async {
            for partition in &self.partitions {
                partition
                    .map_region(region.params.range, map_params, region.params.mapping_type)
                    .await?;
                for mapping in &region.mappings {
                    let mut params = map_params;
                    params.writable &= mapping.params.writable;
                    partition
                        .map_backing(
                            range_within(region.params.range, mapping.params.range_in_region),
                            &mapping.params.backing,
                            params,
                        )
                        .await?;
                }
            }
            Ok::<_, crate::partition_mapper::PartitionMapperError>(())
        }
        .await;
        if let Err(err) = result {
            for partition in &mut self.partitions {
                partition.unmap_region(region.params.range);
            }
            for mapper in &self.dma_mappers {
                mapper.unmap_dma(region.params.range);
            }
            self.mapping_manager
                .remove_mappings(region.params.range)
                .await;
            return Err(err.into());
        }

        region.is_active = true;
        Ok(())
    }

    /// Disables an active region, tearing down its mappings.
    ///
    /// `transient` indicates the region may later be re-enabled (an overlay
    /// disable, or an unmap that keeps the region registered) rather than being
    /// permanently removed. Private/anonymous RAM is backed solely by the VA
    /// mapping itself, so tearing it down decommits and zeroes its pages — a
    /// transient disable of such a region would silently lose guest memory.
    /// That path is not reachable today (nothing transiently disables a RAM
    /// region, which is the highest priority), so guard it with an assert to
    /// turn a future regression into an immediate, located panic rather than
    /// silent corruption.
    async fn disable_region(&mut self, region: &mut Region, transient: bool) {
        assert!(region.is_active);
        assert!(
            !transient
                || region
                    .mappings
                    .iter()
                    .all(|m| m.params.backing.mappable().is_some()),
            "transiently disabling region {} would decommit private RAM and lose its contents",
            region.params.range,
        );

        tracing::debug!(
            name = region.params.name,
            range = %region.params.range,
            "disabling region"
        );

        // Unmap DMA mappers first — IOMMU entries must be removed before
        // the VA mappings are torn down (type1's pin_user_pages pins are
        // released by unmap_dma, and the underlying pages must still be
        // valid at that point).
        let region_range = region.params.range;
        for dma_mapper in &mut self.dma_mappers {
            dma_mapper.unmap_dma(region_range);
        }

        for partition in &mut self.partitions {
            partition.unmap_region(region_range);
        }
        self.mapping_manager.remove_mappings(region_range).await;
        region.is_active = false;
    }
}

impl RegionManager {
    /// Returns a new region manager that sends mappings to `mapping_manager`.
    pub fn new(spawn: impl Spawn, mapping_manager: MappingManagerClient) -> Self {
        let (req_send, mut req_recv) = mesh::mpsc_channel();
        spawn
            .spawn("region_manager", {
                let mut task = RegionManagerTask::new(mapping_manager);
                async move {
                    task.run(&mut req_recv).await;
                }
            })
            .detach();
        Self {
            client: RegionManagerClient { req_send },
        }
    }

    /// Gets access to the region manager.
    pub fn client(&self) -> &RegionManagerClient {
        &self.client
    }
}

impl RegionManagerClient {
    /// Adds a partition mapper.
    ///
    /// This may only be called in the same process as the region manager.
    pub async fn add_partition(
        &self,
        partition: PartitionMapper,
    ) -> Result<(), crate::partition_mapper::PartitionMapperError> {
        self.req_send
            .call(|x| RegionRequest::AddPartition(LocalOnly(x)), partition)
            .await
            .unwrap()
    }

    /// Creates a new, empty, unmapped region.
    ///
    /// Returns a handle that will remove the region on drop.
    pub async fn new_region(
        &self,
        name: String,
        range: MemoryRange,
        priority: u8,
        mapping_type: MappingType,
    ) -> Result<RegionHandle, AddRegionError> {
        let params = RegionParams {
            name,
            range,
            priority,
            mapping_type,
        };

        let id = self
            .req_send
            .call(RegionRequest::AddRegion, params)
            .await
            .unwrap()?;

        Ok(RegionHandle {
            id: Some(id),
            req_send: self.req_send.clone(),
        })
    }
}

/// Client for registering DMA mappers with the region manager.
///
/// This is the public-facing handle for IOMMU consumers (VFIO, iommufd)
/// to register themselves. It exposes only `add_dma_mapper`, hiding the
/// rest of the region manager API.
#[derive(Clone)]
pub struct DmaMapperClient {
    req_send: mesh::Sender<RegionRequest>,
}

impl DmaMapperClient {
    pub(crate) fn new(region_manager: &RegionManagerClient) -> Self {
        Self {
            req_send: region_manager.req_send.clone(),
        }
    }

    /// Register a DMA target to receive sub-mapping events.
    ///
    /// This may only be called in the same process as the region manager.
    ///
    /// A host VA is always provided to [`DmaTarget::map_dma`] (the region
    /// manager always maintains an eager `VaMapper` — handing out a VA is
    /// free), so targets that program the IOMMU by VA (VFIO type1, iommufd)
    /// need no special opt-in.
    ///
    /// If `needs_fd` is `true`, the target additionally requires every mapping
    /// to carry a backing fd. Such a target is incompatible with backing-less
    /// mappings (private/anonymous RAM, exposed only by host VA): registration
    /// fails if any such mapping already exists, and subsequent attempts to
    /// create one fail. Use this for backends that must map from an fd (e.g., a
    /// virtio-user frontend driven via the DMA mapper rather than the shared
    /// guest-memory infrastructure).
    ///
    /// The replay loop maps all existing active sub-mappings into the new
    /// consumer. On failure, already-mapped entries are **not** rolled back;
    /// the caller must clean up by dropping the [`DmaTarget`] (e.g., closing
    /// the VFIO container fd).
    ///
    /// Returns a [`DmaMapperHandle`] that removes the mapper when dropped.
    pub async fn add_dma_mapper(
        &self,
        target: Arc<dyn DmaTarget>,
        needs_fd: bool,
    ) -> anyhow::Result<DmaMapperHandle> {
        let id = self
            .req_send
            .call(
                |x| RegionRequest::AddDmaMapper(LocalOnly(x)),
                (target, needs_fd),
            )
            .await
            .unwrap()?;
        Ok(DmaMapperHandle {
            id: Some(id),
            req_send: self.req_send.clone(),
        })
    }
}

/// Handle to a registered DMA mapper.
///
/// Removes the mapper from the region manager on drop, unmapping all
/// active IOMMU entries.
pub struct DmaMapperHandle {
    id: Option<DmaMapperId>,
    req_send: mesh::Sender<RegionRequest>,
}

impl Drop for DmaMapperHandle {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.req_send
                .send(RegionRequest::RemoveDmaMapper(LocalOnly(id)));
        }
    }
}

/// A handle to a region.
///
/// Removes the region on drop.
#[derive(Debug)]
#[must_use]
pub struct RegionHandle {
    id: Option<RegionId>,
    req_send: mesh::Sender<RegionRequest>,
}

impl RegionHandle {
    /// Maps this region to a guest address.
    pub async fn map(&self, params: MapParams) -> Result<(), RemoteError> {
        self.req_send
            .call(RegionRequest::MapRegion, (self.id.unwrap(), params))
            .await
            .map_err(RemoteError::new)?
    }

    /// Unmaps this region.
    pub async fn unmap(&self) {
        let _ = self
            .req_send
            .call(RegionRequest::UnmapRegion, self.id.unwrap())
            .await;
    }

    /// Adds a mapping to the region.
    ///
    /// `backing` describes how the mapping is backed by host memory:
    /// [`MappingBacking::File`] for file/shared-memory-backed RAM (mmap'd by
    /// the mapping manager) or [`MappingBacking::Private`] for anonymous RAM
    /// (whose pages the mapping manager commits directly). In both cases the
    /// mapping manager establishes the backing on the eager `VaMapper`; private
    /// mappings additionally drive DMA targets only by host VA, since they have
    /// no backing fd.
    ///
    /// TODO: allow this to split+overwrite existing mappings.
    pub async fn add_mapping(
        &self,
        range_in_region: MemoryRange,
        backing: MappingBacking,
        writable: bool,
        policy: MemoryPolicy,
    ) -> Result<(), RemoteError> {
        self.req_send
            .call(
                RegionRequest::AddMapping,
                (
                    self.id.unwrap(),
                    RegionMappingParams {
                        range_in_region,
                        backing,
                        writable,
                        policy,
                    },
                ),
            )
            .await
            .map_err(RemoteError::new)?
    }

    /// Removes the mappings in `range` within this region.
    ///
    /// TODO: allow this to split mappings.
    pub async fn remove_mappings(&self, range: MemoryRange) {
        let _ = self
            .req_send
            .call(RegionRequest::RemoveMappings, (self.id.unwrap(), range))
            .await;
    }

    /// Tears the region down, waiting for all mappings to be unreferenced.
    pub async fn teardown(mut self) {
        let _ = self
            .req_send
            .call(RegionRequest::RemoveRegion, self.id.take().unwrap())
            .await;
    }
}

impl Drop for RegionHandle {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let _recv = self.req_send.call(RegionRequest::RemoveRegion, id);
            // Don't wait for the response.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MapParams;
    use super::RegionManagerTask;
    use crate::mapping_manager::Mappable;
    use crate::mapping_manager::MappingBacking;
    use crate::mapping_manager::MappingManager;
    use crate::mapping_manager::MemoryPolicy;
    use crate::partition_mapper::PartitionMapper;
    use crate::partition_mapper::PartitionMapperError;
    use crate::partition_mapper::PartitionMapperOptions;
    use crate::region_manager::AddRegionError;
    use crate::region_manager::DmaMapRequest;
    use crate::region_manager::DmaTarget;
    use crate::region_manager::MappingType;
    use crate::region_manager::RegionId;
    use crate::region_manager::RegionMappingParams;
    use crate::region_manager::RegionParams;
    use memory_range::MemoryRange;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use parking_lot::Mutex;
    use std::ops::Range;
    use std::sync::Arc;
    use test_with_tracing::test;
    use virt::PartitionMemoryMap;

    #[derive(Debug, PartialEq, Eq)]
    enum PartitionEvent {
        Map(MemoryRange),
        Pin(MemoryRange),
        Unmap(MemoryRange),
    }

    struct RecordingPartition {
        events: Mutex<Vec<PartitionEvent>>,
    }

    impl PartitionMemoryMap for RecordingPartition {
        unsafe fn map_range(
            &self,
            _data: *mut u8,
            size: usize,
            addr: u64,
            _writable: bool,
            _exec: bool,
        ) -> anyhow::Result<()> {
            self.events
                .lock()
                .push(PartitionEvent::Map(MemoryRange::new(
                    addr..addr + size as u64,
                )));
            Ok(())
        }

        fn pin_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
            self.events
                .lock()
                .push(PartitionEvent::Pin(MemoryRange::new(addr..addr + size)));
            Ok(())
        }

        fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
            self.events
                .lock()
                .push(PartitionEvent::Unmap(MemoryRange::new(addr..addr + size)));
            Ok(())
        }

        #[cfg(windows)]
        unsafe fn map_remote_range(
            &self,
            _process: std::os::windows::io::BorrowedHandle<'_>,
            _data: *mut u8,
            _size: usize,
            _addr: u64,
            _writable: bool,
            _exec: bool,
        ) -> anyhow::Result<()> {
            unreachable!()
        }
    }

    #[async_test]
    async fn device_rejection_preserves_ram_overlay_and_dma(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let range = MemoryRange::new(0x1000..0x2000);
        let params = MapParams {
            writable: true,
            executable: true,
            prefetch: false,
        };
        let ram = t
            .task
            .add_region(RegionParams {
                name: "ram".into(),
                range,
                priority: 0,
                mapping_type: MappingType::Ram,
            })
            .unwrap();
        t.add_private_mapping(ram, 0..0x1000).await;
        t.task.map_region(ram, params).await.unwrap();
        let dma = Arc::new(RecordingDmaTarget::default());
        t.task.add_dma_mapper(dma.clone(), false).await.unwrap();
        dma.take_events();
        let backend = Arc::new(RecordingPartition {
            events: Mutex::new(Vec::new()),
        });
        let partition: Arc<dyn PartitionMemoryMap> = backend.clone();
        let mapper = t.task.inner.mapping_manager.new_mapper(true).await.unwrap();
        let offset = 0x1_0000_0000;
        t.task
            .add_partition(PartitionMapper::new(
                &partition,
                mapper,
                offset,
                PartitionMapperOptions {
                    pin_mappings: true,
                    supports_device_memory: false,
                },
            ))
            .await
            .unwrap();
        backend.events.lock().clear();
        let device = t
            .task
            .add_region(RegionParams {
                name: "device-overlay".into(),
                range,
                priority: 1,
                mapping_type: MappingType::Device,
            })
            .unwrap();
        let error = t.task.map_region(device, params).await.unwrap_err();
        assert!(format!("{error:#}").contains("does not support device memory"));
        assert!(backend.events.lock().is_empty());
        assert!(dma.take_events().is_empty());
        assert!(t.task.regions[t.task.region_index(ram)].is_active);
        let device_region = &t.task.regions[t.task.region_index(device)];
        assert!(!device_region.is_active);
        assert_eq!(device_region.map_params, None);
        t.task.unmap_region(device, true).await;
        assert!(t.task.regions[t.task.region_index(ram)].is_active);
        assert!(dma.take_events().is_empty());
    }

    #[async_test]
    async fn partition_preflight_rejects_inactive_device_regions_before_ram_map(spawn: impl Spawn) {
        for scheduled in [false, true] {
            let mut t = DmaTestTask::new(&spawn);
            let range = MemoryRange::new(0x1000..0x2000);
            let params = MapParams {
                writable: true,
                executable: true,
                prefetch: false,
            };
            let ram = t
                .task
                .add_region(RegionParams {
                    name: "ram".into(),
                    range,
                    priority: 1,
                    mapping_type: MappingType::Ram,
                })
                .unwrap();
            t.task.map_region(ram, params).await.unwrap();
            let device = t
                .task
                .add_region(RegionParams {
                    name: "inactive-device".into(),
                    range,
                    priority: 0,
                    mapping_type: MappingType::Device,
                })
                .unwrap();
            if scheduled {
                t.task.map_region(device, params).await.unwrap();
            }
            assert!(!t.task.regions[t.task.region_index(device)].is_active);
            let backend = Arc::new(RecordingPartition {
                events: Mutex::new(Vec::new()),
            });
            let partition: Arc<dyn PartitionMemoryMap> = backend.clone();
            let mapper = t.task.inner.mapping_manager.new_mapper(true).await.unwrap();
            let error = t
                .task
                .add_partition(PartitionMapper::new(
                    &partition,
                    mapper,
                    0,
                    PartitionMapperOptions {
                        pin_mappings: true,
                        supports_device_memory: false,
                    },
                ))
                .await
                .unwrap_err();
            assert!(matches!(error, PartitionMapperError::DeviceMemory(_)));
            assert!(
                !backend
                    .events
                    .lock()
                    .iter()
                    .any(|event| matches!(event, PartitionEvent::Map(_) | PartitionEvent::Pin(_)))
            );
            assert!(t.task.inner.partitions.is_empty());
            assert!(t.task.regions[t.task.region_index(ram)].is_active);
        }
    }

    #[async_test]
    async fn accepted_device_overlay_reenables_ram(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let range = MemoryRange::new(0x1000..0x2000);
        let params = MapParams {
            writable: true,
            executable: true,
            prefetch: false,
        };
        let ram = t
            .task
            .add_region(RegionParams {
                name: "ram".into(),
                range,
                priority: 0,
                mapping_type: MappingType::Ram,
            })
            .unwrap();
        t.add_mapping(ram, 0..0x1000).await;
        t.task.map_region(ram, params).await.unwrap();
        let backend = Arc::new(RecordingPartition {
            events: Mutex::new(Vec::new()),
        });
        let partition: Arc<dyn PartitionMemoryMap> = backend.clone();
        let mapper = t.task.inner.mapping_manager.new_mapper(true).await.unwrap();
        t.task
            .add_partition(PartitionMapper::new(
                &partition,
                mapper,
                0,
                PartitionMapperOptions {
                    pin_mappings: true,
                    supports_device_memory: true,
                },
            ))
            .await
            .unwrap();
        let device = t
            .task
            .add_region(RegionParams {
                name: "device-overlay".into(),
                range,
                priority: 1,
                mapping_type: MappingType::Device,
            })
            .unwrap();
        t.add_mapping(device, 0..0x1000).await;
        t.task.map_region(device, params).await.unwrap();
        assert!(t.task.regions[t.task.region_index(device)].is_active);
        assert!(!t.task.regions[t.task.region_index(ram)].is_active);
        backend.events.lock().clear();
        t.task.unmap_region(device, true).await;
        assert!(t.task.regions[t.task.region_index(ram)].is_active);
        assert!(backend.events.lock().contains(&PartitionEvent::Map(range)));
        assert!(backend.events.lock().contains(&PartitionEvent::Pin(range)));
    }

    /// Records map/unmap calls for test assertions.
    #[derive(Default)]
    struct RecordingDmaTarget {
        events: Mutex<Vec<DmaEvent>>,
        /// Ranges for which `map_dma` was called with no backing fd
        /// (`mappable: None`), i.e., the anonymous/private-RAM VA path.
        backingless_maps: Mutex<Vec<MemoryRange>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum DmaEvent {
        Map(MemoryRange),
        Unmap(MemoryRange),
    }

    impl DmaTarget for RecordingDmaTarget {
        unsafe fn map_dma(&self, request: DmaMapRequest<'_>) -> anyhow::Result<()> {
            if request.mappable.is_none() {
                self.backingless_maps.lock().push(request.range);
            }
            self.events.lock().push(DmaEvent::Map(request.range));
            Ok(())
        }

        fn unmap_dma(&self, range: MemoryRange) -> anyhow::Result<()> {
            self.events.lock().push(DmaEvent::Unmap(range));
            Ok(())
        }
    }

    impl RecordingDmaTarget {
        fn take_events(&self) -> Vec<DmaEvent> {
            std::mem::take(&mut self.events.lock())
        }

        fn take_backingless_maps(&self) -> Vec<MemoryRange> {
            std::mem::take(&mut self.backingless_maps.lock())
        }
    }

    /// Create a dummy Mappable for tests (cross-platform).
    fn test_mappable() -> Mappable {
        sparse_mmap::alloc_shared_memory(0x10000, "test-dma")
            .unwrap()
            .into()
    }

    #[async_test]
    async fn test_region_overlap(spawn: impl Spawn) {
        struct TestTask(RegionManagerTask);
        impl TestTask {
            async fn add(
                &mut self,
                priority: u8,
                range: Range<u64>,
            ) -> Result<RegionId, AddRegionError> {
                let id = self.0.add_region(RegionParams {
                    priority,
                    name: priority.to_string(),
                    range: MemoryRange::new(range),
                    mapping_type: MappingType::Device,
                })?;
                self.0
                    .map_region(
                        id,
                        MapParams {
                            executable: true,
                            writable: true,
                            prefetch: false,
                        },
                    )
                    .await
                    .unwrap();
                Ok(id)
            }

            async fn remove(&mut self, id: RegionId) {
                self.0.unmap_region(id, true).await;
            }
        }

        let mm = MappingManager::new_without_primary(spawn, 0x200000, None);
        let mut task = TestTask(RegionManagerTask::new(mm.client().clone()));

        let high = task.add(1, 0x1000..0x3000).await.unwrap();

        task.add(0, 0x2000..0x4000).await.unwrap_err();

        let low = task.add(0, 0x1000..0x3000).await.unwrap();

        task.remove(high).await;

        task.add(1, 0x2000..0x4000).await.unwrap_err();
        task.add(1, 0x2000..0x3000).await.unwrap_err();

        let _high = task.add(1, 0..0x10000).await.unwrap();

        task.remove(low).await;

        task.add(0, 0..0x20000).await.unwrap_err();

        let _low = task.add(0, 0x1000..0x8000).await.unwrap();
    }

    /// Helper that wraps RegionManagerTask for DMA tests.
    struct DmaTestTask {
        task: RegionManagerTask,
        mappable: Mappable,
    }

    impl DmaTestTask {
        fn new(spawn: impl Spawn) -> Self {
            let mm = MappingManager::new_without_primary(spawn, 0x200000, None);
            Self {
                task: RegionManagerTask::new(mm.client().clone()),
                mappable: test_mappable(),
            }
        }

        async fn add_region(&mut self, range: Range<u64>) -> RegionId {
            let id = self
                .task
                .add_region(RegionParams {
                    priority: 0,
                    name: format!("{range:x?}"),
                    range: MemoryRange::new(range),
                    mapping_type: MappingType::Device,
                })
                .unwrap();
            self.task
                .map_region(
                    id,
                    MapParams {
                        executable: true,
                        writable: true,
                        prefetch: false,
                    },
                )
                .await
                .unwrap();
            id
        }

        async fn add_mapping(&mut self, id: RegionId, range_in_region: Range<u64>) {
            self.task
                .add_mapping(
                    id,
                    RegionMappingParams {
                        range_in_region: MemoryRange::new(range_in_region),
                        backing: MappingBacking::File {
                            mappable: self.mappable.clone(),
                            file_offset: 0,
                        },
                        writable: true,
                        policy: MemoryPolicy::none(),
                    },
                )
                .await
                .unwrap();
        }

        /// Adds a backing-less (private/anonymous RAM) mapping.
        async fn add_private_mapping(&mut self, id: RegionId, range_in_region: Range<u64>) {
            self.task
                .add_mapping(
                    id,
                    RegionMappingParams {
                        range_in_region: MemoryRange::new(range_in_region),
                        backing: MappingBacking::Private,
                        writable: true,
                        policy: MemoryPolicy::none(),
                    },
                )
                .await
                .unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    mod partition_backing {
        use super::*;
        use crate::partition_mapper::PartitionMapper;
        use std::os::fd::OwnedFd;
        use test_with_tracing::test;

        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            Region(MemoryRange),
            Backing {
                range: MemoryRange,
                file: Option<usize>,
                offset: u64,
                writable: bool,
            },
            Unmap(MemoryRange),
        }

        #[derive(Default)]
        struct RecordingPartition {
            events: Mutex<Vec<Event>>,
            fail_at: Mutex<Option<MemoryRange>>,
            mode: Mode,
        }

        #[derive(Default)]
        enum Mode {
            Region,
            #[default]
            Backing,
        }

        impl RecordingPartition {
            fn take_events(&self) -> Vec<Event> {
                std::mem::take(&mut self.events.lock())
            }
        }

        impl PartitionMemoryMap for RecordingPartition {
            fn backing_mapper(&self) -> Option<&dyn virt::PartitionBackingMapper> {
                matches!(self.mode, Mode::Backing).then_some(self)
            }

            unsafe fn map_range(
                &self,
                _data: *mut u8,
                size: usize,
                addr: u64,
                _writable: bool,
                _exec: bool,
            ) -> anyhow::Result<()> {
                self.events
                    .lock()
                    .push(Event::Region(MemoryRange::new(addr..addr + size as u64)));
                Ok(())
            }

            fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
                self.events
                    .lock()
                    .push(Event::Unmap(MemoryRange::new(addr..addr + size)));
                Ok(())
            }
        }

        impl virt::PartitionBackingMapper for RecordingPartition {
            unsafe fn map_backing(
                &self,
                mapping: virt::PartitionBackingMapping<'_>,
            ) -> anyhow::Result<()> {
                anyhow::ensure!(
                    *self.fail_at.lock() != Some(mapping.range),
                    "injected mapping failure"
                );
                self.events.lock().push(Event::Backing {
                    range: mapping.range,
                    file: Some(Arc::as_ptr(mapping.file) as usize),
                    offset: mapping.file_offset,
                    writable: mapping.writable,
                });
                Ok(())
            }
        }

        fn backing_event(
            range: Range<u64>,
            file: Option<&Arc<OwnedFd>>,
            offset: u64,
            writable: bool,
        ) -> Event {
            Event::Backing {
                range: MemoryRange::new(range),
                file: file.map(|file| Arc::as_ptr(file) as usize),
                offset,
                writable,
            }
        }

        async fn attach(
            t: &mut DmaTestTask,
            partition: &Arc<RecordingPartition>,
        ) -> anyhow::Result<()> {
            let mapper = t.task.inner.mapping_manager.new_mapper(true).await?;
            let partition: Arc<dyn PartitionMemoryMap> = partition.clone();
            t.task
                .add_partition(PartitionMapper::new(
                    &partition,
                    mapper,
                    0,
                    PartitionMapperOptions {
                        pin_mappings: false,
                        supports_device_memory: true,
                    },
                ))
                .await?;
            Ok(())
        }

        async fn add_hypervisor_mapping(t: &mut DmaTestTask, region: RegionId, range: Range<u64>) {
            t.task
                .add_mapping(
                    region,
                    RegionMappingParams {
                        range_in_region: MemoryRange::new(range),
                        backing: MappingBacking::Hypervisor {
                            mappable: t.mappable.clone(),
                            file_offset: 0,
                        },
                        writable: true,
                        policy: MemoryPolicy::none(),
                    },
                )
                .await
                .unwrap();
        }

        #[async_test]
        async fn replay_preserves_files_offsets_permissions_and_holes(spawn: impl Spawn) {
            let mut t = DmaTestTask::new(&spawn);
            let region = t.add_region(0x10000..0x20000).await;
            add_hypervisor_mapping(&mut t, region, 0..0x2000).await;
            let other = test_mappable();
            t.task
                .add_mapping(
                    region,
                    RegionMappingParams {
                        range_in_region: MemoryRange::new(0x8000..0xa000),
                        backing: MappingBacking::Hypervisor {
                            mappable: other.clone(),
                            file_offset: 0x3000,
                        },
                        writable: false,
                        policy: MemoryPolicy::none(),
                    },
                )
                .await
                .unwrap();
            let partition = Arc::new(RecordingPartition::default());
            *partition.fail_at.lock() = Some(MemoryRange::new(0x18000..0x1a000));
            assert!(attach(&mut t, &partition).await.is_err());
            assert!(t.task.inner.partitions.is_empty());
            assert_eq!(
                partition.take_events(),
                vec![
                    backing_event(0x10000..0x12000, Some(&t.mappable.inner_arc()), 0, true),
                    Event::Unmap(MemoryRange::new(0..0x200000)),
                ]
            );
            *partition.fail_at.lock() = None;
            attach(&mut t, &partition).await.unwrap();
            assert_eq!(
                partition.take_events(),
                vec![
                    backing_event(0x10000..0x12000, Some(&t.mappable.inner_arc()), 0, true),
                    backing_event(0x18000..0x1a000, Some(&other.inner_arc()), 0x3000, false),
                ]
            );
            let legacy = Arc::new(RecordingPartition {
                mode: Mode::Region,
                ..Default::default()
            });
            assert!(attach(&mut t, &legacy).await.is_err());
            assert_eq!(
                legacy.take_events(),
                vec![
                    Event::Region(MemoryRange::new(0x10000..0x20000)),
                    Event::Unmap(MemoryRange::new(0..0x200000)),
                ]
            );
            t.task
                .remove_mappings(region, MemoryRange::new(0x8000..0xa000))
                .await;
            assert!(legacy.take_events().is_empty());
            assert_eq!(
                partition.take_events(),
                vec![Event::Unmap(MemoryRange::new(0x18000..0x1a000))]
            );
            t.task
                .remove_mappings(region, MemoryRange::new(0..0x2000))
                .await;
            partition.take_events();
            attach(&mut t, &legacy).await.unwrap();
            assert_eq!(
                legacy.take_events(),
                vec![Event::Region(MemoryRange::new(0x10000..0x20000))]
            );
            t.add_mapping(region, 0..0x2000).await;
            t.add_private_mapping(region, 0x8000..0xa000).await;
            assert!(legacy.take_events().is_empty());
            assert_eq!(
                partition.take_events(),
                vec![
                    Event::Region(MemoryRange::new(0x10000..0x12000)),
                    Event::Region(MemoryRange::new(0x18000..0x1a000)),
                ]
            );
        }

        #[async_test]
        async fn live_backings_unmap_before_removal_and_replay_on_enable(spawn: impl Spawn) {
            let mut t = DmaTestTask::new(&spawn);
            let partition = Arc::new(RecordingPartition::default());
            attach(&mut t, &partition).await.unwrap();
            let region = t.add_region(0..0x10000).await;
            assert!(partition.take_events().is_empty());
            add_hypervisor_mapping(&mut t, region, 0x1000..0x3000).await;
            t.add_private_mapping(region, 0x8000..0xa000).await;
            assert_eq!(
                partition.take_events(),
                vec![
                    backing_event(0x1000..0x3000, Some(&t.mappable.inner_arc()), 0, true),
                    Event::Region(MemoryRange::new(0x8000..0xa000)),
                ]
            );
            t.task
                .remove_mappings(region, MemoryRange::new(0x8000..0xa000))
                .await;
            assert_eq!(
                partition.take_events(),
                vec![Event::Unmap(MemoryRange::new(0x8000..0xa000))]
            );
            t.task.unmap_region(region, false).await;
            assert_eq!(
                partition.take_events(),
                vec![Event::Unmap(MemoryRange::new(0..0x10000))]
            );
            t.task
                .map_region(
                    region,
                    MapParams {
                        writable: false,
                        executable: true,
                        prefetch: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                partition.take_events(),
                vec![backing_event(
                    0x1000..0x3000,
                    Some(&t.mappable.inner_arc()),
                    0,
                    false
                ),]
            );
        }

        #[async_test]
        async fn live_failure_rolls_back_earlier_partitions_and_host_mapping(spawn: impl Spawn) {
            let mut t = DmaTestTask::new(&spawn);
            let first = Arc::new(RecordingPartition::default());
            let second = Arc::new(RecordingPartition::default());
            attach(&mut t, &first).await.unwrap();
            attach(&mut t, &second).await.unwrap();
            let region = t.add_region(0..0x10000).await;
            *second.fail_at.lock() = Some(MemoryRange::new(0x2000..0x4000));
            let result = t
                .task
                .add_mapping(
                    region,
                    RegionMappingParams {
                        range_in_region: MemoryRange::new(0x2000..0x4000),
                        backing: MappingBacking::Hypervisor {
                            mappable: t.mappable.clone(),
                            file_offset: 0,
                        },
                        writable: true,
                        policy: MemoryPolicy::none(),
                    },
                )
                .await;
            assert!(result.is_err());
            assert_eq!(
                first.take_events(),
                vec![
                    backing_event(0x2000..0x4000, Some(&t.mappable.inner_arc()), 0, true),
                    Event::Unmap(MemoryRange::new(0x2000..0x4000)),
                ]
            );
            assert!(second.take_events().is_empty());
            *second.fail_at.lock() = None;
            add_hypervisor_mapping(&mut t, region, 0x2000..0x4000).await;
            assert_eq!(
                second.take_events(),
                vec![backing_event(
                    0x2000..0x4000,
                    Some(&t.mappable.inner_arc()),
                    0,
                    true
                ),]
            );
        }

        #[async_test]
        async fn enable_failure_unmaps_partial_registration_and_can_retry(spawn: impl Spawn) {
            let mut t = DmaTestTask::new(&spawn);
            let region = t.add_region(0..0x10000).await;
            add_hypervisor_mapping(&mut t, region, 0..0x2000).await;
            add_hypervisor_mapping(&mut t, region, 0x4000..0x6000).await;
            t.task.unmap_region(region, false).await;
            let partition = Arc::new(RecordingPartition::default());
            attach(&mut t, &partition).await.unwrap();
            *partition.fail_at.lock() = Some(MemoryRange::new(0x4000..0x6000));
            let params = MapParams {
                writable: true,
                executable: true,
                prefetch: false,
            };
            assert!(t.task.map_region(region, params).await.is_err());
            assert_eq!(
                partition.take_events(),
                vec![
                    backing_event(0..0x2000, Some(&t.mappable.inner_arc()), 0, true),
                    Event::Unmap(MemoryRange::new(0..0x10000)),
                ]
            );
            *partition.fail_at.lock() = None;
            t.task.map_region(region, params).await.unwrap();
            assert_eq!(
                partition.take_events(),
                vec![
                    backing_event(0..0x2000, Some(&t.mappable.inner_arc()), 0, true),
                    backing_event(0x4000..0x6000, Some(&t.mappable.inner_arc()), 0, true),
                ]
            );
        }
    }

    #[async_test]
    async fn test_dma_replay_on_registration(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        t.add_mapping(r, 0x0..0x4000).await;
        t.add_mapping(r, 0x8000..0xC000).await;

        // Register a DMA mapper — it should replay the two active mappings.
        let target = Arc::new(RecordingDmaTarget::default());
        let id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();

        assert_eq!(
            target.take_events(),
            vec![
                DmaEvent::Map(MemoryRange::new(0x0..0x4000)),
                DmaEvent::Map(MemoryRange::new(0x8000..0xC000)),
            ]
        );

        // Clean up.
        t.task.remove_dma_mapper(id);
    }

    #[async_test]
    async fn test_dma_live_map_unmap(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let _id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();
        target.take_events(); // discard empty replay

        // Adding a mapping to an active region should notify the DMA mapper.
        t.add_mapping(r, 0x0..0x4000).await;
        assert_eq!(
            target.take_events(),
            vec![DmaEvent::Map(MemoryRange::new(0x0..0x4000))]
        );

        // Removing the mapping should unmap it.
        t.task
            .remove_mappings(r, MemoryRange::new(0x0..0x4000))
            .await;
        assert_eq!(
            target.take_events(),
            vec![DmaEvent::Unmap(MemoryRange::new(0x0..0x4000))]
        );
    }

    /// Anonymous/private RAM has no backing fd, so its region mappings carry
    /// `mappable: None`. Such mappings must still drive DMA targets (by host
    /// VA) — otherwise an assigned device DMAing to private RAM would take
    /// IOMMU faults. This covers both the replay path (mapper registered after
    /// the mapping) and the live path (mapping added to an active region).
    #[async_test]
    async fn test_dma_private_mapping_maps_by_va(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        // Backing-less mapping present before the mapper registers (replay).
        t.add_private_mapping(r, 0x0..0x4000).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();

        // Replay must emit a map for the private range, with no backing fd.
        assert_eq!(
            target.take_events(),
            vec![DmaEvent::Map(MemoryRange::new(0x0..0x4000))]
        );
        assert_eq!(
            target.take_backingless_maps(),
            vec![MemoryRange::new(0x0..0x4000)]
        );

        // A private mapping added to an already-active region (live path)
        // must also notify the DMA target by VA.
        t.add_private_mapping(r, 0x8000..0xC000).await;
        assert_eq!(
            target.take_events(),
            vec![DmaEvent::Map(MemoryRange::new(0x8000..0xC000))]
        );
        t.task.remove_dma_mapper(id);
    }

    /// A DMA target registered with `needs_fd = true` cannot coexist with
    /// backing-less (private/anonymous RAM) mappings: registration must fail
    /// when such a mapping already exists.
    #[async_test]
    async fn test_needs_fd_rejects_existing_private_mapping(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        t.add_private_mapping(r, 0x0..0x4000).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let result = t.task.add_dma_mapper(target.clone(), true).await;
        assert!(
            result.is_err(),
            "needs_fd mapper must fail to register when private RAM exists"
        );
    }

    /// Once a `needs_fd` target is registered, creating a new backing-less
    /// mapping must fail (while a backed mapping continues to work).
    #[async_test]
    async fn test_needs_fd_rejects_new_private_mapping(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        // A backed mapping is present; needs_fd registration succeeds.
        t.add_mapping(r, 0x0..0x4000).await;
        let target = Arc::new(RecordingDmaTarget::default());
        let _id = t.task.add_dma_mapper(target.clone(), true).await.unwrap();

        // Adding a backed mapping is still fine.
        t.add_mapping(r, 0x4000..0x8000).await;

        // Adding a backing-less mapping must now fail.
        let result = t
            .task
            .add_mapping(
                r,
                RegionMappingParams {
                    range_in_region: MemoryRange::new(0x8000..0xC000),
                    backing: MappingBacking::Private,
                    writable: true,
                    policy: MemoryPolicy::none(),
                },
            )
            .await;
        assert!(
            result.is_err(),
            "creating a private mapping must fail while a needs_fd mapper is registered"
        );
    }

    #[async_test]
    async fn test_dma_disable_region_unmaps(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        t.add_mapping(r, 0x0..0x4000).await;
        t.add_mapping(r, 0x8000..0xC000).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let _id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();
        target.take_events(); // discard replay

        // Disabling the region should unmap the entire region range.
        t.task.unmap_region(r, false).await;
        assert_eq!(
            target.take_events(),
            vec![DmaEvent::Unmap(MemoryRange::new(0x0..0x10000))]
        );
    }

    #[async_test]
    async fn test_dma_remove_mapper_unmaps_all(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        t.add_mapping(r, 0x0..0x4000).await;
        t.add_mapping(r, 0x8000..0xC000).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();
        target.take_events(); // discard replay

        // Removing the mapper should unmap each active sub-mapping.
        t.task.remove_dma_mapper(id);
        assert_eq!(
            target.take_events(),
            vec![
                DmaEvent::Unmap(MemoryRange::new(0x0..0x4000)),
                DmaEvent::Unmap(MemoryRange::new(0x8000..0xC000)),
            ]
        );
    }

    #[async_test]
    async fn test_dma_inactive_region_no_notifications(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;
        t.add_mapping(r, 0x0..0x4000).await;

        // Disable the region before registering the mapper.
        t.task.unmap_region(r, false).await;

        let target = Arc::new(RecordingDmaTarget::default());
        let _id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();

        // No replay for inactive regions.
        assert_eq!(target.take_events(), vec![]);

        // Adding a mapping while inactive should also not notify.
        t.add_mapping(r, 0x8000..0xC000).await;
        assert_eq!(target.take_events(), vec![]);
    }

    /// A DMA target that fails map_dma after a configurable number of
    /// successful calls.
    struct FailAfterDmaTarget {
        /// Number of map_dma calls to succeed before failing.
        fail_after: usize,
        inner: RecordingDmaTarget,
        call_count: Mutex<usize>,
    }

    impl FailAfterDmaTarget {
        fn new(fail_after: usize) -> Self {
            Self {
                fail_after,
                inner: RecordingDmaTarget::default(),
                call_count: Mutex::new(0),
            }
        }

        fn take_events(&self) -> Vec<DmaEvent> {
            self.inner.take_events()
        }
    }

    impl DmaTarget for FailAfterDmaTarget {
        unsafe fn map_dma(&self, request: DmaMapRequest<'_>) -> anyhow::Result<()> {
            let mut count = self.call_count.lock();
            if *count >= self.fail_after {
                anyhow::bail!("simulated DMA mapping failure at {}", request.range);
            }
            *count += 1;
            drop(count);
            // SAFETY: delegating to RecordingDmaTarget.
            unsafe { self.inner.map_dma(request) }
        }

        fn unmap_dma(&self, range: MemoryRange) -> anyhow::Result<()> {
            self.inner.unmap_dma(range)
        }
    }

    #[async_test]
    async fn test_add_mapping_dma_failure_propagates(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);
        let r = t.add_region(0x0..0x10000).await;

        // Register a DMA mapper that fails immediately.
        let target = Arc::new(FailAfterDmaTarget::new(0));
        let _id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();
        target.take_events();

        // Adding a sub-mapping to the active region should fail because
        // the DMA mapper fails. The VA mapping should be rolled back.
        let result = t
            .task
            .add_mapping(
                r,
                RegionMappingParams {
                    range_in_region: MemoryRange::new(0x0..0x4000),
                    backing: MappingBacking::File {
                        mappable: t.mappable.clone(),
                        file_offset: 0,
                    },
                    writable: true,
                    policy: MemoryPolicy::none(),
                },
            )
            .await;

        assert!(result.is_err(), "add_mapping should propagate DMA failure");
    }

    #[async_test]
    async fn test_enable_region_rollback_unmaps_current_sub_mapping_from_earlier_dma_mappers(
        spawn: impl Spawn,
    ) {
        // Two DMA mappers: the first always succeeds, the second fails
        // immediately. With one sub-mapping, enable_region should:
        //   1. Map sub-mapping into mapper A (succeeds)
        //   2. Map sub-mapping into mapper B (fails)
        //   3. Roll back: unmap sub-mapping from mapper A
        //
        // The bug: rollback only unmaps `mappings[..mapped_count]` (previous
        // sub-mappings), but `mapped_count` is 0 for the first sub-mapping,
        // so mapper A's successful map is never rolled back.
        let mut t = DmaTestTask::new(&spawn);

        let r = t.add_region(0x0..0x10000).await;
        t.add_mapping(r, 0x0..0x4000).await;

        // Disable so we can re-enable with DMA mappers present.
        t.task.unmap_region(r, false).await;

        let good_target = Arc::new(RecordingDmaTarget::default());
        let _good_id = t
            .task
            .add_dma_mapper(good_target.clone(), false)
            .await
            .unwrap();

        let bad_target = Arc::new(FailAfterDmaTarget::new(0)); // fails immediately
        let _bad_id = t
            .task
            .add_dma_mapper(bad_target.clone(), false)
            .await
            .unwrap();

        // Drain replay events (region is inactive, so there should be none).
        good_target.take_events();
        bad_target.take_events();

        let result = t
            .task
            .map_region(
                r,
                MapParams {
                    writable: true,
                    executable: true,
                    prefetch: false,
                },
            )
            .await;

        assert!(result.is_err(), "enable should fail");

        // good_target should see: Map(0..0x4000) then Unmap(0..0x4000).
        assert_eq!(
            good_target.take_events(),
            vec![
                DmaEvent::Map(MemoryRange::new(0x0..0x4000)),
                DmaEvent::Unmap(MemoryRange::new(0x0..0x4000)),
            ],
            "the successful DMA mapper must have its mapping rolled back"
        );
    }

    #[async_test]
    async fn test_enable_region_rollback_unmaps_dma_sub_mappings(spawn: impl Spawn) {
        let mut t = DmaTestTask::new(&spawn);

        // Create a region with three sub-mappings.
        let r = t.add_region(0x0..0x18000).await;
        t.add_mapping(r, 0x0..0x4000).await;
        t.add_mapping(r, 0x4000..0x8000).await;
        t.add_mapping(r, 0x8000..0xC000).await;

        // Disable the region so we can re-enable with a DMA mapper present.
        t.task.unmap_region(r, false).await;

        // Register a DMA mapper that fails on the third map_dma call
        // (i.e., the third sub-mapping). The first two succeed.
        let target = Arc::new(FailAfterDmaTarget::new(2));
        let _id = t.task.add_dma_mapper(target.clone(), false).await.unwrap();

        // Re-enable the region. Sub-mappings 0 and 1 succeed, sub-mapping 2
        // fails. Rollback should unmap sub-mappings 0 and 1.
        let result = t
            .task
            .map_region(
                r,
                MapParams {
                    writable: true,
                    executable: true,
                    prefetch: false,
                },
            )
            .await;

        assert!(
            result.is_err(),
            "enable should fail on third DMA sub-mapping"
        );

        let region = t.task.regions.iter().find(|reg| reg.id == r).unwrap();
        assert!(
            !region.is_active,
            "region should not be active after failed enable"
        );

        assert_eq!(
            target.take_events(),
            vec![
                DmaEvent::Map(MemoryRange::new(0x0..0x4000)),
                DmaEvent::Map(MemoryRange::new(0x4000..0x8000)),
                DmaEvent::Unmap(MemoryRange::new(0x0..0x4000)),
                DmaEvent::Unmap(MemoryRange::new(0x4000..0x8000)),
            ],
            "successful DMA sub-mappings should be rolled back exactly once"
        );
    }
}
