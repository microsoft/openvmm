// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implements the mapping manager, which keeps track of the VA mappers and
//! their currently active mappings. It is responsible for invalidating mappings
//! in each VA range when they are torn down by the region manager.

use super::mappable::Mappable;
use super::object_cache::ObjectCache;
use super::object_cache::ObjectId;
use super::ram_plug_state::RamPlugState;
use super::va_mapper::MapperRole;
use super::va_mapper::VaMapper;
use super::va_mapper::VaMapperConfig;
use super::va_mapper::VaMapperError;
use crate::RamError;
use crate::RemoteProcess;
use crate::region_manager::MappingType;
use futures::FutureExt;
use futures::StreamExt;
use futures::future::join_all;
use guestmem::ProvideShareableRegions;
use guestmem::ShareableRegion;
use inspect::Inspect;
use inspect::InspectMut;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::rpc::FailableRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use slab::Slab;
use std::sync::Arc;
use thiserror::Error;

/// The mapping manager.
#[derive(Debug, Inspect)]
pub struct MappingManager {
    #[inspect(
        flatten,
        with = "|x| inspect::send(&x.req_send, MappingRequest::Inspect)"
    )]
    client: MappingManagerClient,
}

/// Fixed capabilities for a mapping manager and its mappers.
pub struct MappingManagerConfig {
    /// Whether the partition resolves guest-memory faults.
    pub supports_memory_fault_resolution: bool,
    /// Whether guest pages can be locked for direct access.
    pub supports_locking: bool,
    /// Whether unplugging guest RAM can discard its host backing. If enabled,
    /// mappers track RAM pins and deny new pins and direct cached views for
    /// unplugged ranges.
    pub supports_reclaim: bool,
}

impl MappingManager {
    /// Returns a new mapping manager (mapping addresses up to `max_addr`) and
    /// its primary VA mapper.
    ///
    /// The primary mapper is created here, as part of construction, so it is
    /// necessarily the first mapper in the owning process and is captured by the
    /// shared cache: every later
    /// [`new_mapper`](MappingManagerClient::new_mapper) in this process returns
    /// it. It is the loader's write target and the partition's fault resolver,
    /// and the only mapper eligible for soft large pages. It is always eager,
    /// and starts empty — it receives mappings as regions are added.
    ///
    /// Private memory imposes a "single local eager mapper" restriction, but
    /// that is enforced dynamically by the manager task as mappings and mappers
    /// come and go (private RAM may be added later, e.g. via hotplug) rather
    /// than captured here at construction time.
    pub async fn new(
        spawn: impl Spawn,
        max_addr: u64,
        minimum_va_alignment: Option<usize>,
        config: MappingManagerConfig,
    ) -> Result<(Self, Arc<VaMapper>), VaMapperError> {
        let this = Self::new_bare(spawn, max_addr, minimum_va_alignment, &config);
        // Create the primary mapper as part of construction. Being first, it is
        // the instance the shared cache hands to every later `new_mapper` in
        // this process.
        let primary = this
            .client()
            .get_or_create_mapper(
                true,
                MapperRole::Primary {
                    supports_memory_fault_resolution: config.supports_memory_fault_resolution,
                },
            )
            .await?;
        Ok((this, primary))
    }

    /// Spawns the manager task and builds the client, without creating a primary
    /// mapper.
    fn new_bare(
        spawn: impl Spawn,
        max_addr: u64,
        minimum_va_alignment: Option<usize>,
        config: &MappingManagerConfig,
    ) -> Self {
        let (req_send, mut req_recv) = mesh::mpsc_channel();
        let (fault_send, fault_recv) = mesh::mpsc_channel();
        spawn
            .spawn("mapping_manager", {
                let mut task = MappingManagerTask::new(fault_recv, config.supports_reclaim);
                async move {
                    task.run(&mut req_recv).await;
                }
            })
            .detach();
        Self {
            client: MappingManagerClient {
                id: ObjectId::new(),
                req_send,
                max_addr,
                minimum_va_alignment,
                supports_locking: config.supports_locking,
                supports_reclaim: config.supports_reclaim,
                fault_send,
            },
        }
    }

    /// Test-only constructor that builds a manager with no primary mapper (an
    /// empty mapper cache), so unit tests can exercise secondary/lazy mapper
    /// mechanics directly. Production code must use [`new`](Self::new).
    #[cfg(test)]
    pub(crate) fn new_without_primary(
        spawn: impl Spawn,
        max_addr: u64,
        minimum_va_alignment: Option<usize>,
    ) -> Self {
        Self::new_bare(
            spawn,
            max_addr,
            minimum_va_alignment,
            &MappingManagerConfig {
                supports_locking: true,
                supports_reclaim: false,
                supports_memory_fault_resolution: false,
            },
        )
    }

    /// Returns an object used to access the mapping manager, potentially from a
    /// remote process.
    pub fn client(&self) -> &MappingManagerClient {
        &self.client
    }
}

/// Provides access to the mapping manager.
#[derive(Debug, MeshPayload, Clone)]
pub struct MappingManagerClient {
    req_send: mesh::Sender<MappingRequest>,
    id: ObjectId,
    max_addr: u64,
    minimum_va_alignment: Option<usize>,
    // Carried over mesh so every mapper has the same fixed locking support.
    supports_locking: bool,
    supports_reclaim: bool,
    /// Resolves reader faults independently while structural updates await RCU.
    fault_send: mesh::Sender<(MapperId, MemoryRange)>,
}

static MAPPER_CACHE: ObjectCache<VaMapper> = ObjectCache::new();

impl MappingManagerClient {
    #[cfg(test)]
    pub(crate) async fn new_uncached_eager_mapper(&self) -> Result<Arc<VaMapper>, VaMapperError> {
        Ok(Arc::new(
            VaMapper::new(
                self.req_send.clone(),
                self.fault_send.clone(),
                self.max_addr,
                None,
                self.minimum_va_alignment,
                VaMapperConfig {
                    eager: true,
                    role: MapperRole::Secondary,
                    supports_locking: self.supports_locking,
                    supports_reclaim: self.supports_reclaim,
                },
            )
            .await?,
        ))
    }

    pub(crate) async fn plug_dynamic_ram(&self, range: MemoryRange) -> anyhow::Result<()> {
        self.req_send
            .call_failable(MappingRequest::PlugDynamicRam, range)
            .await?;
        Ok(())
    }

    pub(crate) async fn revoke_dynamic_ram(&self, range: MemoryRange) -> Result<(), RamError> {
        self.req_send
            .call(MappingRequest::RevokeDynamicRam, range)
            .await
            .map_err(RamError::failed)?
    }

    /// Discards private pages after lock admission closure and cache retirement.
    pub(crate) async fn discard_private_ram(&self, range: MemoryRange) -> anyhow::Result<()> {
        self.req_send
            .call_failable(MappingRequest::DiscardPrivateRam, range)
            .await?;
        Ok(())
    }

    /// Returns a secondary VA mapper for this guest memory.
    ///
    /// A *secondary* mapper is any host-side view of guest memory other than the
    /// primary one that the loader writes through and the partition resolves
    /// faults against (created by [`MappingManager::new`](MappingManager::new)).
    /// Secondary mappers are additional, remote views: for example a mapper in
    /// the VP process for WHP VTL2 emulation, an out-of-process device that needs
    /// to touch guest memory, or a DMA target. They never own the memory, and
    /// soft large pages are not applied to them: in soft-large-page mode a
    /// secondary mapper only ever gets 4 KB pages.
    /// Returns a VA mapper for this guest memory.
    ///
    /// When `eager` is true, the mapper receives all existing mappings
    /// immediately and gets new ones pushed synchronously. File-backed
    /// page faults will fail (since mappings should already be
    /// established). This is the right choice for the VP process, where
    /// the hypervisor does not forward page faults back to the VMM.
    ///
    /// When `eager` is false, the mapper is lazy: mappings are populated
    /// on demand via page faults. This avoids the cost of pushing every
    /// mapping change to processes that rarely access the mapped regions
    /// (e.g., device-emulation processes with virtio-fs DAX).
    ///
    /// The mapper is single-instanced per process via a cache. If a lazy
    /// mapper was previously created and an eager one is now requested,
    /// it is upgraded in place. In the process that owns the
    /// [`GuestMemoryManager`](crate::MemoryManager), that cached instance is the
    /// primary mapper created by [`MappingManager::new`](MappingManager::new);
    /// in other processes (device/DMA workers) this creates a fresh secondary
    /// mapper.
    pub async fn new_mapper(&self, eager: bool) -> Result<Arc<VaMapper>, VaMapperError> {
        self.get_or_create_mapper(eager, MapperRole::Secondary)
            .await
    }

    async fn get_or_create_mapper(
        &self,
        eager: bool,
        role: MapperRole,
    ) -> Result<Arc<VaMapper>, VaMapperError> {
        let mapper = MAPPER_CACHE
            .get_or_insert_with(&self.id, async {
                VaMapper::new(
                    self.req_send.clone(),
                    self.fault_send.clone(),
                    self.max_addr,
                    None,
                    self.minimum_va_alignment,
                    VaMapperConfig {
                        eager,
                        role,
                        supports_locking: self.supports_locking,
                        supports_reclaim: self.supports_reclaim,
                    },
                )
                .await
            })
            .await?;

        // If we need eager but the cached mapper is lazy (created by an
        // earlier lazy call), upgrade it.
        if eager && !mapper.is_eager() {
            self.req_send
                .call(MappingRequest::UpgradeToEager, mapper.mapper_id())
                .await
                .map_err(VaMapperError::MemoryManagerGone)?
                .map_err(VaMapperError::Registration)?;
        }

        Ok(mapper)
    }

    /// Returns a VA mapper for this guest memory, but map everything into the
    /// address space of `process`.
    ///
    /// Each call will allocate a new unique mapper.
    ///
    /// If private memory is present, this fails at registration time because it
    /// would be a second mapper (private RAM requires a single mapper); a remote
    /// mapper is only rejected on that count, not for being remote.
    pub async fn new_remote_mapper(
        &self,
        process: RemoteProcess,
    ) -> Result<Arc<VaMapper>, VaMapperError> {
        Ok(Arc::new(
            VaMapper::new(
                self.req_send.clone(),
                self.fault_send.clone(),
                self.max_addr,
                Some(process),
                self.minimum_va_alignment,
                VaMapperConfig {
                    eager: true, // eager — remote mappers used for partition mappings
                    // Secondary: this backs a partition from a remote process, but
                    // the soft-large-page work (deferred protect, first-write 2 MB
                    // populate, fault resolution) runs on the single primary mapper
                    // in the owning process. This mapper shares the same section
                    // pages, so it just maps them plain read-write 4 KB.
                    role: MapperRole::Secondary,
                    supports_locking: self.supports_locking,
                    supports_reclaim: self.supports_reclaim,
                },
            )
            .await?,
        ))
    }

    /// Adds an active mapping.
    ///
    /// The mapping is pushed eagerly to all existing VA mappers. Returns an
    /// error if any mapper fails to establish the mapping.
    pub async fn add_mapping(&self, params: MappingParams) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.supports_reclaim || params.ram.is_none(),
            "mapping manager does not support reclaimable RAM"
        );
        self.req_send
            .call_failable(MappingRequest::AddMapping, params)
            .await?;
        Ok(())
    }

    /// Removes all mappings in `range`.
    pub async fn remove_mappings(&self, range: MemoryRange) -> anyhow::Result<()> {
        self.req_send
            .call_failable(MappingRequest::RemoveMappings, range)
            .await?;
        Ok(())
    }
}

/// Parameters for registering a new VA mapper.
#[derive(MeshPayload)]
pub struct AddMapperParams {
    /// Channel for sending mapping requests to the mapper task.
    pub send: mesh::Sender<MapperRequest>,
    /// Whether the mapper is eager (mappings pushed immediately and replayed
    /// on creation) or lazy (mappings populated on demand via page faults).
    pub eager: bool,
}

/// A mapping request message.
#[derive(MeshPayload)]
pub enum MappingRequest {
    /// Register a new VA mapper.
    AddMapper(FailableRpc<AddMapperParams, MapperId>),
    RemoveMapper(MapperId),
    /// Upgrade a lazy mapper to eager: replay all existing mappings and
    /// mark it for future pushes.
    UpgradeToEager(FailableRpc<MapperId, ()>),
    AddMapping(FailableRpc<MappingParams, ()>),
    RemoveMappings(FailableRpc<MemoryRange, ()>),
    /// Mark the range as plugged so mappers may grant page pins and direct cached views.
    PlugDynamicRam(FailableRpc<MemoryRange, ()>),
    /// Refuse if pinned; otherwise close admission and drain cached readers
    /// before the owner discards the backing.
    RevokeDynamicRam(Rpc<MemoryRange, Result<(), RamError>>),
    /// Discard anonymous pages in their owning mapper after successful revocation.
    DiscardPrivateRam(FailableRpc<MemoryRange, ()>),
    /// Returns the shareable RAM mappings. An external consumer cannot follow
    /// pin withdrawal; even an already-issued sharing handle must honor this.
    GetDmaTargetMappings(FailableRpc<(), Vec<MappingParams>>),
    Inspect(inspect::Deferred),
}

#[derive(InspectMut)]
struct MappingManagerTask {
    #[inspect(with = "inspect_mappings")]
    mappings: Vec<Mapping>,
    #[inspect(skip)]
    mappers: Mappers,
    #[inspect(skip)]
    fault_recv: futures::stream::Fuse<mesh::Receiver<(MapperId, MemoryRange)>>,
    supports_reclaim: bool,
}

fn inspect_mappings(mappings: &Vec<Mapping>) -> impl '_ + Inspect {
    inspect::adhoc(move |req| {
        let mut resp = req.respond();
        for mapping in mappings {
            resp.field(
                &mapping.params.range.to_string(),
                inspect::adhoc(|req| {
                    req.respond()
                        .field("writable", mapping.params.writable)
                        .field("mapping_type", mapping.params.mapping_type)
                        .field("backed_by_fd", mapping.params.backing.mappable().is_some())
                        .hex("file_offset", mapping.params.backing.file_offset());
                }),
            );
        }
    })
}

struct Mapping {
    params: MappingParams,
    active_mappers: Vec<MapperId>,
}

/// Controls whether writes to a file-backed mapping reach the file.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FileMappingMode {
    /// Writes go to the file and are visible through every mapping of it.
    Shared,
    /// Reads see the file's contents, but writes go to pages private to the
    /// mapping and never reach the file.
    CopyOnWrite,
}

/// How a guest memory mapping is backed by host memory.
#[derive(Debug, MeshPayload, Clone)]
pub enum MappingBacking {
    /// Backed by a mappable OS object (shared memory or file). The mapping
    /// manager mmaps `mappable` at `file_offset` into each VA mapper, so the
    /// same physical pages are shared across all mappers (and shareable with
    /// other processes via `GuestMemorySharing`).
    File {
        /// The OS object to map.
        mappable: Mappable,
        /// The file offset into `mappable`.
        file_offset: u64,
    },
    /// Backed by a file mapped privately copy-on-write. The mapping reads the
    /// file's contents, but writes go to pages private to the VA mapper's
    /// address space and never reach the file.
    ///
    /// Like [`Private`](Self::Private) memory, the written pages exist only in
    /// one mapper, so this backing is subject to the same single-mapper
    /// restriction. A second mapper, or a DMA target or process that mapped
    /// `mappable` itself, would see the file's contents instead of those
    /// writes. [`mappable`](Self::mappable) therefore does not expose the
    /// object: the mapping is never shared through `GuestMemorySharing`, and
    /// DMA targets reach it only by host VA.
    CopyOnWriteFile {
        /// The OS object to map.
        mappable: Mappable,
        /// The file offset into `mappable`.
        file_offset: u64,
    },
    /// Backed by private anonymous memory committed directly by the mapping
    /// manager. There is no backing fd, so the memory cannot be shared with
    /// other processes or programmed into DMA targets that require an fd; it is
    /// exposed to DMA targets purely by host VA.
    ///
    /// Private memory is only valid with a single mapper: its anonymous storage
    /// lives in one mapper's address space, with no backing fd, so it cannot be
    /// shared to a second mapper. The mapping manager rejects a second mapper
    /// while private memory is present, and rejects adding private RAM while
    /// more than one mapper exists (see the `AddMapper` handler and
    /// [`MappingManagerTask::add_mapping`]). A lone remote mapper is fine — the
    /// restriction is on mapper *count*, not on locality.
    ///
    /// Unlike file-backed memory, the storage *is* the VA mapping: there is no
    /// fd holding the pages. Tearing the mapping down (via the region manager's
    /// `remove_mappings`) decommits and zeroes the pages, so a private region
    /// must not be transiently disabled and re-enabled — doing so would lose
    /// guest memory. The region manager asserts against this.
    Private,
    /// Linux hugetlb file mapped without reserving its unallocated pages.
    Hugetlb {
        mappable: Mappable,
        file_offset: u64,
        page_size: u64,
    },
}

impl MappingBacking {
    /// Returns the backing object, if the mapping can be shared through it
    /// with other mappers, processes, and DMA targets.
    ///
    /// Returns `None` for private backings, including copy-on-write files,
    /// whose written pages exist only in one mapper's address space.
    pub fn mappable(&self) -> Option<&Mappable> {
        match self {
            MappingBacking::File { mappable, .. } | MappingBacking::Hugetlb { mappable, .. } => {
                Some(mappable)
            }
            MappingBacking::CopyOnWriteFile { .. } | MappingBacking::Private => None,
        }
    }

    /// Returns the offset within the [`mappable`](Self::mappable) backing
    /// object, or 0 if there is none.
    pub fn file_offset(&self) -> u64 {
        match self {
            MappingBacking::File { file_offset, .. }
            | MappingBacking::Hugetlb { file_offset, .. } => *file_offset,
            MappingBacking::CopyOnWriteFile { .. } | MappingBacking::Private => 0,
        }
    }

    /// Returns whether the mapping's contents live only in one mapper's
    /// address space (anonymous memory or a copy-on-write file), so it cannot
    /// be shared with a second mapper.
    pub fn is_private(&self) -> bool {
        matches!(
            self,
            MappingBacking::CopyOnWriteFile { .. } | MappingBacking::Private
        )
    }

    /// Slices this backing from `full` to a contained subrange `sub`.
    ///
    /// Fails if splitting would discard private (anonymous or copy-on-write)
    /// pages or overflow the file offset.
    pub(crate) fn slice_to(&self, full: MemoryRange, sub: MemoryRange) -> anyhow::Result<Self> {
        assert!(full.contains(&sub));
        match self {
            MappingBacking::File {
                mappable,
                file_offset,
            } => Ok(MappingBacking::File {
                mappable: mappable.clone(),
                file_offset: file_offset
                    .checked_add(sub.start() - full.start())
                    .ok_or_else(|| {
                        anyhow::anyhow!("file offset overflow when splitting mapping")
                    })?,
            }),
            MappingBacking::Private
            | MappingBacking::CopyOnWriteFile { .. }
            | MappingBacking::Hugetlb { .. } => {
                if sub == full {
                    Ok(self.clone())
                } else {
                    anyhow::bail!("cannot split a private or hugetlb mapping")
                }
            }
        }
    }
}

/// Host-memory policy for a mapping, applied to the mapped VA range after the
/// backing is established. Independent of how the mapping is backed, so it
/// lives here rather than on [`MappingBacking`].
///
/// There is deliberately no `Default` impl: the correct policy is
/// context-sensitive (guest RAM wants THP enabled, device memory does not), so
/// an implicit fallback would silently do the wrong thing. Use [`MemoryPolicy::none`]
/// when no special policy is desired, or construct the struct explicitly.
#[derive(Debug, Copy, Clone, MeshPayload)]
pub struct MemoryPolicy {
    /// Host NUMA node to strictly bind the mapping to (Linux `mbind(MPOL_BIND)`,
    /// Windows `MemExtendedParameterNumaNode`). `None` means OS default.
    pub numa_node: Option<u32>,
    /// Whether the range is advised as Transparent Huge Page eligible (Linux
    /// `madvise(MADV_HUGEPAGE)`).
    pub transparent_hugepages: bool,
    /// Whether this range is populated eagerly at build time (prefetch). On
    /// Windows this selects the *eager* soft-large-page path: the range is
    /// mapped read-write and its large pages are built up front by the
    /// build-time populate, with its first-fault windows pre-marked attempted
    /// (rather than the lazy deferred-protect, fault-time path).
    pub prefetch: bool,
}

impl MemoryPolicy {
    /// Returns a policy that requests no special host-memory placement: no NUMA
    /// binding (OS default placement) and no Transparent Huge Page advice.
    ///
    /// This may be the right choice for mappings that are not guest RAM, such
    /// as device memory. Guest RAM should instead construct the policy
    /// explicitly so that THP eligibility is a deliberate decision.
    pub fn none() -> Self {
        Self {
            numa_node: None,
            transparent_hugepages: false,
            prefetch: false,
        }
    }
}

/// The mapping parameters.
#[derive(Debug, MeshPayload, Clone)]
pub struct MappingParams {
    /// The memory range for the mapping.
    pub range: MemoryRange,
    /// Committed plug state for an ordinary RAM view when reclaim is enabled.
    /// Replayed with the normal mapping message, including on the first lazy fault.
    pub(crate) ram: Option<RamPlugState>,
    /// How the mapping is backed by host memory.
    pub backing: MappingBacking,
    /// Whether to map the memory as writable.
    pub writable: bool,
    /// The type of memory being mapped.
    ///
    /// [`MappingType::Ram`] mappings are exposed via
    /// [`GuestMemorySharing`](guestmem::GuestMemorySharing) so that external
    /// consumers (vhost-user backends, etc.) can share the backing memory.
    pub mapping_type: MappingType,
    /// Host-memory policy (NUMA node binding, THP eligibility).
    pub policy: MemoryPolicy,
}

impl MappingParams {
    /// Validates that this mapping supports overlapping replacement and partial
    /// unmaps (shared, file-backed `MappingType::Device` memory only).
    fn ensure_supports_overlap(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.mapping_type == MappingType::Device
                && matches!(self.backing, MappingBacking::File { .. })
                && self.ram.is_none()
                && !self.policy.transparent_hugepages,
            "overlapping mappings and partial unmaps are only supported for shared device memory"
        );
        Ok(())
    }

    /// Slices this mapping to a contained subrange `sub`.
    pub(crate) fn slice_to(&self, sub: MemoryRange) -> anyhow::Result<Self> {
        if sub != self.range {
            self.ensure_supports_overlap()?;
        }
        Ok(Self {
            range: sub,
            ram: self.ram.clone(),
            backing: self.backing.slice_to(self.range, sub)?,
            writable: self.writable,
            mapping_type: self.mapping_type,
            policy: self.policy,
        })
    }
}

/// Error from a failed VA mapping operation.
#[derive(Debug, Error)]
#[error("failed to map {range}")]
pub struct MappingError {
    /// The GPA range that failed to map.
    pub range: MemoryRange,
    /// The underlying OS error.
    #[source]
    pub error: std::io::Error,
}

impl MappingError {
    pub(crate) fn new(range: MemoryRange, error: std::io::Error) -> Self {
        Self { range, error }
    }
}

struct Mappers {
    mappers: Slab<MapperComm>,
}

struct MapperComm {
    req_send: mesh::Sender<MapperRequest>,
    eager: bool,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub struct MapperId(pub(crate) usize);

/// A request to a VA mapper.
#[derive(Debug, MeshPayload)]
pub enum MapperRequest {
    /// Map the specified mapping and respond with success/failure.
    /// Used by the eager path (`add_mapping`).
    MapEager(Rpc<MappingParams, Result<(), RemoteError>>),
    /// Map the specified mapping (fire-and-forget).
    /// Used by the lazy path (`send_mappings`). The mapper task wakes
    /// any pending waiters after processing.
    MapLazy(MappingParams),
    /// There is no mapping for the specified range. The mapper task
    /// wakes waiters with a failure.
    NoMapping(MemoryRange),
    /// Unmap the specified range and send a response when it's done.
    Unmap(Rpc<MemoryRange, ()>),
    /// Keep the VA mapped. On unplug, acknowledge only after existing cached readers drain.
    SetRamPlugged(Rpc<(MemoryRange, bool), ()>),
    /// Refuse if any block is pinned; otherwise prevent new pins until commit or abort.
    PrepareUnplug(Rpc<MemoryRange, bool>),
    /// Reopen only blocks that were plugged before prepare.
    AbortUnplug(Rpc<MemoryRange, ()>),
    /// Decommit a revoked range in this mapper's private mapping.
    DiscardPrivateRam(FailableRpc<MemoryRange, ()>),
    /// Mark this mapper as eager and respond when done. Sent after all
    /// replay `MapEager` Rpcs have completed, so the mapper task
    /// processes it after all replays.
    SetEager(Rpc<(), ()>),
}

impl MappingManagerTask {
    fn new(fault_recv: mesh::Receiver<(MapperId, MemoryRange)>, supports_reclaim: bool) -> Self {
        Self {
            mappers: Mappers {
                mappers: Slab::new(),
            },
            mappings: Vec::new(),
            fault_recv: fault_recv.fuse(),
            supports_reclaim,
        }
    }

    async fn run(&mut self, req_recv: &mut mesh::Receiver<MappingRequest>) {
        loop {
            let req = futures::select! {
                req = req_recv.next().fuse() => {
                    let Some(req) = req else { break };
                    req
                }
                (id, range) = self.fault_recv.select_next_some() => {
                    self.send_mappings(id, range);
                    continue;
                }
            };
            match req {
                MappingRequest::AddMapper(rpc) => {
                    rpc.handle_failable(async |params: AddMapperParams| {
                        // Private memory keeps its contents in a single
                        // mapper's address space: anonymous memory has no
                        // backing fd to share, and the writes to a
                        // copy-on-write view never reach its file. A second
                        // mapper would get its own incoherent copy, so private
                        // RAM requires at most one mapper. Reject a new mapper
                        // if private memory is already present; the reverse
                        // direction (private RAM added later) is enforced in
                        // `add_mapping`.
                        if !self.mappers.mappers.is_empty() && self.has_private_mapping() {
                            return Err(MappingError::new(
                                MemoryRange::EMPTY,
                                std::io::Error::other(
                                    "cannot add a second mapper while private memory is present",
                                ),
                            ));
                        }
                        self.add_mapper(params.send, params.eager).await
                    })
                    .await
                }
                MappingRequest::RemoveMapper(id) => {
                    self.remove_mapper(id);
                }
                MappingRequest::UpgradeToEager(rpc) => {
                    rpc.handle_failable(async |id| self.upgrade_to_eager(id).await)
                        .await
                }
                MappingRequest::AddMapping(rpc) => {
                    rpc.handle_failable(async |params| self.add_mapping(params).await)
                        .await
                }
                MappingRequest::RemoveMappings(rpc) => {
                    rpc.handle_failable(async |range| self.remove_mappings(range).await)
                        .await
                }
                MappingRequest::PlugDynamicRam(rpc) => {
                    rpc.handle_failable(async |range| self.set_ram_plugged(range, true).await)
                        .await
                }
                MappingRequest::RevokeDynamicRam(rpc) => {
                    rpc.handle(async |range| self.revoke_dynamic_ram(range).await)
                        .await
                }
                MappingRequest::DiscardPrivateRam(rpc) => {
                    rpc.handle_failable(async |range| {
                        anyhow::ensure!(
                            self.mappers.mappers.len() == 1,
                            "private RAM discard requires exactly one mapper"
                        );
                        let send = self
                            .mappers
                            .mappers
                            .iter()
                            .next()
                            .unwrap()
                            .1
                            .req_send
                            .clone();
                        self.with_fault_progress(async move {
                            send.call_failable(MapperRequest::DiscardPrivateRam, range)
                                .await?;
                            Ok::<_, anyhow::Error>(())
                        })
                        .await
                    })
                    .await
                }
                MappingRequest::GetDmaTargetMappings(rpc) => rpc.handle_failable_sync(|()| {
                    anyhow::ensure!(!self.supports_reclaim, "cannot export reclaimable RAM");
                    Ok::<_, anyhow::Error>(self.get_dma_target_mappings())
                }),
                MappingRequest::Inspect(deferred) => deferred.inspect(&mut *self),
            }
        }
    }

    /// Structural requests remain serialized on their original channel, while
    /// readers can still resolve faults during an RCU retirement.
    async fn with_fault_progress<F: Future>(&mut self, future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        loop {
            futures::select! {
                result = future.as_mut().fuse() => return result,
                (id, range) = self.fault_recv.select_next_some() => {
                    self.send_mappings(id, range);
                }
            }
        }
    }

    async fn add_mapper(
        &mut self,
        req_send: mesh::Sender<MapperRequest>,
        eager: bool,
    ) -> Result<MapperId, MappingError> {
        let id = self.mappers.mappers.insert(MapperComm { req_send, eager });
        let mapper_id = MapperId(id);
        tracing::debug!(?id, eager, "adding mapper");

        if eager {
            // Replay all existing mappings to the new eager mapper.
            let mut failed = None;
            for mapping in &mut self.mappings {
                match self.mappers.mappers[id]
                    .req_send
                    .call(MapperRequest::MapEager, mapping.params.clone())
                    .await
                {
                    Ok(Ok(())) => {
                        mapping.active_mappers.push(mapper_id);
                    }
                    Ok(Err(e)) => {
                        failed = Some(MappingError::new(
                            mapping.params.range,
                            std::io::Error::other(e),
                        ));
                        break;
                    }
                    Err(_) => {
                        failed = Some(MappingError::new(
                            MemoryRange::EMPTY,
                            std::io::Error::other("mapper gone during replay"),
                        ));
                        break;
                    }
                }
            }
            if let Some(err) = failed {
                self.remove_mapper(mapper_id);
                return Err(err);
            }
        }

        Ok(mapper_id)
    }

    fn set_replay_plugged(&mut self, range: MemoryRange, plugged: bool) {
        for mapping in &mut self.mappings {
            let overlap = mapping.params.range.intersection(&range);
            if let Some(ram) = &mut mapping.params.ram
                && !overlap.is_empty()
            {
                ram.set_plugged(overlap, plugged);
            }
        }
    }

    async fn set_ram_plugged(&mut self, range: MemoryRange, plugged: bool) -> anyhow::Result<()> {
        let acks = join_all(self.mappers.mappers.iter().map(|(_, m)| {
            m.req_send
                .call(MapperRequest::SetRamPlugged, (range, plugged))
        }))
        .map(|results| results.into_iter().collect::<Result<(), _>>());
        if plugged {
            // Plug does not wait for readers. Keep faults queued and the old
            // replay state intact until every mapper has acknowledged.
            acks.await?;
            self.set_replay_plugged(range, true);
        } else {
            // An existing reader may need to fault before it can drain. Close
            // replay first so a fault cannot install a still-plugged view.
            self.set_replay_plugged(range, false);
            self.with_fault_progress(acks).await?;
        }
        Ok(())
    }

    async fn revoke_dynamic_ram(&mut self, range: MemoryRange) -> Result<(), RamError> {
        // Prepare/abort only inspect local pins: neither waits for readers. Do
        // not install a new lazy view from the old snapshot between the two.
        // Ask every live mapper, not just the current mapping's active list:
        // best-effort structural unmap is not proof a disconnected peer retired
        // its old view. Without an acknowledgement it isn't safe to discard.
        let prepare = join_all(
            self.mappers
                .mappers
                .iter()
                .map(|(_, m)| m.req_send.call(MapperRequest::PrepareUnplug, range)),
        )
        .await;
        let prepared = prepare
            .into_iter()
            .try_fold(true, |all, result| result.map(|ready| all && ready));
        let error = match prepared {
            Ok(true) => {
                // Registration is serialized here: a new mapper will start
                // with the committed range unplugged.
                return self
                    .set_ram_plugged(range, false)
                    .await
                    .map_err(RamError::failed);
            }
            Ok(false) => RamError::Busy,
            Err(error) => RamError::failed(error),
        };
        // No storage has been discarded. Restore every reachable mapper,
        // even if another mapper disconnected after receiving prepare.
        let abort = join_all(
            self.mappers
                .mappers
                .iter()
                .map(|(_, m)| m.req_send.call(MapperRequest::AbortUnplug, range)),
        )
        .await;
        for result in abort {
            result.map_err(RamError::failed)?;
        }
        Err(error)
    }

    fn remove_mapper(&mut self, id: MapperId) {
        tracing::debug!(?id, "removing mapper");
        self.mappers.mappers.remove(id.0);
        for mapping in &mut self.mappings {
            mapping.active_mappers.retain(|m| m != &id);
        }
    }

    /// Upgrade a mapper from lazy to eager: mark it eager and replay all
    /// existing mappings. On failure, the mapper stays lazy.
    async fn upgrade_to_eager(&mut self, id: MapperId) -> Result<(), MappingError> {
        let mapper = &mut self.mappers.mappers[id.0];
        if mapper.eager {
            return Ok(()); // already eager
        }
        // Mark eager on the manager side first so new add_mapping calls
        // will push to this mapper. The mapper task itself isn't marked
        // eager until SetEager is processed (after all replays succeed).
        //
        // This is safe because the manager task processes requests
        // sequentially — no concurrent add_mapping can run while this
        // method is executing. If the upgrade fails, we roll back
        // `mapper.eager` to `false` before returning.
        mapper.eager = true;
        tracing::debug!(?id, "upgrading mapper to eager");

        let mut failed = None;
        for mapping in &mut self.mappings {
            // Skip mappings already established by lazy resolution.
            if mapping.active_mappers.contains(&id) {
                continue;
            }
            match self.mappers.mappers[id.0]
                .req_send
                .call(MapperRequest::MapEager, mapping.params.clone())
                .await
            {
                Ok(Ok(())) => {
                    mapping.active_mappers.push(id);
                }
                Ok(Err(e)) => {
                    failed = Some(MappingError::new(
                        mapping.params.range,
                        std::io::Error::other(e),
                    ));
                    break;
                }
                Err(_) => {
                    failed = Some(MappingError::new(
                        MemoryRange::EMPTY,
                        std::io::Error::other("mapper gone during eager upgrade"),
                    ));
                    break;
                }
            }
        }

        if let Some(err) = failed {
            // Roll back: unmark eager so future add_mapping calls don't
            // push to this mapper. Keep successfully-replayed entries in
            // active_mappers so the mapper gets Unmap when those mappings
            // are removed (the VA space already has them mapped).
            self.mappers.mappers[id.0].eager = false;
            return Err(err);
        }

        // Tell the mapper task to mark itself eager. Since the mapper task
        // processes messages sequentially, this runs after all the MapEager
        // replays above.
        self.mappers.mappers[id.0]
            .req_send
            .call(MapperRequest::SetEager, ())
            .await
            .ok();

        Ok(())
    }

    /// Handle a lazy mapper's on-demand request for mappings covering `range`.
    ///
    /// Finds all mappings that overlap the requested range and sends them
    /// to the mapper via fire-and-forget `MapLazy` messages. Gaps send
    /// `NoMapping` so the mapper task can wake waiters with failure.
    fn send_mappings(&mut self, id: MapperId, mut range: MemoryRange) {
        let Some(mapper) = self.mappers.mappers.get(id.0) else {
            tracing::debug!(?id, "ignoring fault from removed mapper");
            return;
        };
        let send = mapper.req_send.clone();
        while !range.is_empty() {
            // Find the next mapping that overlaps range.
            let (this_end, params) = if let Some(mapping) = self
                .mappings
                .iter_mut()
                .filter(|mapping| mapping.params.range.overlaps(&range))
                .min_by_key(|mapping| mapping.params.range.start())
            {
                if mapping.params.range.start() <= range.start() {
                    if !mapping.active_mappers.contains(&id) {
                        mapping.active_mappers.push(id);
                    }
                    // The next mapping overlaps with the start of our range.
                    (
                        mapping.params.range.end().min(range.end()),
                        Some(mapping.params.clone()),
                    )
                } else {
                    // There's a gap before the next mapping.
                    (mapping.params.range.start(), None)
                }
            } else {
                // No matching mappings, consume the rest of the range.
                (range.end(), None)
            };
            let this_range = MemoryRange::new(range.start()..this_end);
            let req = if let Some(params) = params {
                tracing::debug!(range = %this_range, full_range = %params.range, "sending lazy mapping");
                MapperRequest::MapLazy(params)
            } else {
                tracing::debug!(range = %this_range, "no mapping for range");
                MapperRequest::NoMapping(this_range)
            };
            send.send(req);
            range = MemoryRange::new(this_end..range.end());
        }
    }

    /// Computes the uncovered gaps and overlapping old slices of `self.mappings`
    /// within `range` so a failed eager update can roll back succeeded mappers
    /// in place without exposing unmapped holes on previously backed pages.
    fn rollback_plan(&self, range: MemoryRange) -> (Vec<MemoryRange>, Vec<MappingParams>) {
        let mut overlaps: Vec<MappingParams> = self
            .mappings
            .iter()
            .filter(|m| m.params.range.overlaps(&range))
            .map(|m| {
                let start = m.params.range.start().max(range.start());
                let end = m.params.range.end().min(range.end());
                m.params
                    .slice_to(MemoryRange::new(start..end))
                    .expect("rollback slice validated before mutation")
            })
            .collect();
        overlaps.sort_by_key(|m| m.range.start());

        let mut gaps = Vec::new();
        let mut cursor = range.start();
        for overlap in &overlaps {
            if cursor < overlap.range.start() {
                gaps.push(MemoryRange::new(cursor..overlap.range.start()));
            }
            cursor = cursor.max(overlap.range.end());
        }
        if cursor < range.end() {
            gaps.push(MemoryRange::new(cursor..range.end()));
        }
        (gaps, overlaps)
    }

    async fn add_mapping(&mut self, params: MappingParams) -> anyhow::Result<()> {
        tracing::debug!(range = %params.range, "adding mapping");

        // Private memory (anonymous or copy-on-write) lives in a single
        // mapper's address space, so it requires at most one mapper. Reject
        // adding private RAM (e.g. via hotplug) while more than one mapper is
        // present.
        if params.backing.is_private() && self.mappers.mappers.len() > 1 {
            anyhow::bail!("cannot add private memory while multiple mappers are present");
        }

        // Overlapping replacement is only supported for shared device memory
        // (`MappingType::Device`). Pre-validate every overlapped mapping and
        // split before mutating any mapper.
        for mapping in &self.mappings {
            if !mapping.params.range.overlaps(&params.range) {
                continue;
            }
            params.ensure_supports_overlap()?;
            mapping.params.ensure_supports_overlap()?;
            if mapping.params.range.start() < params.range.start() {
                mapping.params.slice_to(MemoryRange::new(
                    mapping.params.range.start()..params.range.start(),
                ))?;
            }
            if mapping.params.range.end() > params.range.end() {
                mapping.params.slice_to(MemoryRange::new(
                    params.range.end()..mapping.params.range.end(),
                ))?;
            }
        }

        // Push to eager mappers only. Lazy mappers will request on demand (and
        // any lazy mappers with stale overlapped views are invalidated below).
        let eager_mappers: Vec<(MapperId, mesh::Sender<MapperRequest>)> = self
            .mappers
            .mappers
            .iter()
            .filter(|(_, m)| m.eager)
            .map(|(i, m)| (MapperId(i), m.req_send.clone()))
            .collect();

        let mut active_mappers = Vec::new();
        for (id, send) in eager_mappers {
            let map_params = params.clone();
            match self
                .with_fault_progress(
                    async move { send.call(MapperRequest::MapEager, map_params).await },
                )
                .await
            {
                Ok(Ok(())) => {
                    active_mappers.push(id);
                }
                Ok(Err(e)) => {
                    // Roll back mappers that already succeeded: restore
                    // `old_slices` in place first (no unmapped hole on
                    // previously backed pages), then unmap any newly added
                    // uncovered gaps. On Windows, the failing mapper `id`
                    // already restored its overlapped shared section views
                    // under its write lock. On Unix, a late `mmap(MAP_FIXED)`
                    // failure can discard overlapped VMAs and `VaMapper` keeps
                    // `cacheable = false`, so re-map `old_slices` on `id` too.
                    let (gaps, old_slices) = self.rollback_plan(params.range);
                    #[cfg(unix)]
                    let failing_mapper = (!old_slices.is_empty()).then_some(id);
                    #[cfg(not(unix))]
                    let failing_mapper = None;
                    for (rollback_id, unmap_gaps) in active_mappers
                        .iter()
                        .copied()
                        .map(|id| (id, true))
                        .chain(failing_mapper.map(|id| (id, false)))
                    {
                        let Some(mapper) = self.mappers.mappers.get(rollback_id.0) else {
                            continue;
                        };
                        let send = mapper.req_send.clone();
                        for slice in &old_slices {
                            let send = send.clone();
                            let slice = slice.clone();
                            match self
                                .with_fault_progress(async move {
                                    send.call(MapperRequest::MapEager, slice).await
                                })
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    panic!(
                                        "cannot recover: failed to restore previous mapping during rollback: {err}"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = &err as &dyn std::error::Error,
                                        "mapper dropped restore during rollback"
                                    );
                                }
                            }
                        }
                        if unmap_gaps {
                            for &gap in &gaps {
                                let send = send.clone();
                                if let Err(err) = self
                                    .with_fault_progress(async move {
                                        send.call(MapperRequest::Unmap, gap).await
                                    })
                                    .await
                                {
                                    tracing::warn!(
                                        error = &err as &dyn std::error::Error,
                                        "mapper dropped unmap during rollback"
                                    );
                                }
                            }
                        }
                    }
                    return Err(e.into());
                }
                Err(_) => {
                    // Mapper gone, skip. VaMapper::drop sends RemoveMapper
                    // which cleans up the stale entry.
                    tracing::debug!(?id, "mapper gone during add_mapping");
                }
            }
        }

        // Split any existing mappings overlapped by `params.range` and collect
        // lazy mappers that must have the overwritten range invalidated.
        let mut survivors = Vec::new();
        let mut affected_lazy = Vec::new();
        for mapping in self
            .mappings
            .extract_if(.., |m| m.params.range.overlaps(&params.range))
        {
            for &id in &mapping.active_mappers {
                if self
                    .mappers
                    .mappers
                    .get(id.0)
                    .is_some_and(|mapper| !mapper.eager)
                {
                    affected_lazy.push(id);
                }
            }
            if mapping.params.range.start() < params.range.start() {
                survivors.push(Mapping {
                    params: mapping
                        .params
                        .slice_to(MemoryRange::new(
                            mapping.params.range.start()..params.range.start(),
                        ))
                        .expect("left split validated above"),
                    active_mappers: mapping.active_mappers.clone(),
                });
            }
            if mapping.params.range.end() > params.range.end() {
                survivors.push(Mapping {
                    params: mapping
                        .params
                        .slice_to(MemoryRange::new(
                            params.range.end()..mapping.params.range.end(),
                        ))
                        .expect("right split validated above"),
                    active_mappers: mapping.active_mappers,
                });
            }
        }
        self.mappings.extend(survivors);

        // Invalidate affected lazy mappers before publishing the replacement
        // into `self.mappings`, so a lazy fault on `params.range` during RCU
        // drain cannot mark the replacement active while VaMapper drops the
        // `MapLazy` request.
        affected_lazy.sort();
        affected_lazy.dedup();
        if !affected_lazy.is_empty() {
            let invalidation = self.mappers.invalidate(&affected_lazy, params.range);
            self.with_fault_progress(invalidation).await;
        }

        self.mappings.push(Mapping {
            params,
            active_mappers,
        });
        Ok(())
    }

    /// Returns true if any current mapping is backed by private memory.
    fn has_private_mapping(&self) -> bool {
        self.mappings.iter().any(|m| m.params.backing.is_private())
    }

    fn get_dma_target_mappings(&self) -> Vec<MappingParams> {
        self.mappings
            .iter()
            // Only shared file-backed RAM can be shared with other processes;
            // private RAM (anonymous or copy-on-write) has no fd that would
            // share its contents.
            .filter(|m| {
                m.params.mapping_type == MappingType::Ram && m.params.backing.mappable().is_some()
            })
            .map(|m| m.params.clone())
            .collect()
    }

    async fn remove_mappings(&mut self, range: MemoryRange) -> anyhow::Result<()> {
        if range.is_empty() {
            return Ok(());
        }
        // Pre-validate that any partially overlapped mappings can be split
        // before mutating state or notifying mappers.
        for mapping in &self.mappings {
            if !mapping.params.range.overlaps(&range) {
                continue;
            }
            if mapping.params.range.start() < range.start() {
                mapping.params.slice_to(MemoryRange::new(
                    mapping.params.range.start()..range.start(),
                ))?;
            }
            if mapping.params.range.end() > range.end() {
                mapping
                    .params
                    .slice_to(MemoryRange::new(range.end()..mapping.params.range.end()))?;
            }
        }

        let mut survivors = Vec::new();
        let mut mappers = Vec::new();
        for mapping in self
            .mappings
            .extract_if(.., |m| m.params.range.overlaps(&range))
        {
            tracing::debug!(
                mapping_range = %mapping.params.range,
                unmap_range = %range,
                "removing mapping"
            );
            mappers.extend_from_slice(&mapping.active_mappers);
            if mapping.params.range.start() < range.start() {
                survivors.push(Mapping {
                    params: mapping
                        .params
                        .slice_to(MemoryRange::new(
                            mapping.params.range.start()..range.start(),
                        ))
                        .expect("left split validated above"),
                    active_mappers: mapping.active_mappers.clone(),
                });
            }
            if mapping.params.range.end() > range.end() {
                survivors.push(Mapping {
                    params: mapping
                        .params
                        .slice_to(MemoryRange::new(range.end()..mapping.params.range.end()))
                        .expect("right split validated above"),
                    active_mappers: mapping.active_mappers,
                });
            }
        }
        self.mappings.extend(survivors);
        mappers.sort();
        mappers.dedup();
        if !mappers.is_empty() {
            let invalidation = self.mappers.invalidate(&mappers, range);
            self.with_fault_progress(invalidation).await;
        }
        Ok(())
    }
}

impl Mappers {
    fn invalidate(&self, ids: &[MapperId], range: MemoryRange) -> impl Future<Output = ()> + use<> {
        tracing::debug!(mapper_count = ids.len(), %range, "sending invalidations");
        let senders: Vec<_> = ids
            .iter()
            .map(|&MapperId(i)| self.mappers[i].req_send.clone())
            .collect();
        async move {
            join_all(senders.into_iter().map(async |send| {
                if let Err(err) = send.call(MapperRequest::Unmap, range).await {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "mapper dropped invalidate request"
                    );
                }
            }))
            .await;
        }
    }
}

/// Implements [`ProvideShareableRegions`] by querying the
/// [`MappingManager`] for DMA-target mappings. Used by `VaMapper`'s
/// `sharing()` implementation.
pub(crate) struct DmaRegionProvider {
    pub req_send: mesh::Sender<MappingRequest>,
}

impl ProvideShareableRegions for DmaRegionProvider {
    async fn get_regions(&self) -> Result<Vec<ShareableRegion>, guestmem::ShareableRegionError> {
        let mappings = self
            .req_send
            .call_failable(MappingRequest::GetDmaTargetMappings, ())
            .await?;

        Ok(mappings
            .into_iter()
            .filter_map(|m| {
                let mappable = m.backing.mappable()?;
                Some(ShareableRegion {
                    guest_address: m.range.start(),
                    size: m.range.len(),
                    file: mappable.inner_arc(),
                    file_offset: m.backing.file_offset(),
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::region_manager::MappingType;
    use guestmem::AccessType;
    use guestmem::GuestMemory;
    use guestmem::GuestMemoryAccess;
    use guestmem::ProvideShareableRegions;
    use guestmem::cached::with_access;
    use memory_range::MemoryRange;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;

    #[pal_async::async_test]
    async fn test_dma_target_regions_returned(spawn: impl Spawn) {
        let mm = MappingManager::new_without_primary(&spawn, 0x200000, None);
        let client = mm.client().clone();

        let ram: Mappable = sparse_mmap::alloc_shared_memory(0x100000, "test-ram")
            .unwrap()
            .into();
        let device: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test-dev")
            .unwrap()
            .into();

        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x100000),
                backing: MappingBacking::File {
                    mappable: ram,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0x100000..0x101000),
                backing: MappingBacking::File {
                    mappable: device,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        let provider = DmaRegionProvider {
            req_send: client.req_send.clone(),
        };
        let regions = provider.get_regions().await.unwrap();

        // Only the DMA-target mapping should appear.
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].guest_address, 0);
        assert_eq!(regions[0].size, 0x100000);
        assert_eq!(regions[0].file_offset, 0);
    }

    #[pal_async::async_test]
    async fn test_no_dma_targets_returns_empty(spawn: impl Spawn) {
        let mm = MappingManager::new_without_primary(&spawn, 0x100000, None);
        let client = mm.client().clone();

        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();

        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x1000),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        let provider = DmaRegionProvider {
            req_send: client.req_send.clone(),
        };
        let regions = provider.get_regions().await.unwrap();
        assert!(regions.is_empty());
    }

    /// A copy-on-write mapping keeps its written pages in one mapper's address
    /// space, so, like private memory, it is never offered as a shareable
    /// region, and it allows at most one mapper.
    #[pal_async::async_test]
    async fn test_copy_on_write_mapping_is_private(spawn: impl Spawn) {
        const SIZE: u64 = 0x10000;
        let file = tempfile::tempfile().unwrap();
        file.set_len(SIZE).unwrap();
        let mappable: Mappable = sparse_mmap::new_mappable_from_file_copy_on_write(&file)
            .unwrap()
            .into();
        let params = MappingParams {
            range: MemoryRange::new(0..SIZE),
            backing: MappingBacking::CopyOnWriteFile {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Ram,
            policy: MemoryPolicy::none(),
            ram: None,
        };

        let mm = MappingManager::new_without_primary(&spawn, SIZE, None);
        let req_send = mm.client().req_send.clone();
        mm.client().add_mapping(params.clone()).await.unwrap();

        let provider = DmaRegionProvider {
            req_send: req_send.clone(),
        };
        assert!(provider.get_regions().await.unwrap().is_empty());

        // The first mapper registers, but a second one is refused.
        let new_lazy_mapper = || {
            VaMapper::new(
                req_send.clone(),
                mm.client().fault_send.clone(),
                SIZE,
                None,
                None,
                VaMapperConfig {
                    eager: false,
                    role: MapperRole::Secondary,
                    supports_locking: true,
                    supports_reclaim: false,
                },
            )
        };
        let _first = new_lazy_mapper().await.unwrap();
        assert!(matches!(
            new_lazy_mapper().await,
            Err(VaMapperError::Registration(_))
        ));

        // Nor can the mapping be added while two mappers are present.
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);
        let (send1, _recv1) = mesh::channel();
        task.add_mapper(send1, false).await.unwrap();
        let (send2, _recv2) = mesh::channel();
        task.add_mapper(send2, false).await.unwrap();
        assert!(task.add_mapping(params).await.is_err());
        assert!(task.mappings.is_empty());
    }

    /// Helper: create a MappingManagerTask and add a mapping.
    async fn task_with_mapping() -> (MappingManagerTask, MappingParams) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x10000, "test")
            .unwrap()
            .into();
        let params = MappingParams {
            range: MemoryRange::new(0..0x10000),
            backing: MappingBacking::File {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Ram,
            policy: MemoryPolicy::none(),
            ram: None,
        };
        task.add_mapping(params.clone()).await.unwrap();
        (task, params)
    }

    /// Helper: add a mapper to a task and collect the MapEager/MapLazy messages
    /// it receives.
    async fn add_mapper_and_drain(
        task: &mut MappingManagerTask,
        eager: bool,
    ) -> (MapperId, Vec<MapperRequest>) {
        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, eager).await.unwrap();
        // Drain all pending messages.
        let mut msgs = Vec::new();
        while let Ok(msg) = recv.try_recv() {
            msgs.push(msg);
        }
        (id, msgs)
    }

    #[pal_async::async_test]
    async fn test_eager_mapper_gets_replay(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        let (send, mut recv) = mesh::channel();
        // add_mapper for eager blocks on the MapEager Rpc, so drive both
        // concurrently.
        let (id, _) = futures::join!(task.add_mapper(send, true), async {
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => {
                    let (params, rpc) = rpc.split();
                    assert_eq!(params.range, MemoryRange::new(0..0x10000));
                    rpc.complete(Ok(()));
                }
                other => panic!("expected MapEager, got {other:?}"),
            }
        });
        let _ = id;
    }

    #[pal_async::async_test]
    async fn test_lazy_mapper_no_replay(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        let (_id, msgs) = add_mapper_and_drain(&mut task, false).await;

        // Lazy mapper should receive no messages on creation.
        assert!(msgs.is_empty(), "lazy mapper should not get replay");
    }

    #[pal_async::async_test]
    async fn test_add_mapping_pushes_only_to_eager(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);

        // Add one eager and one lazy mapper.
        let (eager_send, mut eager_recv) = mesh::channel();
        let _eager_id = task.add_mapper(eager_send, true).await.unwrap();

        let (lazy_send, mut lazy_recv) = mesh::channel();
        let _lazy_id = task.add_mapper(lazy_send, false).await.unwrap();

        // Add a mapping.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();
        let params = MappingParams {
            range: MemoryRange::new(0..0x1000),
            backing: MappingBacking::File {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
            ram: None,
        };

        // The eager mapper needs to respond to the MapEager Rpc.
        let add_future = task.add_mapping(params);
        // Drive the add_mapping by responding to the eager mapper's Rpc.
        let (add_result, _) = futures::join!(add_future, async {
            let msg = eager_recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager, got {other:?}"),
            }
        });
        add_result.unwrap();

        // Lazy mapper should have received nothing.
        assert!(
            lazy_recv.try_recv().is_err(),
            "lazy mapper should not be notified on add_mapping"
        );
    }

    #[pal_async::async_test]
    async fn test_upgrade_to_eager_replays(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        // Add a lazy mapper — no replay.
        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, false).await.unwrap();
        assert!(
            recv.try_recv().is_err(),
            "lazy mapper should not get replay"
        );

        // Upgrade to eager — should replay existing mappings.
        let upgrade_future = task.upgrade_to_eager(id);
        let (result, _) = futures::join!(upgrade_future, async {
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => {
                    let (params, rpc) = rpc.split();
                    assert_eq!(params.range, MemoryRange::new(0..0x10000));
                    rpc.complete(Ok(()));
                }
                other => panic!("expected MapEager during upgrade, got {other:?}"),
            }
            // Respond to the SetEager RPC.
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::SetEager(rpc) => rpc.complete(()),
                other => panic!("expected SetEager, got {other:?}"),
            }
        });
        result.unwrap();

        // Verify the mapper is now marked eager.
        assert!(task.mappers.mappers[id.0].eager);
    }

    #[pal_async::async_test]
    async fn test_upgrade_already_eager_is_noop(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        // Add an eager mapper (responds to replay).
        let (send, mut recv) = mesh::channel();
        let upgrade_future = task.add_mapper(send, true);
        let (id, _) = futures::join!(upgrade_future, async {
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager, got {other:?}"),
            }
        });
        let id = id.unwrap();

        // Upgrade again — should be a no-op, no messages sent.
        task.upgrade_to_eager(id).await.unwrap();
        assert!(
            recv.try_recv().is_err(),
            "upgrade of already-eager mapper should send nothing"
        );
    }

    #[pal_async::async_test]
    async fn test_after_upgrade_new_mappings_are_pushed(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);

        // Add a lazy mapper.
        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, false).await.unwrap();

        // Upgrade to eager (no existing mappings, so no replay, but SetEager
        // is still sent as an RPC).
        let upgrade_future = task.upgrade_to_eager(id);
        let (result, _) = futures::join!(upgrade_future, async {
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::SetEager(rpc) => rpc.complete(()),
                other => panic!("expected SetEager, got {other:?}"),
            }
        });
        result.unwrap();

        // Now add a mapping — should be pushed to the upgraded mapper.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();
        let params = MappingParams {
            range: MemoryRange::new(0..0x1000),
            backing: MappingBacking::File {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
            ram: None,
        };

        let add_future = task.add_mapping(params);
        let (result, _) = futures::join!(add_future, async {
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager after upgrade, got {other:?}"),
            }
        });
        result.unwrap();
    }

    #[pal_async::async_test]
    async fn test_send_mappings_for_lazy(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        // Add a lazy mapper.
        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, false).await.unwrap();

        // Request mappings for the range (simulates page fault path).
        task.send_mappings(id, MemoryRange::new(0..0x10000));

        // Should receive a MapLazy.
        let msg = recv.recv().await.unwrap();
        match msg {
            MapperRequest::MapLazy(params) => {
                assert_eq!(params.range, MemoryRange::new(0..0x10000));
            }
            other => panic!("expected MapLazy, got {other:?}"),
        }
    }

    #[pal_async::async_test]
    async fn test_send_mappings_gap_sends_no_mapping(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, false).await.unwrap();

        // Request a range that is partially unmapped (0x10000..0x20000 has no mapping).
        task.send_mappings(id, MemoryRange::new(0x10000..0x20000));

        let msg = recv.recv().await.unwrap();
        match msg {
            MapperRequest::NoMapping(range) => {
                assert_eq!(range, MemoryRange::new(0x10000..0x20000));
            }
            other => panic!("expected NoMapping, got {other:?}"),
        }
    }

    #[pal_async::async_test]
    async fn test_remove_mapping_invalidates_both_eager_and_lazy(_spawn: impl Spawn) {
        let (mut task, _params) = task_with_mapping().await;

        // Add eager mapper (responds to replay).
        let (eager_send, mut eager_recv) = mesh::channel();
        let add_future = task.add_mapper(eager_send, true);
        let (_eager_id, _) = futures::join!(add_future, async {
            let msg = eager_recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager, got {other:?}"),
            }
        });

        // Add lazy mapper and fault in the mapping.
        let (lazy_send, mut lazy_recv) = mesh::channel();
        let lazy_id = task.add_mapper(lazy_send, false).await.unwrap();
        task.send_mappings(lazy_id, MemoryRange::new(0..0x10000));
        // Consume the MapLazy.
        let _ = lazy_recv.recv().await.unwrap();

        // Remove the mapping — both should get Unmap.
        let remove_future = task.remove_mappings(MemoryRange::new(0..0x10000));
        let (remove_result, _, _) = futures::join!(
            remove_future,
            async {
                let msg = eager_recv.recv().await.unwrap();
                match msg {
                    MapperRequest::Unmap(rpc) => {
                        let (range, rpc) = rpc.split();
                        assert_eq!(range, MemoryRange::new(0..0x10000));
                        rpc.complete(());
                    }
                    other => panic!("expected Unmap for eager, got {other:?}"),
                }
            },
            async {
                let msg = lazy_recv.recv().await.unwrap();
                match msg {
                    MapperRequest::Unmap(rpc) => {
                        let (range, rpc) = rpc.split();
                        assert_eq!(range, MemoryRange::new(0..0x10000));
                        rpc.complete(());
                    }
                    other => panic!("expected Unmap for lazy, got {other:?}"),
                }
            }
        );
        remove_result.unwrap();
    }

    /// Helper: create a task with two mappings for rollback tests.
    async fn task_with_two_mappings() -> MappingManagerTask {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);
        for (start, end) in [(0u64, 0x10000u64), (0x10000, 0x20000)] {
            let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x10000, "test")
                .unwrap()
                .into();
            task.add_mapping(MappingParams {
                range: MemoryRange::new(start..end),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();
        }
        task
    }

    #[pal_async::async_test]
    async fn test_add_eager_mapper_rollback_on_replay_failure(_spawn: impl Spawn) {
        let mut task = task_with_two_mappings().await;

        // Create a mapper that succeeds on the first mapping but fails
        // on the second.
        let (send, mut recv) = mesh::channel();
        let add_future = task.add_mapper(send, true);
        let (result, _) = futures::join!(add_future, async {
            // First MapEager: succeed.
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager #1, got {other:?}"),
            }
            // Second MapEager: fail.
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => {
                    rpc.complete(Err(RemoteError::new(std::io::Error::other(
                        "simulated failure",
                    ))));
                }
                other => panic!("expected MapEager #2, got {other:?}"),
            }
        });

        // add_mapper should return an error.
        assert!(result.is_err());

        // The mapper should have been removed from the slab.
        assert_eq!(task.mappers.mappers.len(), 0);

        // The first mapping's active_mappers should have been cleaned up.
        for mapping in &task.mappings {
            assert!(
                mapping.active_mappers.is_empty(),
                "active_mappers should be empty after rollback, got {:?} for {}",
                mapping.active_mappers,
                mapping.params.range
            );
        }

        // Behavioral check: adding another eager mapper should succeed and
        // replay both mappings cleanly (no stale state from failed mapper).
        let (send2, mut recv2) = mesh::channel();
        let add_future2 = task.add_mapper(send2, true);
        let (result2, _) = futures::join!(add_future2, async {
            for _ in 0..2 {
                let msg = recv2.recv().await.unwrap();
                match msg {
                    MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                    other => panic!("expected MapEager during second add, got {other:?}"),
                }
            }
        });
        assert!(result2.is_ok());
    }

    #[pal_async::async_test]
    async fn test_add_mapping_rollback_on_eager_failure(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);

        // Add two eager mappers.
        let (send1, mut recv1) = mesh::channel();
        let _id1 = task.add_mapper(send1, true).await.unwrap();

        let (send2, mut recv2) = mesh::channel();
        let _id2 = task.add_mapper(send2, true).await.unwrap();

        // Add a mapping. Mapper 1 succeeds, mapper 2 fails.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();
        let params = MappingParams {
            range: MemoryRange::new(0..0x1000),
            backing: MappingBacking::File {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
            ram: None,
        };

        let add_future = task.add_mapping(params);
        let (result, _, _) = futures::join!(
            add_future,
            async {
                // Mapper 1: succeed.
                let msg = recv1.recv().await.unwrap();
                match msg {
                    MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                    other => panic!("expected MapEager, got {other:?}"),
                }
                // Mapper 1 should then receive an Unmap (rollback).
                let msg = recv1.recv().await.unwrap();
                match msg {
                    MapperRequest::Unmap(rpc) => {
                        let (range, rpc) = rpc.split();
                        assert_eq!(range, MemoryRange::new(0..0x1000));
                        rpc.complete(());
                    }
                    other => panic!("expected Unmap rollback, got {other:?}"),
                }
            },
            async {
                // Mapper 2: fail.
                let msg = recv2.recv().await.unwrap();
                match msg {
                    MapperRequest::MapEager(rpc) => {
                        rpc.complete(Err(RemoteError::new(std::io::Error::other(
                            "simulated failure",
                        ))));
                    }
                    other => panic!("expected MapEager, got {other:?}"),
                }
            }
        );

        // add_mapping should return an error.
        assert!(result.is_err());

        // The mapping should not have been added.
        assert!(task.mappings.is_empty());
    }

    #[pal_async::async_test]
    async fn test_upgrade_to_eager_rollback_on_failure(_spawn: impl Spawn) {
        let mut task = task_with_two_mappings().await;

        // Add a lazy mapper.
        let (send, mut recv) = mesh::channel();
        let id = task.add_mapper(send, false).await.unwrap();
        assert!(!task.mappers.mappers[id.0].eager);

        // Upgrade: succeed on first mapping, fail on second.
        let upgrade_future = task.upgrade_to_eager(id);
        let (result, _) = futures::join!(upgrade_future, async {
            // First MapEager: succeed.
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                other => panic!("expected MapEager #1, got {other:?}"),
            }
            // Second MapEager: fail.
            let msg = recv.recv().await.unwrap();
            match msg {
                MapperRequest::MapEager(rpc) => {
                    rpc.complete(Err(RemoteError::new(std::io::Error::other(
                        "simulated failure",
                    ))));
                }
                other => panic!("expected MapEager #2, got {other:?}"),
            }
        });

        // upgrade_to_eager should return an error.
        assert!(result.is_err());

        // The mapper should still be lazy (rolled back).
        assert!(!task.mappers.mappers[id.0].eager);

        // The first mapping should still have this mapper in active_mappers
        // (it was successfully replayed), so it will get Unmap when that
        // mapping is removed.
        assert!(
            task.mappings[0].active_mappers.contains(&id),
            "first mapping should retain mapper in active_mappers"
        );
        assert!(
            !task.mappings[1].active_mappers.contains(&id),
            "second mapping should not have mapper (replay failed)"
        );

        // The mapper should still be in the slab (not removed, just stayed lazy).
        assert!(task.mappers.mappers.contains(id.0));

        // Behavioral check: a subsequent add_mapping should NOT push to
        // this mapper (it's still lazy).
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();
        task.add_mapping(MappingParams {
            range: MemoryRange::new(0x20000..0x21000),
            backing: MappingBacking::File {
                mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
            ram: None,
        })
        .await
        .unwrap();

        // The lazy mapper should have received nothing.
        assert!(
            recv.try_recv().is_err(),
            "lazy mapper should not receive add_mapping push after failed upgrade"
        );
    }

    #[pal_async::async_test]
    async fn test_eager_page_fault_fails_immediately(_spawn: impl Spawn) {
        use super::super::va_mapper::VaMapper;

        // Create a VaMapper directly, manually driving the AddMapper RPC.
        let (req_send, mut req_recv) = mesh::channel::<MappingRequest>();
        let mapper_future = VaMapper::new(
            req_send,
            mesh::mpsc_channel().0,
            0x10000,
            None,
            None,
            VaMapperConfig {
                eager: true,
                role: MapperRole::Primary {
                    supports_memory_fault_resolution: false,
                },
                supports_locking: true,
                supports_reclaim: false,
            },
        );
        let (mapper, _) = futures::join!(mapper_future, async {
            let msg = req_recv.recv().await.unwrap();
            match msg {
                MappingRequest::AddMapper(rpc) => {
                    rpc.handle_failable_sync(|params| {
                        assert!(params.eager);
                        Ok::<_, MappingError>(MapperId(0))
                    });
                }
                _ => panic!("expected AddMapper"),
            }
        });
        let mapper = mapper.unwrap();
        assert!(mapper.is_eager());

        // No mappings have been established, so a page fault on a
        // file-backed address should fail immediately rather than
        // trying to request the mapping lazily.
        let action = mapper.page_fault(0x1000, 0x1000, false, false);
        assert!(
            matches!(action, guestmem::PageFaultAction::Fail(_)),
            "eager mapper should fail page faults on unmapped file-backed ranges"
        );
    }

    #[pal_async::async_test]
    async fn test_va_mapper_drop_removes_mapper(_spawn: impl Spawn) {
        use super::super::va_mapper::VaMapper;

        let (req_send, mut req_recv) = mesh::channel::<MappingRequest>();
        let mapper_future = VaMapper::new(
            req_send,
            mesh::mpsc_channel().0,
            0x10000,
            None,
            None,
            VaMapperConfig {
                eager: true,
                role: MapperRole::Primary {
                    supports_memory_fault_resolution: false,
                },
                supports_locking: true,
                supports_reclaim: false,
            },
        );
        let (mapper, mapper_req_send) = futures::join!(mapper_future, async {
            let msg = req_recv.recv().await.unwrap();
            match msg {
                MappingRequest::AddMapper(rpc) => {
                    let (params, rpc) = rpc.split();
                    assert!(params.eager);
                    rpc.complete(Ok(MapperId(7)));
                    params.send
                }
                _ => panic!("expected AddMapper"),
            }
        });
        drop(mapper.unwrap());

        match req_recv.recv().await.unwrap() {
            MappingRequest::RemoveMapper(id) => assert_eq!(id, MapperId(7)),
            _ => panic!("expected RemoveMapper"),
        }

        // In production, MappingManagerTask::remove_mapper drops this sender.
        // Do the same here so the mapper thread can exit.
        drop(mapper_req_send);
    }

    #[pal_async::async_test]
    async fn test_lazy_page_fault_requests_mapping(spawn: impl Spawn) {
        let _ = spawn;
        let (manager_thread, manager_driver) =
            pal_async::DefaultPool::spawn_on_thread("mapping-manager-test");
        let mm = MappingManager::new_without_primary(&manager_driver, 0x10000, None);
        let client = mm.client().clone();

        // Add a mapping so the lazy mapper can find it.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x10000, "test")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x10000),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        // Create a lazy mapper.
        let mapper = client.new_mapper(false).await.unwrap();
        assert!(!mapper.is_eager());

        // page_fault calls block_on(request_mapping(...)), which blocks the
        // calling thread. The MappingManager task is running on its own pool
        // thread, so it can still serve faults while this test thread is
        // blocked here.
        let action = mapper.page_fault(0x1000, 0x1000, false, false);
        assert!(
            matches!(action, guestmem::PageFaultAction::Retry),
            "lazy mapper should request mapping on page fault and succeed"
        );

        drop(mapper);
        drop(client);
        drop(mm);
        drop(manager_driver);
        manager_thread.join().unwrap();
    }

    /// Tests that creating an eager mapper succeeds even when mappings
    /// already exist (the mapper thread must be running to service the
    /// replay RPCs during AddMapper).
    #[pal_async::async_test]
    async fn test_eager_mapper_with_existing_mappings(spawn: impl Spawn) {
        let _ = spawn;
        let (manager_thread, manager_driver) =
            pal_async::DefaultPool::spawn_on_thread("mapping-manager-test");
        let mm = MappingManager::new_without_primary(&manager_driver, 0x10000, None);
        let client = mm.client().clone();

        // Add a mapping while no mappers exist — it is stored for replay.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x10000, "test")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x10000),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        // Create an eager mapper. The mapper thread must be spawned before
        // the AddMapper RPC so it can respond to replay MapEager RPCs.
        let mapper = client.new_mapper(true).await.unwrap();
        assert!(mapper.is_eager());

        drop(mapper);
        drop(client);
        drop(mm);
        drop(manager_driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn test_new_mapper_upgrades_cached_lazy_to_eager(spawn: impl Spawn) {
        let _ = spawn;
        let (manager_thread, manager_driver) =
            pal_async::DefaultPool::spawn_on_thread("mapping-manager-test");
        let mm = MappingManager::new_without_primary(&manager_driver, 0x20000, None);
        let client = mm.client().clone();

        // Add a mapping first so replay has something to push.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x10000, "test")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x10000),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        // Create a lazy mapper first — this gets cached.
        let lazy = client.new_mapper(false).await.unwrap();
        assert!(!lazy.is_eager());

        // Now request an eager mapper — should upgrade the cached lazy one.
        let eager = client.new_mapper(true).await.unwrap();

        // They should be the same Arc (same underlying mapper).
        assert!(Arc::ptr_eq(&lazy, &eager));

        // Queue one more eager mapping. The manager sends SetEager before
        // returning from the upgrade RPC, and this MapEager is queued after
        // that, so a successful add_mapping means the mapper thread has
        // processed SetEager.
        let mappable: Mappable = sparse_mmap::alloc_shared_memory(0x1000, "test")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0x10000..0x11000),
                backing: MappingBacking::File {
                    mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
                ram: None,
            })
            .await
            .unwrap();

        // The mapper is now observably eager.
        assert!(eager.is_eager());

        drop(eager);
        drop(lazy);
        drop(client);
        drop(mm);
        drop(manager_driver);
        manager_thread.join().unwrap();
    }

    fn test_mapping(start: u64, writable: bool) -> MappingParams {
        MappingParams {
            range: MemoryRange::new(start..start + 4096),
            backing: MappingBacking::File {
                mappable: sparse_mmap::alloc_shared_memory(4096, "cached-mapping-test")
                    .unwrap()
                    .into(),
                file_offset: 0,
            },
            writable,
            mapping_type: MappingType::Ram,
            policy: MemoryPolicy::none(),
            ram: None,
        }
    }

    fn reclaim_manager(spawn: impl Spawn) -> MappingManager {
        MappingManager::new_bare(
            spawn,
            0x10000,
            None,
            &MappingManagerConfig {
                supports_locking: true,
                supports_reclaim: true,
                supports_memory_fault_resolution: false,
            },
        )
    }

    async fn add_test_ram(client: &MappingManagerClient, range: MemoryRange, granule: u64) {
        let file: Mappable = sparse_mmap::alloc_shared_memory(range.len() as usize, "test-ram")
            .unwrap()
            .into();
        for start in (range.start()..range.end()).step_by(4096) {
            let view = MemoryRange::new(start..start + 4096);
            client
                .add_mapping(MappingParams {
                    range: view,
                    backing: MappingBacking::File {
                        mappable: file.clone(),
                        file_offset: start - range.start(),
                    },
                    writable: true,
                    mapping_type: MappingType::Ram,
                    policy: MemoryPolicy::none(),
                    ram: Some(RamPlugState::new(view, granule, false)),
                })
                .await
                .unwrap();
        }
    }

    #[pal_async::async_test]
    async fn pin_fault_before_registration_uses_new_backing(spawn: impl Spawn) {
        let manager = reclaim_manager(&spawn);
        let mut client = manager.client().clone();
        let (intercept, mut faults) = mesh::mpsc_channel();
        let forward = std::mem::replace(&mut client.fault_send, intercept);
        let mapper = client.new_mapper(false).await.unwrap();
        let memory = GuestMemory::new("pin-fault", mapper);
        let (send, recv) = mesh::oneshot();
        let locker = std::thread::spawn(move || {
            send.send(memory.lock_kernel_gpns(AccessType::Read, &[0]));
        });

        // Hold the lazy fault until the initially unknown GPA has become a
        // plugged RAM view. A pin that had already elected not to track this
        // GPA would pass its subsequent VA probe, but not block unplug.
        let fault = faults.recv().await.unwrap();
        let range = MemoryRange::new(0..4096);
        assert_eq!(fault.1, range);
        add_test_ram(&client, range, 4096).await;
        client.plug_dynamic_ram(range).await.unwrap();
        forward.send(fault);
        let pin = recv.await.unwrap().unwrap();
        locker.join().unwrap();
        assert!(matches!(
            client.revoke_dynamic_ram(range).await,
            Err(RamError::Busy)
        ));
        drop(pin);
        client.revoke_dynamic_ram(range).await.unwrap();
    }

    #[pal_async::async_test]
    async fn plug_replay_requires_all_mapper_acknowledgements(_spawn: impl Spawn) {
        for acknowledged in [false, true] {
            let (fault_send, fault_recv) = mesh::mpsc_channel();
            let mut task = MappingManagerTask::new(fault_recv, true);
            let mut mapping = test_mapping(0, true);
            let range = mapping.range;
            mapping.ram = Some(RamPlugState::new(range, 4096, false));
            task.add_mapping(mapping).await.unwrap();

            let (send, mut lazy) = mesh::channel();
            let id = task.add_mapper(send, false).await.unwrap();
            let (send, mut peer) = mesh::channel();
            task.add_mapper(send, false).await.unwrap();
            let (request, mut requests) = mesh::mpsc_channel();
            let mut actor = std::pin::pin!(task.run(&mut requests));
            let result = request.call_failable(MappingRequest::PlugDynamicRam, range);
            assert!(futures::poll!(actor.as_mut()).is_pending());
            let MapperRequest::SetRamPlugged(rpc) = lazy.try_recv().unwrap() else {
                panic!("expected plug notification");
            };
            rpc.complete(());
            let MapperRequest::SetRamPlugged(last_ack) = peer.try_recv().unwrap() else {
                panic!("expected plug notification");
            };

            // The lazy mapper has no view yet. Its first fault must not get
            // ahead of the outstanding acknowledgement, in either direction.
            fault_send.send((id, range));
            assert!(futures::poll!(actor.as_mut()).is_pending());
            assert!(matches!(lazy.try_recv(), Err(mesh::TryRecvError::Empty)));
            if acknowledged {
                last_ack.complete(());
            } else {
                drop(last_ack);
            }
            assert!(futures::poll!(actor.as_mut()).is_pending());
            assert_eq!(result.await.is_ok(), acknowledged);
            let MapperRequest::MapLazy(params) = lazy.try_recv().unwrap() else {
                panic!("expected lazy fault replay");
            };
            assert_eq!(params.ram.unwrap().is_plugged(range.start()), acknowledged);

            let (send, mut eager) = mesh::channel();
            let join = request.call_failable(
                MappingRequest::AddMapper,
                AddMapperParams { send, eager: true },
            );
            assert!(futures::poll!(actor.as_mut()).is_pending());
            let MapperRequest::MapEager(rpc) = eager.try_recv().unwrap() else {
                panic!("expected eager replay");
            };
            assert_eq!(
                rpc.input().ram.as_ref().unwrap().is_plugged(range.start()),
                acknowledged
            );
            rpc.complete(Ok(()));
            assert!(futures::poll!(actor.as_mut()).is_pending());
            join.await.unwrap();
        }
    }

    #[pal_async::async_test]
    async fn unconfirmed_view_retirement_cannot_authorize_reclaim(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, true);
        let (send, mut recv) = mesh::channel();
        let mapper = task.add_mapper(send, false).await.unwrap();
        let mut mapping = test_mapping(0, true);
        let range = mapping.range;
        mapping.ram = Some(RamPlugState::new(range, 4096, false));
        task.add_mapping(mapping).await.unwrap();
        task.send_mappings(mapper, range);
        assert!(matches!(
            recv.recv().await.unwrap(),
            MapperRequest::MapLazy(_)
        ));
        drop(recv);
        task.remove_mappings(range).await.unwrap();
        let (send, mut live) = mesh::channel();
        task.add_mapper(send, false).await.unwrap();
        let (result, ()) =
            futures::join!(async move { task.revoke_dynamic_ram(range).await }, async {
                let MapperRequest::PrepareUnplug(rpc) = live.recv().await.unwrap() else {
                    panic!("expected prepare");
                };
                rpc.handle_sync(|_| true);
                let MapperRequest::AbortUnplug(rpc) = live.recv().await.unwrap() else {
                    panic!("a lost peer must not strand prepared views");
                };
                rpc.handle_sync(|_| ());
            });
        assert!(matches!(result, Err(RamError::Failed(_))));
    }

    #[pal_async::async_test]
    async fn range_withdrawal_spans_backings_and_preserves_neighbors(spawn: impl Spawn) {
        let manager = reclaim_manager(&spawn);
        let client = manager.client();
        let mapper = client.new_mapper(true).await.unwrap();
        let device = MappingParams {
            mapping_type: MappingType::Device,
            ..test_mapping(0, true)
        };
        client.add_mapping(device).await.unwrap();
        assert!(mapper.sharing().is_none());
        let provider = DmaRegionProvider {
            req_send: client.req_send.clone(),
        };
        let memory = GuestMemory::new("backing-registration", mapper.clone());
        const GRANULE: u64 = 8192;
        // The first half of a granule is installed already plugged; the
        // second half lives in a separate file with two more granules.
        let mut first = test_mapping(GRANULE, true);
        first.ram = Some(RamPlugState::new(first.range, GRANULE, true));
        client.add_mapping(first).await.unwrap();
        let pin = memory.lock_user_gpns(AccessType::Read, &[2, 2]).unwrap();
        let second = MemoryRange::new(GRANULE + 4096..4 * GRANULE);
        add_test_ram(client, second, GRANULE).await;
        let span = MemoryRange::new(GRANULE..3 * GRANULE);
        let clipped = MemoryRange::new(second.start()..2 * GRANULE);
        client.plug_dynamic_ram(clipped).await.unwrap();
        // Closing only this view's half of a granule leaves the neighboring
        // boot view open and doesn't wait for its pin.
        client.revoke_dynamic_ram(clipped).await.unwrap();
        assert!(memory.lock_user_gpns(AccessType::Read, &[2]).is_ok());
        assert!(memory.lock_user_gpns(AccessType::Read, &[3]).is_err());
        assert!(matches!(
            client
                .revoke_dynamic_ram(MemoryRange::new(GRANULE..2 * GRANULE))
                .await,
            Err(RamError::Busy)
        ));
        client.plug_dynamic_ram(clipped).await.unwrap();
        let neighbor = MemoryRange::new(3 * GRANULE..4 * GRANULE);
        client.plug_dynamic_ram(neighbor).await.unwrap();
        assert!(!mapper.lock_kernel_gpns(&[0, 0]).unwrap());
        assert!(mapper.sharing().is_none());
        assert!(provider.get_regions().await.is_err());
        let late = client.new_uncached_eager_mapper().await.unwrap();
        let late = GuestMemory::new("late", late);
        assert!(matches!(
            client.revoke_dynamic_ram(span).await,
            Err(RamError::Busy)
        ));
        for memory in [&memory, &late] {
            assert!(memory.lock_user_gpns(AccessType::Read, &[2, 3]).is_ok());
            assert!(memory.lock_user_gpns(AccessType::Read, &[4]).is_err());
        }
        drop(pin);
        client.revoke_dynamic_ram(span).await.unwrap();
        for gpn in [2, 3, 4] {
            assert!(late.lock_user_gpns(AccessType::Read, &[gpn]).is_err());
        }
        assert!(late.lock_user_gpns(AccessType::Read, &[6]).is_ok());
        client.plug_dynamic_ram(span).await.unwrap();
        assert!(late.lock_user_gpns(AccessType::Read, &[2, 3, 4]).is_ok());
    }

    #[pal_async::async_test]
    async fn page_locks_do_not_wait_for_memory_owner(_spawn: impl Spawn) {
        let (thread, driver) = pal_async::DefaultPool::spawn_on_thread("lock-owner");
        let range = MemoryRange::new(0..4096);
        let manager = reclaim_manager(&driver);
        let client = manager.client().clone();
        add_test_ram(&client, range, 4096).await;
        client.plug_dynamic_ram(range).await.unwrap();
        let mapper = client.new_mapper(true).await.unwrap();
        let memory = GuestMemory::new("local-lock-test", mapper.clone());
        let (entered_send, entered_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        driver
            .spawn("stalled-owner", async move {
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
            })
            .detach();
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let (done_send, done_recv) = mpsc::channel();
        let locker = std::thread::spawn(move || {
            for kernel in [false, true] {
                if kernel {
                    drop(memory.lock_kernel_gpns(AccessType::Read, &[0]).unwrap());
                } else {
                    drop(memory.lock_user_gpns(AccessType::Read, &[0]).unwrap());
                }
            }
            done_send.send(()).unwrap();
        });
        let completed = done_recv.recv_timeout(Duration::from_secs(5));
        release_send.send(()).unwrap();
        locker.join().unwrap();
        completed.expect("page lock/unlock waited for the owner executor");
        client.revoke_dynamic_ram(range).await.unwrap();
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn cache_revocation_retains_va_and_drains_readers(_spawn: impl Spawn) {
        let (thread, driver) = pal_async::DefaultPool::spawn_on_thread("cache-readiness");
        let range = MemoryRange::new(0..8192);
        let manager = reclaim_manager(&driver);
        let client = manager.client().clone();
        let mapper = client.new_mapper(false).await.unwrap();
        add_test_ram(&client, range, 4096).await;
        client.plug_dynamic_ram(range).await.unwrap();
        let memory = GuestMemory::new("cache-readiness", mapper.clone());
        memory.write_plain(0, &123u64).unwrap();
        let mut cache = memory.cache_range(0, 64);
        let (entered_send, entered_recv) = mpsc::channel();
        let (closed_send, closed_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader_mapper = mapper.clone();
        let reader_memory = memory.clone();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while reader_mapper.refresh_cache(scope, 0, 8).is_some() {
                    assert!(Instant::now() < deadline, "cache admission stayed open");
                    std::thread::yield_now();
                }
                // This other view of the same backing is first installed *during*
                // retirement. Its VA still works, but it must not admit a pin.
                assert_eq!(reader_memory.read_plain::<u64>(4096).unwrap(), 0);
                assert!(
                    reader_memory
                        .lock_user_gpns(AccessType::Read, &[1])
                        .is_err()
                );
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                closed_send.send(()).unwrap();
                release_recv.recv().unwrap();
            });
            cache
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let revoke_client = client.clone();
        let (done_send, done_recv) = mpsc::channel();
        let revoke = std::thread::spawn(move || {
            futures::executor::block_on(revoke_client.revoke_dynamic_ram(range)).unwrap();
            done_send.send(()).unwrap();
        });
        closed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            done_recv.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        release_send.send(()).unwrap();
        let mut cache = reader.join().unwrap();
        done_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        revoke.join().unwrap();
        assert!(with_access(|scope| mapper.refresh_cache(scope, 0, 8)).is_none());
        with_access(|scope| {
            cache.access(scope).write_plain(0, &456u64).unwrap();
        });
        assert_eq!(memory.read_plain::<u64>(0).unwrap(), 456);
        client.plug_dynamic_ram(range).await.unwrap();
        assert!(with_access(|scope| mapper.refresh_cache(scope, 0, 8)).is_some());
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 456));
        drop(cache);
        drop(memory);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn joining_mapper_replays_committed_ram_state(_spawn: impl Spawn) {
        let (thread, driver) = pal_async::DefaultPool::spawn_on_thread("cache-replay");
        let range = MemoryRange::new(0..12288);
        let manager = reclaim_manager(&driver);
        let client = manager.client().clone();
        let first = client.new_mapper(true).await.unwrap();
        add_test_ram(&client, range, 4096).await;
        client.plug_dynamic_ram(range).await.unwrap();
        client
            .revoke_dynamic_ram(MemoryRange::new(4096..8192))
            .await
            .unwrap();
        let mapper = client.new_uncached_eager_mapper().await.unwrap();
        let memory = GuestMemory::new("cache-replay", mapper.clone());
        for (start, ready) in [(0, true), (4096, false), (8192, true)] {
            assert_eq!(
                with_access(|scope| mapper.refresh_cache(scope, start, 8)).is_some(),
                ready
            );
            assert_eq!(
                memory
                    .lock_user_gpns(AccessType::Read, &[start / 4096])
                    .is_ok(),
                ready
            );
            memory.write_plain(start, &42u64).unwrap();
        }
        assert!(with_access(|scope| mapper.refresh_cache(scope, 4095, 2)).is_none());
        drop(memory);
        drop(mapper);
        drop(first);
        drop(client);
        drop(manager);
        drop(driver);
        thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn closed_fault_channel_keeps_metadata_requests_alive(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);
        let (send, mut recv) = mesh::mpsc_channel();
        let mut actor = std::pin::pin!(task.run(&mut recv));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        futures::join!(actor, async move {
            let regions = send
                .call_failable(MappingRequest::GetDmaTargetMappings, ())
                .await
                .unwrap();
            assert!(regions.is_empty());
            drop(send);
        });
    }

    #[pal_async::async_test]
    async fn failed_registration_does_not_wait_for_unrelated_readers(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use guestmem::cached::with_access;
        use std::sync::mpsc;
        use std::time::Duration;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("failed-mapper-registration");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();
        client
            .add_mapping(MappingParams {
                backing: MappingBacking::Private,
                ..test_mapping(0, true)
            })
            .await
            .unwrap();
        let mapper = client.new_mapper(true).await.unwrap();
        let memory = GuestMemory::new("held-reader", mapper.clone());
        let mut cache = memory.cache_range(0, 64);
        let (entered_send, entered_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0);
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
            });
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let request = client.req_send.clone();
        let faults = client.fault_send.clone();
        let (done_send, done_recv) = mpsc::channel();
        let registration = std::thread::spawn(move || {
            let result = futures::executor::block_on(VaMapper::new(
                request,
                faults,
                0x10000,
                None,
                None,
                VaMapperConfig {
                    eager: true,
                    role: MapperRole::Secondary,
                    supports_locking: true,
                    supports_reclaim: false,
                },
            ));
            done_send.send(result.is_err()).unwrap();
        });
        let result = done_recv.recv_timeout(Duration::from_secs(2));
        release_send.send(()).unwrap();
        reader.join().unwrap();
        registration.join().unwrap();
        drop(memory);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
        assert!(
            matches!(result, Ok(true)),
            "failed mapper waited for an unrelated RCU reader: {result:?}"
        );
    }

    #[pal_async::async_test]
    async fn cached_reader_faults_unrelated_range_during_retirement(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use guestmem::cached::with_access;
        use std::sync::mpsc;
        use std::time::Duration;
        use std::time::Instant;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("cached-mapping-manager");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();
        client.add_mapping(test_mapping(0, true)).await.unwrap();
        client.add_mapping(test_mapping(4096, true)).await.unwrap();
        client.add_mapping(test_mapping(8192, true)).await.unwrap();
        let mapper = client.new_mapper(false).await.unwrap();
        let memory = GuestMemory::new("cached-lazy", mapper.clone());
        memory.write_plain(0, &123u64).unwrap();
        assert!(with_access(|scope| mapper
            .refresh_cache(scope, 0, 8)
            .is_some()));
        assert!(with_access(|scope| mapper
            .refresh_cache(scope, 4096, 8)
            .is_none()));
        let mut cache = memory.cache_range(0, 64);
        let (entered_send, entered_recv) = mpsc::channel();
        let (reader_send, reader_recv) = mpsc::channel();
        let reader_mapper = mapper.clone();
        let reader_memory = memory.clone();
        let reader = std::thread::spawn(move || {
            let mut cold = reader_memory.cache_range(4096, 8);
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while reader_mapper.refresh_cache(scope, 0, 8).is_some() {
                    assert!(
                        Instant::now() < deadline,
                        "retirement did not close admission"
                    );
                    std::thread::yield_now();
                }
                // Both actors must service this fault while waiting for the
                // current reader to stop using the unrelated old mapping.
                assert_eq!(cold.access(scope).read_plain::<u64>(0).unwrap(), 0);
                assert_eq!(cold.access(scope).read_plain::<u64>(0).unwrap(), 0);
                assert_eq!(reader_memory.read_plain::<u64>(8192).unwrap(), 0);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            });
            reader_send.send(()).unwrap();
            cache
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let (removed_send, removed_recv) = mpsc::channel();
        let removal_client = client.clone();
        let removal = std::thread::spawn(move || {
            futures::executor::block_on(removal_client.remove_mappings(MemoryRange::new(0..4096)))
                .unwrap();
            removed_send.send(()).unwrap();
        });
        reader_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut cache = reader.join().unwrap();
        removed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        removal.join().unwrap();
        assert!(memory.read_plain::<u64>(0).is_err());
        assert_eq!(memory.read_plain::<u64>(4096).unwrap(), 0);

        client.add_mapping(test_mapping(0, true)).await.unwrap();
        memory.write_plain(0, &456u64).unwrap();
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 456));
        drop(cache);
        drop(memory);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn manager_disconnect_drains_cached_readers_but_not_page_pins(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use guestmem::cached::with_access;
        use std::sync::mpsc;
        use std::time::Duration;
        use std::time::Instant;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("cached-mapper-disconnect");
        let (req_send, mut req_recv) = mesh::mpsc_channel();
        let (fault_send, fault_recv) = mesh::mpsc_channel();
        let (stop_send, stop_recv) = mesh::oneshot::<()>();
        driver
            .spawn("disconnectable-manager", async move {
                let mut task = MappingManagerTask::new(fault_recv, true);
                futures::select! {
                    _ = task.run(&mut req_recv).fuse() => {},
                    _ = stop_recv.fuse() => {},
                }
            })
            .detach();
        let client = MappingManagerClient {
            req_send,
            id: ObjectId::new(),
            max_addr: 0x10000,
            minimum_va_alignment: None,
            fault_send,
            supports_locking: true,
            supports_reclaim: true,
        };
        let range = MemoryRange::new(0..4096);
        add_test_ram(&client, range, 4096).await;
        client.plug_dynamic_ram(range).await.unwrap();
        let mapper = client.new_mapper(true).await.unwrap();
        let memory = GuestMemory::new("cached-disconnect", mapper.clone());
        let pin = memory.lock_user_gpns(AccessType::Read, &[0]).unwrap();
        memory.write_plain(0, &123u64).unwrap();
        let mut cache = memory.cache_range(0, 64);
        let (entered_send, entered_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                release_recv.recv().unwrap();
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            });
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        stop_send.send(());
        let deadline = Instant::now() + Duration::from_secs(5);
        while with_access(|scope| mapper.refresh_cache(scope, 0, 8).is_some()) {
            assert!(
                Instant::now() < deadline,
                "shutdown did not close admission"
            );
            std::thread::yield_now();
        }
        release_send.send(()).unwrap();
        reader.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while memory.read_plain::<u64>(0).is_ok() {
            assert!(Instant::now() < deadline, "shutdown did not unmap memory");
            std::thread::yield_now();
        }
        drop(pin);
        drop(memory);
        drop(mapper);
        drop(client);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn cached_ranges_respect_readonly_mappings_and_holes(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use guestmem::cached::with_access;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("cached-mapping-permissions");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();
        client.add_mapping(test_mapping(0, false)).await.unwrap();
        client.add_mapping(test_mapping(4096, true)).await.unwrap();
        let mapper = client.new_mapper(true).await.unwrap();
        let memory = GuestMemory::new("cached-permissions", mapper.clone());
        let ready = with_access(|scope| mapper.refresh_cache(scope, 0, 8192).unwrap().permissions);
        assert!(ready.read);
        assert!(!ready.write);
        let mut cache = memory.cache_range(0, 8192);
        with_access(|scope| {
            let access = cache.access(scope);
            assert_eq!(access.read_plain::<u64>(0).unwrap(), 0);
            assert!(access.write_plain(0, &99u64).is_err());
            access.write_plain(4096, &42u64).unwrap();
            assert_eq!(access.read_plain::<u64>(4096).unwrap(), 42);
        });
        assert!(with_access(|scope| mapper
            .refresh_cache(scope, 4096, 8192)
            .is_none()));
        let mut hole = memory.cache_range(4096, 8192);
        with_access(|scope| {
            let access = hole.access(scope);
            assert_eq!(access.read_plain::<u64>(0).unwrap(), 42);
            assert!(access.read_plain::<u64>(4096).is_err());
        });
        drop(hole);
        drop(cache);
        drop(memory);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn repeated_lazy_private_mapping_preserves_contents(_spawn: impl Spawn) {
        use guestmem::GuestMemory;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("cached-private-mapping");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();
        client
            .add_mapping(MappingParams {
                backing: MappingBacking::Private,
                ..test_mapping(0, true)
            })
            .await
            .unwrap();
        let mapper = client.new_mapper(false).await.unwrap();
        let memory = GuestMemory::new("private", mapper.clone());
        memory.write_plain(0, &123u64).unwrap();
        assert!(matches!(
            mapper.page_fault(0, 8, false, false),
            guestmem::PageFaultAction::Retry
        ));
        assert_eq!(memory.read_plain::<u64>(0).unwrap(), 123);
        drop(memory);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn overlapping_add_mapping_updates_eager_and_invalidates_lazy(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use sparse_mmap::SparseMapping;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("overlap-eager-lazy");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();

        let file_a = sparse_mmap::alloc_shared_memory(0x3000, "file-a").unwrap();
        let file_b = sparse_mmap::alloc_shared_memory(0x1000, "file-b").unwrap();
        {
            let tmp = SparseMapping::new(0x3000).unwrap();
            tmp.map_file(0, 0x3000, &file_a, 0, true).unwrap();
            for page in 0..3usize {
                tmp.write_at(page * 0x1000, &[0xA0 + page as u8; 8])
                    .unwrap();
            }
        }
        {
            let tmp = SparseMapping::new(0x1000).unwrap();
            tmp.map_file(0, 0x1000, &file_b, 0, true).unwrap();
            tmp.write_at(0, &[0xBB; 8]).unwrap();
        }

        let make_mapper = |eager: bool| {
            VaMapper::new(
                client.req_send.clone(),
                client.fault_send.clone(),
                0x10000,
                None,
                None,
                VaMapperConfig {
                    eager,
                    role: MapperRole::Secondary,
                    supports_locking: true,
                    supports_reclaim: false,
                },
            )
        };
        let eager = Arc::new(make_mapper(true).await.unwrap());
        let lazy = Arc::new(make_mapper(false).await.unwrap());
        let eager_mem = GuestMemory::new("eager", eager.clone());
        let lazy_mem = GuestMemory::new("lazy", lazy.clone());

        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x3000),
                ram: None,
                backing: MappingBacking::File {
                    mappable: file_a.into(),
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
            })
            .await
            .unwrap();

        // Fault all three pages into the lazy mapper.
        assert_eq!(lazy_mem.read_plain::<u8>(0).unwrap(), 0xA0);
        assert_eq!(lazy_mem.read_plain::<u8>(0x1000).unwrap(), 0xA1);
        assert_eq!(lazy_mem.read_plain::<u8>(0x2000).unwrap(), 0xA2);

        // Overwrite the middle page with file_b.
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0x1000..0x2000),
                ram: None,
                backing: MappingBacking::File {
                    mappable: file_b.into(),
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
            })
            .await
            .unwrap();

        for mem in [&eager_mem, &lazy_mem] {
            assert_eq!(mem.read_plain::<u8>(0).unwrap(), 0xA0);
            assert_eq!(mem.read_plain::<u8>(0x1000).unwrap(), 0xBB);
            assert_eq!(mem.read_plain::<u8>(0x2000).unwrap(), 0xA2);
        }

        // Partially unmap the first page of the remaining 0..0x1000 + 0x1000..0x2000.
        client
            .remove_mappings(MemoryRange::new(0x1000..0x2000))
            .await
            .unwrap();
        for mem in [&eager_mem, &lazy_mem] {
            assert_eq!(mem.read_plain::<u8>(0).unwrap(), 0xA0);
            assert!(mem.read_plain::<u8>(0x1000).is_err());
            assert_eq!(mem.read_plain::<u8>(0x2000).unwrap(), 0xA2);
        }

        drop(eager_mem);
        drop(lazy_mem);
        drop(eager);
        drop(lazy);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn overlapping_add_mapping_drains_cached_reader_with_fault_progress(_spawn: impl Spawn) {
        use guestmem::GuestMemory;
        use guestmem::cached::with_access;
        use std::sync::mpsc;
        use std::time::Duration;
        use std::time::Instant;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("overlap-cached-drain");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();

        let device_mapping = |start| MappingParams {
            mapping_type: MappingType::Device,
            ..test_mapping(start, true)
        };
        client.add_mapping(device_mapping(0)).await.unwrap();
        client.add_mapping(device_mapping(0x2000)).await.unwrap();

        let eager = Arc::new(
            VaMapper::new(
                client.req_send.clone(),
                client.fault_send.clone(),
                0x10000,
                None,
                None,
                VaMapperConfig {
                    eager: true,
                    role: MapperRole::Secondary,
                    supports_locking: true,
                    supports_reclaim: false,
                },
            )
            .await
            .unwrap(),
        );
        let lazy = Arc::new(
            VaMapper::new(
                client.req_send.clone(),
                client.fault_send.clone(),
                0x10000,
                None,
                None,
                VaMapperConfig {
                    eager: false,
                    role: MapperRole::Secondary,
                    supports_locking: true,
                    supports_reclaim: false,
                },
            )
            .await
            .unwrap(),
        );

        let eager_mem = GuestMemory::new("eager-cached", eager.clone());
        let lazy_mem = GuestMemory::new("lazy-fault", lazy.clone());
        eager_mem.write_plain(0, &111u64).unwrap();
        eager_mem.write_plain(0x2000, &222u64).unwrap();

        let mut cache = eager_mem.cache_range(0, 64);
        let (entered_send, entered_recv) = mpsc::channel();
        let (done_send, done_recv) = mpsc::channel();
        let reader_eager = eager.clone();
        let reader_lazy_mem = lazy_mem.clone();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 111);
                entered_send.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while reader_eager.refresh_cache(scope, 0, 8).is_some() {
                    assert!(
                        Instant::now() < deadline,
                        "overlapping replace did not close cache admission"
                    );
                    std::thread::yield_now();
                }
                // While the overlapping replace awaits RCU drain on `eager`,
                // unrelated lazy faults must still be serviced by the manager.
                assert_eq!(reader_lazy_mem.read_plain::<u64>(0x2000).unwrap(), 222);
                // The existing cached view must still read the old backing.
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 111);
            });
            done_send.send(()).unwrap();
            cache
        });

        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();

        let replacement = MappingParams {
            mapping_type: MappingType::Device,
            ..test_mapping(0, true)
        };
        let replace_client = client.clone();
        let (replaced_send, replaced_recv) = mpsc::channel();
        let replacer = std::thread::spawn(move || {
            futures::executor::block_on(replace_client.add_mapping(replacement)).unwrap();
            replaced_send.send(()).unwrap();
        });

        done_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut cache = reader.join().unwrap();
        replaced_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        replacer.join().unwrap();

        // New backing is fresh zeroed memory.
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));

        drop(cache);
        drop(eager_mem);
        drop(lazy_mem);
        drop(eager);
        drop(lazy);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn overlapping_add_mapping_rollback_restores_previous_slices(_spawn: impl Spawn) {
        let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);

        let (send1, mut recv1) = mesh::channel();
        let _id1 = task.add_mapper(send1, true).await.unwrap();
        let (send2, mut recv2) = mesh::channel();
        let _id2 = task.add_mapper(send2, true).await.unwrap();

        let orig_mappable: Mappable = sparse_mmap::alloc_shared_memory(0x2000, "orig")
            .unwrap()
            .into();
        let orig = MappingParams {
            range: MemoryRange::new(0..0x2000),
            ram: None,
            backing: MappingBacking::File {
                mappable: orig_mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
        };
        let (res, _, _) = futures::join!(
            task.add_mapping(orig),
            async {
                match recv1.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                    other => panic!("unexpected: {other:?}"),
                }
            },
            async {
                match recv2.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                    other => panic!("unexpected: {other:?}"),
                }
            }
        );
        res.unwrap();

        // Overlapping 0x1000..0x3000: mapper 1 succeeds, mapper 2 fails.
        // Rollback must restore old slice 0x1000..0x2000 in place first (no
        // unmapped hole on previously backed pages) and then unmap the newly
        // added gap 0x2000..0x3000 on mapper 1.
        let new_mappable: Mappable = sparse_mmap::alloc_shared_memory(0x2000, "new")
            .unwrap()
            .into();
        let replacement = MappingParams {
            range: MemoryRange::new(0x1000..0x3000),
            ram: None,
            backing: MappingBacking::File {
                mappable: new_mappable,
                file_offset: 0,
            },
            writable: true,
            mapping_type: MappingType::Device,
            policy: MemoryPolicy::none(),
        };
        let (res, _, _) = futures::join!(
            task.add_mapping(replacement),
            async {
                match recv1.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => rpc.complete(Ok(())),
                    other => panic!("expected MapEager, got {other:?}"),
                }
                match recv1.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => {
                        let (params, rpc) = rpc.split();
                        assert_eq!(params.range, MemoryRange::new(0x1000..0x2000));
                        assert_eq!(params.backing.file_offset(), 0x1000);
                        rpc.complete(Ok(()));
                    }
                    other => panic!("expected in-place MapEager slice restore, got {other:?}"),
                }
                match recv1.recv().await.unwrap() {
                    MapperRequest::Unmap(rpc) => {
                        let (range, rpc) = rpc.split();
                        assert_eq!(range, MemoryRange::new(0x2000..0x3000));
                        rpc.complete(());
                    }
                    other => panic!("expected Unmap gap rollback, got {other:?}"),
                }
            },
            async {
                match recv2.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => {
                        rpc.complete(Err(RemoteError::new(std::io::Error::other(
                            "simulated failure",
                        ))));
                    }
                    other => panic!("expected MapEager, got {other:?}"),
                }
                #[cfg(unix)]
                match recv2.recv().await.unwrap() {
                    MapperRequest::MapEager(rpc) => {
                        let (params, rpc) = rpc.split();
                        assert_eq!(params.range, MemoryRange::new(0x1000..0x2000));
                        assert_eq!(params.backing.file_offset(), 0x1000);
                        rpc.complete(Ok(()));
                    }
                    other => panic!("expected in-place MapEager slice restore, got {other:?}"),
                }
            }
        );
        assert!(res.is_err());
        assert_eq!(task.mappings.len(), 1);
        assert_eq!(task.mappings[0].params.range, MemoryRange::new(0..0x2000));
    }

    #[pal_async::async_test]
    async fn failed_overlapping_replacement_restores_single_mapper_view(_spawn: impl Spawn) {
        use guestmem::GuestMemory;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("failed-replace-restore");
        let manager = MappingManager::new_without_primary(&driver, 0x10000, None);
        let client = manager.client().clone();

        let mapper = client.new_mapper(true).await.unwrap();
        let mem = GuestMemory::new("single-mapper", mapper.clone());

        let orig: Mappable = sparse_mmap::alloc_shared_memory(0x3000, "orig")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x3000),
                ram: None,
                backing: MappingBacking::File {
                    mappable: orig,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
            })
            .await
            .unwrap();
        mem.write_plain(0, &0x1111_1111u32).unwrap();
        mem.write_plain(0x1000, &0x2222_2222u32).unwrap();
        mem.write_plain(0x2000, &0x3333_3333u32).unwrap();

        // A read-only file backing mapped writable fails in the OS mapper
        // (after Windows SparseMapping has already unmapped the overlapped range).
        let ro_temp = tempfile::NamedTempFile::new().unwrap();
        ro_temp.as_file().set_len(0x1000).unwrap();
        let ro_file = std::fs::File::open(ro_temp.path()).unwrap();
        let ro_mappable: Mappable = sparse_mmap::new_mappable_from_file(&ro_file, false, false)
            .unwrap()
            .into();

        let err = client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0x1000..0x2000),
                ram: None,
                backing: MappingBacking::File {
                    mappable: ro_mappable,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Device,
                policy: MemoryPolicy::none(),
            })
            .await
            .unwrap_err();
        let _ = err;

        // The original mapping must remain readable and writable across all three pages.
        assert_eq!(mem.read_plain::<u32>(0).unwrap(), 0x1111_1111);
        assert_eq!(mem.read_plain::<u32>(0x1000).unwrap(), 0x2222_2222);
        assert_eq!(mem.read_plain::<u32>(0x2000).unwrap(), 0x3333_3333);
        mem.write_plain(0x1000, &0x4444_4444u32).unwrap();
        assert_eq!(mem.read_plain::<u32>(0x1000).unwrap(), 0x4444_4444);

        drop(mem);
        drop(mapper);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn splitting_writable_thp_mapping_is_rejected(_spawn: impl Spawn) {
        use guestmem::GuestMemory;

        let (manager_thread, driver) =
            pal_async::DefaultPool::spawn_on_thread("thp-split-rejected");
        let (manager, primary) = MappingManager::new(
            &driver,
            0x10000,
            None,
            MappingManagerConfig {
                supports_memory_fault_resolution: true,
                supports_locking: true,
                supports_reclaim: false,
            },
        )
        .await
        .unwrap();
        let client = manager.client().clone();
        let mem = GuestMemory::new("thp-primary", primary.clone());

        let ram: Mappable = sparse_mmap::alloc_shared_memory(0x4000, "thp-ram")
            .unwrap()
            .into();
        client
            .add_mapping(MappingParams {
                range: MemoryRange::new(0..0x4000),
                ram: None,
                backing: MappingBacking::File {
                    mappable: ram,
                    file_offset: 0,
                },
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy {
                    numa_node: None,
                    transparent_hugepages: true,
                    prefetch: false,
                },
            })
            .await
            .unwrap();
        mem.write_plain(0x1000, &0xCAFE_BABEu32).unwrap();

        // Both partial replacement and partial unmap must fail cleanly without
        // panicking or tearing down the existing mapping.
        assert!(
            client
                .add_mapping(test_mapping(0x1000, true))
                .await
                .is_err()
        );
        assert!(
            client
                .remove_mappings(MemoryRange::new(0x1000..0x2000))
                .await
                .is_err()
        );
        assert_eq!(mem.read_plain::<u32>(0x1000).unwrap(), 0xCAFE_BABE);

        // Whole-range unmap still succeeds.
        client
            .remove_mappings(MemoryRange::new(0..0x4000))
            .await
            .unwrap();

        drop(mem);
        drop(primary);
        drop(client);
        drop(manager);
        drop(driver);
        manager_thread.join().unwrap();
    }

    #[pal_async::async_test]
    async fn overlapping_or_splitting_private_mapping_is_rejected(_spawn: impl Spawn) {
        const SIZE: u64 = 0x4000;
        let file = tempfile::tempfile().unwrap();
        file.set_len(SIZE).unwrap();
        let mappable: Mappable = sparse_mmap::new_mappable_from_file_copy_on_write(&file)
            .unwrap()
            .into();
        for backing in [
            MappingBacking::Private,
            MappingBacking::CopyOnWriteFile {
                mappable,
                file_offset: 0,
            },
        ] {
            let mut task = MappingManagerTask::new(mesh::mpsc_channel().1, false);
            task.add_mapping(MappingParams {
                range: MemoryRange::new(0..SIZE),
                ram: None,
                backing,
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy::none(),
            })
            .await
            .unwrap();

            assert!(task.add_mapping(test_mapping(0x1000, true)).await.is_err());
            assert!(
                task.remove_mappings(MemoryRange::new(0x1000..0x2000))
                    .await
                    .is_err()
            );
            assert_eq!(task.mappings.len(), 1);
            assert_eq!(task.mappings[0].params.range, MemoryRange::new(0..SIZE));

            // Whole-range unmap still succeeds.
            task.remove_mappings(MemoryRange::new(0..SIZE))
                .await
                .unwrap();
            assert!(task.mappings.is_empty());
        }
    }

    #[pal_async::async_test]
    async fn lazy_fault_during_overlap_invalidation_still_replays_on_eager_upgrade(
        _spawn: impl Spawn,
    ) {
        let (fault_send, fault_recv) = mesh::mpsc_channel();
        let mut task = MappingManagerTask::new(fault_recv, false);
        let (lazy_send, mut lazy_recv) = mesh::channel();
        let lazy_id = task.add_mapper(lazy_send, false).await.unwrap();

        let device_mapping = || MappingParams {
            mapping_type: MappingType::Device,
            ..test_mapping(0, true)
        };
        task.add_mapping(device_mapping()).await.unwrap();
        task.send_mappings(lazy_id, MemoryRange::new(0..4096));
        assert!(matches!(
            lazy_recv.recv().await.unwrap(),
            MapperRequest::MapLazy(_)
        ));

        // Replace 0..4096 while the lazy mapper faults on 0..4096 during its
        // pending Unmap. The manager must reply NoMapping (not mark the new
        // mapping active) so a subsequent upgrade_to_eager replays it.
        let replacement = device_mapping();
        let (add_res, ()) = futures::join!(task.add_mapping(replacement), async {
            let MapperRequest::Unmap(unmap_rpc) = lazy_recv.recv().await.unwrap() else {
                panic!("expected Unmap for overlapped lazy mapper");
            };
            fault_send.send((lazy_id, MemoryRange::new(0..4096)));
            match lazy_recv.recv().await.unwrap() {
                MapperRequest::NoMapping(range) => assert_eq!(range, MemoryRange::new(0..4096)),
                other => panic!("expected NoMapping during invalidation, got {other:?}"),
            }
            unmap_rpc.complete(());
        });
        add_res.unwrap();

        let (upgrade_res, ()) = futures::join!(task.upgrade_to_eager(lazy_id), async {
            match lazy_recv.recv().await.unwrap() {
                MapperRequest::MapEager(rpc) => {
                    assert_eq!(rpc.input().range, MemoryRange::new(0..4096));
                    rpc.complete(Ok(()));
                }
                other => panic!("expected MapEager replay on upgrade, got {other:?}"),
            }
            match lazy_recv.recv().await.unwrap() {
                MapperRequest::SetEager(rpc) => rpc.complete(()),
                other => panic!("expected SetEager, got {other:?}"),
            }
        });
        upgrade_res.unwrap();
    }
}
