// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The region manager serializes backing changes with region activation.
//! VA mappers retire access before the owner can discard any storage.

mod client;
mod window;

pub use client::DynamicRamClient;
pub use client::RamError;
pub use client::RamRangeState;
pub(crate) use client::RamRequest;

use crate::mapping_manager::MappingBacking;
use crate::mapping_manager::MappingManagerClient;
use crate::mapping_manager::RamPlugState;
use anyhow::Context as _;
use client::Change;
use memory_range::MemoryRange;
use mesh::error::RemoteError;
use std::sync::Arc;

pub(crate) struct DynamicRam {
    pub(super) granule: u64,
    /// Startup/reset state only; not a restriction on later transitions.
    initially_unplugged: Vec<MemoryRange>,
    // A lost mapper acknowledgement or failed discard can leave a partial
    // transition. Do not retry it or replay a guess to another view.
    failed: Option<Arc<RemoteError>>,
    failure_watchers: Vec<mesh::Sender<RemoteError>>,
}

/// Borrowed from a logical RAM mapping, whether or not its VA is currently
/// visible. The mapping remains the authority for storage and file offset.
pub(crate) struct RamPart<'a> {
    pub range: MemoryRange,
    pub backing: &'a MappingBacking,
    pub numa_node: Option<u32>,
    pub state: &'a mut RamPlugState,
}

impl DynamicRam {
    pub(super) fn new(granule: u64, initially_unplugged: Vec<MemoryRange>) -> Self {
        Self {
            granule,
            initially_unplugged,
            failed: None,
            failure_watchers: Vec::new(),
        }
    }

    pub(super) fn validate(
        &mut self,
        mut ranges: Vec<MemoryRange>,
        max_addr: u64,
    ) -> anyhow::Result<()> {
        let host_page = sparse_mmap::SparseMapping::page_size() as u64;
        anyhow::ensure!(
            self.granule.is_power_of_two() && self.granule >= host_page,
            "invalid RAM plug granule {}",
            self.granule
        );
        ranges.sort_unstable_by_key(MemoryRange::start);
        let mut end = 0;
        for r in &ranges {
            anyhow::ensure!(
                !r.is_empty() && r.start() >= end && r.end() <= max_addr,
                "invalid or overlapping RAM extent {r}"
            );
            anyhow::ensure!(
                r.start().is_multiple_of(self.granule) && r.len().is_multiple_of(self.granule),
                "RAM backing extent {r} must have base and length aligned to plug granule {:#x}",
                self.granule
            );
            end = r.end();
        }
        self.initially_unplugged
            .sort_unstable_by_key(MemoryRange::start);
        for r in &self.initially_unplugged {
            anyhow::ensure!(
                !r.is_empty()
                    && r.start().is_multiple_of(self.granule)
                    && r.len().is_multiple_of(self.granule),
                "invalid initially unplugged extent {r}"
            );
        }
        self.initially_unplugged =
            memory_range::flatten_ranges(self.initially_unplugged.drain(..)).collect();
        anyhow::ensure!(
            memory_range::subtract_ranges(self.initially_unplugged.iter().copied(), ranges)
                .next()
                .is_none(),
            "initially unplugged extent outside RAM"
        );
        Ok(())
    }

    pub(crate) fn initial_state(&self, range: MemoryRange) -> RamPlugState {
        let mut state = RamPlugState::new(range, self.granule, true);
        for hole in &self.initially_unplugged {
            let part = range.intersection(hole);
            if !part.is_empty() {
                state.set_plugged(part, false);
            }
        }
        state
    }

    pub(crate) async fn handle(
        &mut self,
        mappings: &MappingManagerClient,
        mut parts: Vec<RamPart<'_>>,
        request: RamRequest,
    ) {
        parts.sort_unstable_by_key(|p| p.range.start());
        match request {
            RamRequest::Inspect(deferred) => {
                deferred.respond(|response| {
                    response.field("plug_granule", self.granule);
                    if let Some(error) = &self.failed {
                        response.display("failed", error);
                    } else {
                        response.field(
                            "plugged_size",
                            parts
                                .iter()
                                .map(|p| p.state.plugged_size(p.range))
                                .sum::<u64>(),
                        );
                    }
                });
            }
            RamRequest::InspectRange(range, deferred) => {
                deferred.respond(|response| {
                    if let Some(error) = &self.failed {
                        response.display("failed", error);
                    } else {
                        response.field("plugged_size", Self::plugged_size(&parts, range));
                    }
                });
            }
            RamRequest::Change(rpc) => {
                rpc.handle(async |(address, len, change)| {
                    let alignment = if matches!(change, Change::Discard) {
                        sparse_mmap::SparseMapping::page_size() as u64
                    } else {
                        self.granule
                    };
                    let range = self.checked_aligned_range(address, len, &parts, alignment)?;
                    self.change(mappings, &mut parts, range, change).await
                })
                .await;
            }
            RamRequest::PluggedSize(rpc) => rpc.handle_sync(|(address, len)| {
                let range = self.checked_range(address, len, &parts)?;
                Ok(Self::plugged_size(&parts, range))
            }),
            RamRequest::Reset(rpc) => {
                rpc.handle(async |()| self.reset(mappings, &mut parts).await)
                    .await
            }
            RamRequest::WatchFailure(rpc) => rpc.handle_sync(|send| {
                if let Some(error) = &self.failed {
                    send.send(RemoteError::new(error.clone()));
                } else {
                    self.failure_watchers.push(send);
                }
            }),
        }
    }

    fn checked_range(
        &self,
        address: u64,
        len: u64,
        parts: &[RamPart<'_>],
    ) -> Result<MemoryRange, RamError> {
        self.checked_aligned_range(address, len, parts, self.granule)
    }

    fn checked_aligned_range(
        &self,
        address: u64,
        len: u64,
        parts: &[RamPart<'_>],
        alignment: u64,
    ) -> Result<MemoryRange, RamError> {
        self.check_failed()?;
        let end = address.checked_add(len).ok_or(RamError::InvalidRange)?;
        if len == 0 || !address.is_multiple_of(alignment) || !len.is_multiple_of(alignment) {
            return Err(RamError::InvalidRange);
        }
        let range = MemoryRange::new(address..end);
        let mut cursor = address;
        for part in parts {
            let overlap = range.intersection(&part.range);
            if !overlap.is_empty() {
                if overlap.start() != cursor {
                    return Err(RamError::InvalidRange);
                }
                if let MappingBacking::Hugetlb { page_size, .. } = part.backing
                    && (!overlap.start().is_multiple_of(*page_size)
                        || !overlap.len().is_multiple_of(*page_size))
                {
                    return Err(RamError::InvalidRange);
                }
                cursor = overlap.end();
            }
        }
        if cursor != end {
            return Err(RamError::InvalidRange);
        }
        Ok(range)
    }

    fn plugged_size(parts: &[RamPart<'_>], range: MemoryRange) -> u64 {
        parts
            .iter()
            .map(|p| p.state.plugged_size(p.range.intersection(&range)))
            .sum()
    }

    pub(crate) fn check_failed(&self) -> Result<(), RamError> {
        match &self.failed {
            Some(error) => Err(RamError::failed(error.clone())),
            None => Ok(()),
        }
    }

    async fn change(
        &mut self,
        mappings: &MappingManagerClient,
        parts: &mut [RamPart<'_>],
        range: MemoryRange,
        change: Change,
    ) -> Result<(), RamError> {
        self.check_failed()?;
        let plug = matches!(change, Change::Plug);
        let transient = matches!(change, Change::Discard);
        if transient
            && parts.iter().any(|part| {
                !part.range.intersection(&range).is_empty()
                    && matches!(part.backing, MappingBacking::Hugetlb { .. })
            })
        {
            return Err(RamError::InvalidRange);
        }
        let size = Self::plugged_size(parts, range);
        if (plug && size != 0)
            || (matches!(change, Change::Unplug | Change::Discard) && size != range.len())
        {
            return Err(RamError::WrongState);
        }
        let result = if plug {
            match Self::prepare(mappings, parts, range).await {
                Ok(()) => mappings
                    .plug_dynamic_ram(range)
                    .await
                    .map_err(RamError::failed),
                Err(error) => Err(error),
            }
        } else {
            match Self::discard(mappings, parts, range).await {
                Ok(()) if transient => mappings
                    .plug_dynamic_ram(range)
                    .await
                    .map_err(RamError::failed),
                result => result,
            }
        };
        if let Err(RamError::Failed(error)) = result {
            let cause = Arc::new(error);
            self.failed = Some(cause.clone());
            for watcher in self.failure_watchers.drain(..) {
                watcher.send(RemoteError::new(cause.clone()));
            }
            return Err(RamError::failed(cause));
        }
        result?;
        if transient {
            return Ok(());
        }
        for part in parts {
            let overlap = part.range.intersection(&range);
            if !overlap.is_empty() {
                part.state.set_plugged(overlap, plug);
            }
        }
        Ok(())
    }

    async fn discard(
        mappings: &MappingManagerClient,
        parts: &[RamPart<'_>],
        range: MemoryRange,
    ) -> Result<(), RamError> {
        // Withdraw the *whole* range before touching the first allocation:
        // a pin in the last one must return Busy without partial discard.
        mappings.revoke_dynamic_ram(range).await?;
        for part in parts {
            let overlap = part.range.intersection(&range);
            if overlap.is_empty() {
                continue;
            }
            part.discard(mappings, overlap)
                .await
                .with_context(|| format!("failed to discard RAM at {overlap}"))
                .map_err(RamError::failed)?;
        }
        Ok(())
    }

    async fn prepare(
        mappings: &MappingManagerClient,
        parts: &[RamPart<'_>],
        range: MemoryRange,
    ) -> Result<(), RamError> {
        let mut prepared: Vec<(&RamPart<'_>, MemoryRange)> = Vec::new();
        for part in parts {
            let overlap = part.range.intersection(&range);
            if overlap.is_empty() || !matches!(part.backing, MappingBacking::Hugetlb { .. }) {
                continue;
            }
            if let Err(error) = part.prepare_hugetlb(overlap).await {
                for (part, range) in prepared {
                    part.discard(mappings, range)
                        .await
                        .with_context(|| format!("failed to roll back {range} after {error}"))
                        .map_err(RamError::failed)?;
                }
                return Err(error);
            }
            prepared.push((part, overlap));
        }
        Ok(())
    }

    async fn reset(
        &mut self,
        mappings: &MappingManagerClient,
        parts: &mut [RamPart<'_>],
    ) -> Result<(), RamError> {
        self.check_failed()?;
        // Recreate removed boot RAM without discarding still-plugged boot
        // contents. Clear all initially unplugged capacity, including pages
        // repopulated through a retained VA. Adjacent mapping boundaries
        // need not be granule boundaries.
        let missing = parts
            .iter()
            .flat_map(|p| p.state.runs(p.range))
            .filter_map(|(r, plugged)| (!plugged).then_some(r));
        let removed_boot: Vec<_> = memory_range::flatten_ranges(memory_range::subtract_ranges(
            missing,
            self.initially_unplugged.iter().copied(),
        ))
        .collect();
        for i in 0..self.initially_unplugged.len() {
            let range = self.initially_unplugged[i];
            self.checked_range(range.start(), range.len(), parts)?;
            self.change(mappings, parts, range, Change::UnplugAll)
                .await?;
        }
        for range in removed_boot {
            self.change(mappings, parts, range, Change::Plug).await?;
        }
        Ok(())
    }
}

impl RamPart<'_> {
    fn file_offset(&self, range: MemoryRange) -> u64 {
        self.backing.file_offset() + (range.start() - self.range.start())
    }

    async fn discard(
        &self,
        mappings: &MappingManagerClient,
        range: MemoryRange,
    ) -> anyhow::Result<()> {
        if let Some(file) = self.backing.mappable() {
            file.discard(self.file_offset(range), range.len())?;
            Ok(())
        } else {
            assert!(matches!(self.backing, MappingBacking::Private));
            mappings.discard_private_ram(range).await
        }
    }

    async fn prepare_hugetlb(&self, range: MemoryRange) -> Result<(), RamError> {
        #[cfg(target_os = "linux")]
        {
            let file = self.backing.mappable().unwrap().clone();
            let offset = self.file_offset(range);
            let len = range.len();
            let node = self.numa_node;
            let alloc_file = file.clone();
            let result = blocking::unblock(move || {
                sparse_mmap::allocate_shared_memory_hugetlb_range(&alloc_file, offset, len, node)
            })
            .await;
            match result {
                Ok(()) => Ok(()),
                Err(sparse_mmap::HugepageAllocationError::Allocation(error)) => {
                    file.discard(offset, len)
                        .with_context(|| {
                            format!(
                                "failed to roll back hugetlb allocation of {range} after {error}"
                            )
                        })
                        .map_err(RamError::failed)?;
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::OutOfMemory
                            | std::io::ErrorKind::StorageFull
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                    ) {
                        Err(RamError::Busy)
                    } else {
                        Err(RamError::failed(error))
                    }
                }
                Err(error) => Err(RamError::failed(error)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (range, self.numa_node);
            Err(RamError::failed(std::io::Error::from(
                std::io::ErrorKind::Unsupported,
            )))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::Change;
    use super::DynamicRam;
    use super::RamPart;
    use crate::DynamicRamClient;
    use crate::GuestMemoryBuilder;
    use crate::GuestMemoryManager;
    use crate::MemoryBuildError;
    use crate::RamBackingRequest;
    use crate::RamError;
    use crate::RamRangeState;
    use crate::mapping_manager::MappingBacking;
    use crate::mapping_manager::MemoryPolicy;
    use crate::region_manager::MapParams;
    use crate::region_manager::MappingType;
    use futures::executor::block_on;
    use guestmem::AccessType;
    use guestmem::GuestMemory;
    use guestmem::GuestMemoryAccess;
    use guestmem::LockedRange;
    use guestmem::cached::with_access;
    use guestmem_core::ranges::PagedRange;
    use memory_range::MemoryRange;
    use pal_async::task::Spawn;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicU8;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;

    const BLOCK: u64 = 2 * 1024 * 1024;
    const BASE: u64 = BLOCK;

    #[pal_async::async_test]
    #[ignore = "requires Linux 2 MiB hugetlb memfd support; no pool pages needed"]
    async fn static_and_reclaimable_hugetlb_surface_allocation_setup_failure(_spawn: impl Spawn) {
        let range = MemoryRange::new(0..BLOCK);
        for reclaim in [false, true] {
            let mut builder = GuestMemoryBuilder::new().add_backing(
                RamBackingRequest::new(vec![range])
                    .hugepages(Some(BLOCK))
                    .host_numa_node(Some(u32::MAX)),
            );
            if reclaim {
                builder = builder.ram_reclaim(BLOCK, vec![]);
            }
            let error = builder.build(range.end()).await.unwrap_err();
            assert!(matches!(
                error,
                MemoryBuildError::HugepageAllocationSetup {
                    node: Some(u32::MAX),
                    ref error,
                    ..
                } if error.kind() == std::io::ErrorKind::InvalidInput
            ));
        }
    }

    #[pal_async::async_test]
    #[ignore = "requires Linux 1 GiB hugetlb support and an empty 1 GiB pool"]
    async fn hugetlb_capacity_does_not_reserve_pool_pages(_spawn: impl Spawn) {
        let page = 1 << 30;
        let range = MemoryRange::new(page..3 * page);
        let backing = || RamBackingRequest::new(vec![range]).hugepages(Some(page));
        let error = GuestMemoryBuilder::new()
            .add_backing(backing())
            .build(range.end())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            MemoryBuildError::HugepageAllocationFailed { page_count: 2, .. }
        ));

        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![range])
            .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BLOCK)]))
            .add_backing(backing())
            .build(range.end())
            .await
            .unwrap();
        let control = manager.dynamic_ram().unwrap();
        let _secondary = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        let file = File::from(OwnedFd::from(
            manager.guest_ram[1].mappable.clone().unwrap(),
        ));
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert!(matches!(
            control.plug(page, BLOCK).await,
            Err(RamError::InvalidRange)
        ));
        assert!(matches!(
            control.plug(page, page).await,
            Err(RamError::Busy)
        ));
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert_eq!(
            control.state(range.start(), range.len()).await.unwrap(),
            RamRangeState::Unplugged
        );
        manager.reset_dynamic_ram().await.unwrap();
    }

    #[pal_async::async_test]
    #[ignore = "requires an allocatable 2 MiB hugetlb page, 1 GiB hugetlb support and an empty 1 GiB pool without surplus pages"]
    async fn hugetlb_plug_rolls_back_an_earlier_backing(_spawn: impl Spawn) {
        const LARGE: u64 = 1 << 30;
        let small = MemoryRange::new(LARGE - BLOCK..LARGE);
        let large = MemoryRange::new(LARGE..2 * LARGE);
        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![small, large])
            .add_backing(RamBackingRequest::new(vec![small]).hugepages(Some(BLOCK)))
            .add_backing(RamBackingRequest::new(vec![large]).hugepages(Some(LARGE)))
            .build(large.end())
            .await
            .unwrap();
        let control = manager.dynamic_ram().unwrap();
        let files = [0, 1].map(|index| {
            File::from(OwnedFd::from(
                manager.guest_ram[index].mappable.clone().unwrap(),
            ))
        });
        let blocks = |index: usize| files[index].metadata().unwrap().blocks();

        // Qualify the small backing on this host before exercising rollback.
        control.plug(small.start(), small.len()).await.unwrap();
        assert_eq!(blocks(0) * 512, BLOCK);
        control.unplug(small.start(), small.len()).await.unwrap();
        assert_eq!(blocks(0), 0);

        let combined = MemoryRange::new(small.start()..large.end());
        assert!(matches!(
            control.plug(combined.start(), combined.len()).await,
            Err(RamError::Busy)
        ));
        assert_eq!([blocks(0), blocks(1)], [0, 0]);
        assert_eq!(
            control
                .state(combined.start(), combined.len())
                .await
                .unwrap(),
            RamRangeState::Unplugged
        );
        control.plug(small.start(), small.len()).await.unwrap();
        assert_eq!(blocks(0) * 512, BLOCK);
    }

    async fn check_hugetlb_lifecycle(node: Option<u32>) {
        let boot = MemoryRange::new(0..BLOCK);
        let window = MemoryRange::new(3 * BLOCK..4 * BLOCK);
        let backing = || {
            RamBackingRequest::new(vec![boot, window])
                .hugepages(Some(BLOCK))
                .host_numa_node(node)
        };
        for reclaim in [false, true] {
            let mut builder = GuestMemoryBuilder::new().add_backing(backing());
            if reclaim {
                builder = builder.ram_reclaim(BLOCK, vec![window]);
            }
            let manager = builder.build(window.end()).await.unwrap();
            let gm = manager.client().guest_memory().await.unwrap();
            let fd = OwnedFd::from(manager.guest_ram[0].mappable.clone().unwrap());
            let file = File::from(fd);
            let allocated = || file.metadata().unwrap().blocks() * 512;
            assert_eq!(allocated(), if reclaim { BLOCK } else { 2 * BLOCK });
            gm.write_at(boot.start(), &[0x12]).unwrap();

            let control = manager.dynamic_ram();
            if let Some(control) = control {
                control.plug(window.start(), window.len()).await.unwrap();
                assert_eq!(allocated(), 2 * BLOCK);
            }
            gm.write_at(window.start(), &[0x34]).unwrap();
            // Read the allocated file ranges through an independent mapping,
            // without a NUMA policy of its own.
            for (offset, expected) in [(0, 0x12), (BLOCK, 0x34)] {
                let mapping = sparse_mmap::SparseMapping::new_with_minimum_alignment(
                    BLOCK as usize,
                    BLOCK as usize,
                )
                .unwrap();
                mapping
                    .map_file_no_reserve(0, BLOCK as usize, &file, offset, false)
                    .unwrap();
                assert_eq!(mapping.read_plain::<u8>(0).unwrap(), expected);
                if let Some(node) = node {
                    let prefix = format!("{:x} ", mapping.as_ptr() as usize);
                    let maps = std::fs::read_to_string("/proc/self/numa_maps").unwrap();
                    let entry = maps.lines().find(|line| line.starts_with(&prefix)).unwrap();
                    assert!(
                        entry
                            .split_whitespace()
                            .any(|word| word == format!("N{node}=1")),
                        "{entry}"
                    );
                }
            }
            if let Some(control) = control {
                control.unplug(window.start(), window.len()).await.unwrap();
                assert_eq!(allocated(), BLOCK);
                control.plug(window.start(), window.len()).await.unwrap();
                assert_eq!(gm.read_plain::<u8>(window.start()).unwrap(), 0);
                assert_eq!(gm.read_plain::<u8>(boot.start()).unwrap(), 0x12);
            }
        }
    }

    #[pal_async::async_test]
    #[ignore = "requires two free 2 MiB Linux hugetlb pages"]
    async fn hugetlb_static_and_reclaimable_backing_lifecycle(_spawn: impl Spawn) {
        check_hugetlb_lifecycle(None).await;
    }

    #[pal_async::async_test]
    #[ignore = "requires two free 2 MiB hugetlb pages on allowed host NUMA node 0 and set_mempolicy access"]
    async fn hugetlb_allocates_on_requested_host_node(_spawn: impl Spawn) {
        check_hugetlb_lifecycle(Some(0)).await;
    }

    async fn build() -> (GuestMemoryManager, GuestMemory, DynamicRamClient) {
        build_with_private(false).await
    }

    async fn build_with_private(
        private: bool,
    ) -> (GuestMemoryManager, GuestMemory, DynamicRamClient) {
        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![MemoryRange::new(BASE..BASE + 3 * BLOCK)])
            .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BASE)]))
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(BASE..BASE + 3 * BLOCK)])
                    .private_memory(private),
            )
            .build(BASE + 3 * BLOCK)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let control = manager.dynamic_ram().unwrap().clone();
        (manager, memory, control)
    }

    #[pal_async::async_test]
    async fn transient_discard_preserves_state_neighbors_and_admission(_spawn: impl Spawn) {
        let page = sparse_mmap::SparseMapping::page_size() as u64;
        for private in [false, true] {
            let (manager, memory, control) = build_with_private(private).await;
            control.plug(BASE, BLOCK).await.unwrap();
            for offset in [0, page, 2 * page] {
                memory.write_plain(BASE + offset, &123u64).unwrap();
            }
            control.discard(BASE + page, page).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
            assert_eq!(memory.read_plain::<u64>(BASE + page).unwrap(), 0);
            assert_eq!(memory.read_plain::<u64>(BASE + 2 * page).unwrap(), 123);
            assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), BLOCK);
            assert!(
                with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE + page, 8))
                    .is_some()
            );
            let held = memory
                .lock_user_gpns(AccessType::Write, &[(BASE + page) / 4096])
                .unwrap();
            assert!(matches!(
                control.discard(BASE + page, page).await,
                Err(RamError::Busy)
            ));
            drop(held);
            memory.write_plain(BASE + page, &456u64).unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE + page).unwrap(), 456);
            control.discard(BASE + page, page).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE + page).unwrap(), 0);
            assert!(matches!(
                control.discard(BASE + BLOCK, page).await,
                Err(RamError::WrongState)
            ));
            for (address, len) in [
                (BASE + 1, page),
                (BASE, page - 1),
                (BASE, 0),
                (u64::MAX - page + 1, page),
            ] {
                assert!(matches!(
                    control.discard(address, len).await,
                    Err(RamError::InvalidRange)
                ));
            }
        }
    }

    #[pal_async::async_test]
    async fn transient_discard_rejects_hugetlb_without_touching_storage(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &99u64).unwrap();
        let range = MemoryRange::new(BASE..BASE + BLOCK);
        let mut actor = DynamicRam::new(BLOCK, vec![]);
        let backing = MappingBacking::Hugetlb {
            mappable: manager.guest_ram[1].mappable.clone().unwrap(),
            file_offset: 0,
            page_size: BLOCK,
        };
        let mut state = actor.initial_state(range);
        let mut parts = [RamPart {
            range,
            backing: &backing,
            numa_node: None,
            state: &mut state,
        }];
        assert!(matches!(
            actor
                .change(
                    manager.mapping_manager.client(),
                    &mut parts,
                    range,
                    Change::Discard
                )
                .await,
            Err(RamError::InvalidRange)
        ));
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 99);
        assert_eq!(state.plugged_size(range), BLOCK);
        actor.check_failed().unwrap();
    }

    #[pal_async::async_test]
    async fn transient_discard_spans_backings_and_rejects_busy_without_partial_discard(
        _spawn: impl Spawn,
    ) {
        let page = sparse_mmap::SparseMapping::page_size() as u64;
        let (_manager, memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        let start = BASE - page;
        for address in [start - page, start, BASE, BASE + page] {
            memory.write_plain(address, &99u64).unwrap();
        }
        let held = memory
            .lock_kernel_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(matches!(
            control.discard(start, 2 * page).await,
            Err(RamError::Busy)
        ));
        assert_eq!(memory.read_plain::<u64>(start).unwrap(), 99);
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 99);
        drop(held);
        control.discard(start, 2 * page).await.unwrap();
        assert_eq!(memory.read_plain::<u64>(start).unwrap(), 0);
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        assert_eq!(memory.read_plain::<u64>(start - page).unwrap(), 99);
        assert_eq!(memory.read_plain::<u64>(BASE + page).unwrap(), 99);
        assert_eq!(control.plugged_size(0, 2 * BLOCK).await.unwrap(), 2 * BLOCK);
    }

    fn resident_pages(manager: &GuestMemoryManager, range: MemoryRange) -> usize {
        let page_size = sparse_mmap::SparseMapping::page_size();
        let address =
            manager.va_mapper.mapping().unwrap().as_ptr() as usize + range.start() as usize;
        let mut entries = vec![0u8; range.len() as usize / page_size * 8];
        File::open("/proc/self/pagemap")
            .expect("opening pagemap for reclaim validation")
            .read_exact_at(&mut entries, (address / page_size) as u64 * 8)
            .expect("reading mapped-page residency");
        entries
            .chunks_exact(8)
            .filter(|entry| u64::from_ne_bytes((*entry).try_into().unwrap()) & (1 << 63) != 0)
            .count()
    }

    #[pal_async::async_test]
    async fn hidden_backing_keeps_its_state_without_governing_the_overlay(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        let base = BASE;
        let range = MemoryRange::new(base..base + 3 * BLOCK);
        let ram = &manager
            .ram_regions
            .iter()
            .find(|region| region.range == range)
            .unwrap()
            .handle;
        control.plug(base, 2 * BLOCK).await.unwrap();
        memory.write_plain(base + BLOCK, &42u64).unwrap();
        let overlay = manager
            .region_manager
            .client()
            .new_region("overlay".into(), range, 0, MappingType::Device)
            .await
            .unwrap();
        overlay
            .add_mapping(
                MemoryRange::new(0..range.len()),
                MappingBacking::File {
                    mappable: sparse_mmap::alloc_shared_memory(range.len() as usize, "overlay")
                        .unwrap()
                        .into(),
                    file_offset: 0,
                },
                true,
                MemoryPolicy::none(),
            )
            .await
            .unwrap();
        let access = MapParams {
            writable: true,
            executable: false,
            prefetch: false,
        };
        overlay.map(access).await.unwrap();
        let held = memory
            .lock_user_gpns(AccessType::Read, &[0, base / 4096])
            .unwrap();
        // Structural unmap must finish even if the pin is never released.
        ram.unmap().await;
        assert!(matches!(
            control.unplug(base, BLOCK).await,
            Err(RamError::Busy)
        ));
        // Even the page over an unplugged block belongs to the device now.
        let pin = memory
            .lock_user_gpns(AccessType::Read, &[base / 4096, (base + 2 * BLOCK) / 4096])
            .unwrap();
        memory.write_plain(base, &99u64).unwrap();
        drop(held);
        control.unplug(base, BLOCK).await.unwrap();
        assert_eq!(memory.read_plain::<u64>(base).unwrap(), 99);
        assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, base, 1)).is_some());
        ram.map(access).await.unwrap();
        // The untracked overlay pin must not release a pin on the new view.
        drop(pin);
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[base / 4096])
                .is_err()
        );
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[(base + BLOCK) / 4096])
                .is_ok()
        );
        assert_eq!(memory.read_plain::<u64>(base).unwrap(), 0);
        assert_eq!(memory.read_plain::<u64>(base + BLOCK).unwrap(), 42);
        assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), BLOCK);
    }

    #[pal_async::async_test]
    async fn private_discard_reclaims_pages_and_preserves_neighbors(_spawn: impl Spawn) {
        let (manager, memory, control) = build_with_private(true).await;
        assert!(
            manager
                .mapping_manager
                .client()
                .new_uncached_eager_mapper()
                .await
                .is_err()
        );
        control.plug(BASE, 3 * BLOCK).await.unwrap();
        for (offset, value) in [(0, 11u8), (BLOCK, 22), (2 * BLOCK, 33)] {
            memory
                .fill_at(BASE + offset, value, BLOCK as usize)
                .unwrap();
        }
        let range = MemoryRange::new(BASE + BLOCK..BASE + 2 * BLOCK);
        assert!(resident_pages(&manager, range) > 0);
        let mut cache = memory.cache_range(range.start(), 8);
        with_access(|scope| {
            assert_eq!(
                cache.access(scope).read_plain::<u64>(0).unwrap(),
                u64::from_ne_bytes([22; 8])
            )
        });
        assert!(
            manager
                .mapping_manager
                .client()
                .discard_private_ram(range)
                .await
                .is_err()
        );
        control.unplug(range.start(), range.len()).await.unwrap();
        assert_eq!(resident_pages(&manager, range), 0);
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, range.start(), 8)).is_none()
        );
        assert_eq!(memory.read_plain::<u8>(BASE).unwrap(), 11);
        assert_eq!(memory.read_plain::<u8>(BASE + 2 * BLOCK).unwrap(), 33);
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));
        control.plug(range.start(), range.len()).await.unwrap();
        let mut contents = vec![1u8; BLOCK as usize];
        memory.read_at(range.start(), &mut contents).unwrap();
        assert!(contents.iter().all(|&value| value == 0));
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, range.start(), 8)).is_some()
        );
    }

    #[pal_async::async_test]
    async fn interior_discard_retains_mapping_and_invalidates_cache(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, 3 * BLOCK).await.unwrap();
        for (offset, value) in [(0, 11u64), (BLOCK, 22), (2 * BLOCK, 33)] {
            memory.write_plain(BASE + offset, &value).unwrap();
        }
        let backing = manager.guest_ram[1].mappable.clone().unwrap();
        let file = File::from(OwnedFd::from(backing));
        let before = file.metadata().unwrap().blocks();
        let mut cache = memory.cache_range(BASE + BLOCK, 8);
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 22));
        control.unplug(BASE + BLOCK, BLOCK).await.unwrap();
        assert!(file.metadata().unwrap().blocks() < before);
        assert_eq!(
            control.plugged_size(BASE, 3 * BLOCK).await.unwrap(),
            2 * BLOCK
        );
        assert_eq!(
            control.state(BASE, 3 * BLOCK).await.unwrap(),
            RamRangeState::Mixed
        );
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE + BLOCK, 8)).is_none()
        );
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 11);
        assert_eq!(memory.read_plain::<u64>(BASE + 2 * BLOCK).unwrap(), 33);
        // Ordinary fallback still succeeds through the retained sparse mapping.
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));
        control.plug(BASE + BLOCK, BLOCK).await.unwrap();
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE + BLOCK, 8)).is_some()
        );
        with_access(|scope| {
            cache.access(scope).write_plain(0, &44u64).unwrap();
        });
        assert_eq!(memory.read_plain::<u64>(BASE + BLOCK).unwrap(), 44);
    }

    #[pal_async::async_test]
    async fn locks_block_discard_and_failed_mixed_lock_rolls_back(_spawn: impl Spawn) {
        for private in [false, true] {
            let (_manager, memory, control) = build_with_private(private).await;
            control.plug(BASE, BLOCK).await.unwrap();
            memory.write_plain(BASE, &123u64).unwrap();
            for kernel in [false, true] {
                let held: Box<dyn std::any::Any> = if kernel {
                    Box::new(
                        memory
                            .lock_kernel_gpns(AccessType::Write, &[0, BASE / 4096])
                            .unwrap(),
                    )
                } else {
                    Box::new(
                        memory
                            .lock_user_gpns(AccessType::Write, &[0, BASE / 4096])
                            .unwrap(),
                    )
                };
                assert!(matches!(
                    control.unplug(BASE, BLOCK).await,
                    Err(RamError::Busy)
                ));
                assert!(matches!(
                    control.plug(BASE, BLOCK).await,
                    Err(RamError::WrongState)
                ));
                assert!(matches!(
                    control.unplug_all(BASE, 3 * BLOCK).await,
                    Err(RamError::Busy)
                ));
                assert_eq!(
                    control.state(BASE, BLOCK).await.unwrap(),
                    RamRangeState::Plugged
                );
                assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
                drop(held);
            }
            assert!(
                memory
                    .lock_kernel_gpns(AccessType::Read, &[BASE / 4096, (BASE + BLOCK) / 4096])
                    .is_err()
            );
            control.unplug(BASE, BLOCK).await.unwrap();
            assert!(
                memory
                    .lock_kernel_gpns(AccessType::Read, &[BASE / 4096])
                    .is_err()
            );
            control.plug(BASE, BLOCK).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        }
    }

    #[pal_async::async_test]
    async fn lock_range_registers_before_exposing_pointers(_spawn: impl Spawn) {
        struct Verify<'a>(&'a DynamicRamClient);
        // SAFETY: Verify neither stores nor passes on the borrowed slice.
        unsafe impl<'a> LockedRange<'a> for Verify<'_> {
            fn push_sub_range(&mut self, _range: &'a [AtomicU8]) {
                assert!(matches!(
                    block_on(self.0.unplug(BASE, BLOCK)),
                    Err(RamError::Busy)
                ));
            }
        }
        let (_manager, memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        let gpns = [BASE / 4096];
        let range = PagedRange::new(0, 8, &gpns).unwrap();
        let held = memory
            .lock_range(AccessType::Read, range, Verify(&control))
            .unwrap();
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
    }

    #[pal_async::async_test]
    async fn lock_and_unplug_admission_are_atomic(_spawn: impl Spawn) {
        let (_manager, memory, control) = build().await;
        for _ in 0..16 {
            control.plug(BASE, BLOCK).await.unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let reader_barrier = barrier.clone();
            let reader_memory = memory.clone();
            let (locked_send, locked_recv) = mpsc::channel();
            let (release_send, release_recv) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                reader_barrier.wait();
                let held = reader_memory.lock_user_gpns(AccessType::Read, &[BASE / 4096]);
                locked_send.send(held.is_ok()).unwrap();
                release_recv.recv().unwrap();
                drop(held);
            });
            barrier.wait();
            let result = control.unplug(BASE, BLOCK).await;
            let locked = locked_recv.recv().unwrap();
            assert_eq!(matches!(result, Err(RamError::Busy)), locked);
            if !locked {
                result.unwrap();
            }
            release_send.send(()).unwrap();
            reader.join().unwrap();
            if locked {
                control.unplug(BASE, BLOCK).await.unwrap();
            }
        }
    }

    #[pal_async::async_test]
    async fn secondary_mapper_locks_abort_withdrawal_everywhere(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        let mapper = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        let other = GuestMemory::new("secondary-dynamic", mapper.clone());
        control.plug(BASE, BLOCK).await.unwrap();
        let held = other
            .lock_kernel_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::Busy)
        ));
        let primary_lock = memory
            .lock_user_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        drop(held);
        assert!(matches!(
            control.unplug_all(BASE, 3 * BLOCK).await,
            Err(RamError::Busy)
        ));
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[(BASE + BLOCK) / 4096])
                .is_err()
        );
        assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), BLOCK);
        drop(primary_lock);
        control.unplug(BASE, BLOCK).await.unwrap();
        assert!(with_access(|scope| mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert!(
            other
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &99u64).unwrap();
        assert_eq!(other.read_plain::<u64>(BASE).unwrap(), 99);
    }

    #[pal_async::async_test]
    async fn late_mapper_replays_plugged_and_unplugged_lock_admission(_spawn: impl Spawn) {
        let (manager, _memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        let mapper = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        let memory = GuestMemory::new("late-dynamic", mapper);
        let held = memory
            .lock_user_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[(BASE + BLOCK) / 4096])
                .is_err()
        );
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::Busy)
        ));
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
    }

    #[pal_async::async_test]
    async fn discard_waits_for_admitted_cached_reader(_spawn: impl Spawn) {
        for private in [false, true] {
            for transient in [false, true] {
                verify_discard_waits_for_reader(private, transient).await;
            }
        }
    }

    async fn verify_discard_waits_for_reader(private: bool, transient: bool) {
        let (manager, memory, control) = build_with_private(private).await;
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &123u64).unwrap();
        let range = MemoryRange::new(BASE..BASE + BLOCK);
        let before = resident_pages(&manager, range);
        assert!(before > 0);
        let mapper = manager.va_mapper.clone();
        let mut cache = memory.cache_range(BASE, 8);
        let (entered_send, entered_recv) = mpsc::channel();
        let (closed_send, closed_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while mapper.refresh_cache(scope, BASE, 8).is_some() {
                    assert!(Instant::now() < deadline);
                    std::thread::yield_now();
                }
                closed_send.send(()).unwrap();
                release_recv.recv().unwrap();
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            });
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let unplug = std::thread::spawn(move || {
            block_on(async {
                if transient {
                    control.discard(BASE, BLOCK).await
                } else {
                    control.unplug(BASE, BLOCK).await
                }
            })
        });
        closed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
        release_send.send(()).unwrap();
        reader.join().unwrap();
        unplug.join().unwrap().unwrap();
        assert_eq!(resident_pages(&manager, range), 0);
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        assert_eq!(
            memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_ok(),
            transient
        );
    }

    #[pal_async::async_test]
    async fn discard_failure_is_terminal_not_retryable_busy(_spawn: impl Spawn) {
        use std::error::Error as _;

        let (manager, _memory, _control) = build().await;
        let range = MemoryRange::new(BASE..BASE + BLOCK);
        let mut actor = DynamicRam::new(BLOCK, vec![range]);
        let bad_file = MappingBacking::File {
            mappable: OwnedFd::from(File::open("/dev/null").unwrap()).into(),
            file_offset: 0,
        };
        let mut state = actor.initial_state(range);
        let mut parts = [RamPart {
            range,
            backing: &bad_file,
            numa_node: None,
            state: &mut state,
        }];
        let mappings = manager.mapping_manager.client();
        let (watch, mut failure) = mesh::channel();
        actor
            .handle(
                mappings,
                Vec::new(),
                super::RamRequest::WatchFailure(mesh::rpc::Rpc::detached(watch)),
            )
            .await;
        assert!(futures::poll!(std::pin::pin!(failure.recv())).is_pending());
        actor
            .change(mappings, &mut parts, range, Change::Plug)
            .await
            .unwrap();
        let remote_cause = |error: RamError| {
            let wire = mesh::payload::SerializedMessage::from_message(error);
            let RamError::Failed(cause) = wire.into_message().unwrap() else {
                panic!("expected terminal discard failure");
            };
            let detail = cause
                .source()
                .expect("discard error must retain its OS cause");
            (cause.to_string(), detail.to_string())
        };
        let first = actor
            .change(mappings, &mut parts, range, Change::Unplug)
            .await
            .unwrap_err();
        let notification = failure.recv().await.unwrap();
        assert!(format!("{notification:#}").contains("failed to discard RAM"));
        let (watch, mut late_failure) = mesh::channel();
        actor
            .handle(
                mappings,
                Vec::new(),
                super::RamRequest::WatchFailure(mesh::rpc::Rpc::detached(watch)),
            )
            .await;
        assert_eq!(
            format!("{:#}", late_failure.recv().await.unwrap()),
            format!("{notification:#}")
        );
        let next = actor
            .change(mappings, &mut parts, range, Change::Plug)
            .await
            .unwrap_err();
        assert_eq!(remote_cause(next), remote_cause(first));
    }

    #[pal_async::async_test]
    async fn memory_reset_preserves_boot_ram_and_refuses_live_dynamic_locks(_spawn: impl Spawn) {
        for private in [false, true] {
            let (manager, memory, control) = build_with_private(private).await;
            memory.write_plain(0, &11u64).unwrap();
            let _boot_lock = memory.lock_user_gpns(AccessType::Read, &[0]).unwrap();
            control.plug(BASE, BLOCK).await.unwrap();
            memory.write_plain(BASE, &22u64).unwrap();
            let dynamic_lock = memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .unwrap();
            assert!(matches!(
                manager.reset_dynamic_ram().await,
                Err(RamError::Busy)
            ));
            assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), BLOCK);
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 22);
            drop(dynamic_lock);
            manager.reset_dynamic_ram().await.unwrap();
            assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), 0);
            assert_eq!(memory.read_plain::<u64>(0).unwrap(), 11);
            assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
            control.plug(BASE, BLOCK).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        }
    }

    #[pal_async::async_test]
    async fn busy_second_granule_leaves_first_backing_intact(_spawn: impl Spawn) {
        const PAGE: u64 = 4096;
        let start = 2 * BLOCK;
        let split = start + BLOCK;
        let end = split + BLOCK;
        let reserved = end + BLOCK;
        // The request covers two whole granules. The first is at a nonzero
        // offset in a shared file; the second is in private RAM.
        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![MemoryRange::new(reserved..reserved + BLOCK)])
            .add_backing(RamBackingRequest::new(vec![
                MemoryRange::new(0..BLOCK),
                MemoryRange::new(start..split),
            ]))
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(split..reserved + BLOCK)])
                    .private_memory(true),
            )
            .build(reserved + BLOCK)
            .await
            .unwrap();
        let ram = manager.dynamic_ram().unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        assert_eq!(ram.plug_granule(), BLOCK);
        assert_eq!(
            ram.state(end, 2 * BLOCK).await.unwrap(),
            RamRangeState::Mixed
        );
        for (addr, value) in [(0, 10u8), (start, 20), (split, 30), (end, 40)] {
            memory.write_plain(addr, &value).unwrap();
        }

        assert!(matches!(
            ram.unplug(0, end).await,
            Err(RamError::InvalidRange)
        ));
        assert!(matches!(
            ram.unplug(split, PAGE).await,
            Err(RamError::InvalidRange)
        ));
        let held = memory
            .lock_kernel_gpns(AccessType::Read, &[split / PAGE])
            .unwrap();
        assert!(matches!(
            ram.unplug(start, end - start).await,
            Err(RamError::Busy)
        ));
        assert_eq!(
            ram.state(start, end - start).await.unwrap(),
            RamRangeState::Plugged
        );
        assert_eq!(memory.read_plain::<u8>(start).unwrap(), 20);
        assert_eq!(memory.read_plain::<u8>(split).unwrap(), 30);
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[start / PAGE])
                .is_ok()
        );
        assert!(with_access(|s| manager.va_mapper.refresh_cache(s, split - 1, 2)).is_some());
        drop(held);

        ram.unplug(start, end - start).await.unwrap();
        assert!(with_access(|s| manager.va_mapper.refresh_cache(s, split - 1, 2)).is_none());
        assert_eq!(memory.read_plain::<u8>(start).unwrap(), 0);
        assert_eq!(memory.read_plain::<u8>(split).unwrap(), 0);
        for addr in [start, split] {
            assert!(
                memory
                    .lock_user_gpns(AccessType::Read, &[addr / PAGE])
                    .is_err()
            );
        }
        ram.plug(reserved, BLOCK).await.unwrap();
        manager.reset_dynamic_ram().await.unwrap();
        assert_eq!(
            ram.state(start, 2 * BLOCK).await.unwrap(),
            RamRangeState::Plugged
        );
        assert_eq!(
            ram.state(reserved, BLOCK).await.unwrap(),
            RamRangeState::Unplugged
        );
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[start / PAGE, split / PAGE])
                .is_ok()
        );
        assert_eq!(memory.read_plain::<u8>(0).unwrap(), 10);
        assert_eq!(memory.read_plain::<u8>(end).unwrap(), 40);
    }

    #[pal_async::async_test]
    async fn reclaim_requires_whole_aligned_granules_in_each_backing_extent(_spawn: impl Spawn) {
        let page = sparse_mmap::SparseMapping::page_size() as u64;
        for extent in [
            MemoryRange::new(2 * BLOCK + page..3 * BLOCK + page), // aligned length only
            MemoryRange::new(2 * BLOCK..3 * BLOCK + page),        // aligned base only
        ] {
            let result = GuestMemoryBuilder::new()
                .ram_reclaim(BLOCK, vec![])
                .add_backing(RamBackingRequest::new(vec![
                    MemoryRange::new(0..BLOCK),
                    extent,
                ]))
                .build(4 * BLOCK)
                .await;
            assert!(
                matches!(result, Err(MemoryBuildError::DynamicRam(_))),
                "{extent}"
            );
        }
    }

    #[pal_async::async_test]
    async fn overlapping_ram_allocations_are_rejected_with_reclaim(_spawn: impl Spawn) {
        let window = MemoryRange::new(BASE..BASE + 2 * BLOCK);
        for other in [
            RamBackingRequest::new(vec![window]),
            RamBackingRequest::new(vec![MemoryRange::new(0..BASE + BLOCK)]),
        ] {
            assert!(matches!(
                GuestMemoryBuilder::new()
                    .ram_reclaim(BLOCK, vec![])
                    .add_backing(other)
                    .add_backing(RamBackingRequest::new(vec![window]))
                    .build(window.end())
                    .await,
                Err(MemoryBuildError::DynamicRam(_))
            ));
        }
    }

    #[pal_async::async_test]
    async fn rejects_invalid_transitions_and_geometry(_spawn: impl Spawn) {
        let (_manager, _memory, control) = build().await;
        for (address, len) in [
            (BASE, 0),
            (BASE + 1, BLOCK),
            (BASE, BLOCK + 1),
            (u64::MAX, BLOCK),
        ] {
            assert!(matches!(
                control.plug(address, len).await,
                Err(RamError::InvalidRange)
            ));
        }
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::WrongState)
        ));
        control.plug(BASE, BLOCK).await.unwrap();
        assert!(matches!(
            control.plug(BASE, BLOCK).await,
            Err(RamError::WrongState)
        ));
        control.unplug_all(BASE, 3 * BLOCK).await.unwrap();
        assert_eq!(control.plugged_size(BASE, 3 * BLOCK).await.unwrap(), 0);
        assert!(
            GuestMemoryBuilder::new()
                .ram_reclaim(3 * 4096, vec![])
                .add_backing(RamBackingRequest::new(vec![MemoryRange::new(
                    BASE..BASE + BLOCK
                )]))
                .build(BASE + BLOCK)
                .await
                .is_err()
        );
        for initial in [
            MemoryRange::new(4096..BLOCK),
            MemoryRange::new(0..2 * BLOCK),
        ] {
            assert!(
                GuestMemoryBuilder::new()
                    .ram_reclaim(BLOCK, vec![initial])
                    .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BLOCK)]))
                    .build(2 * BLOCK)
                    .await
                    .is_err()
            );
        }
    }
}
