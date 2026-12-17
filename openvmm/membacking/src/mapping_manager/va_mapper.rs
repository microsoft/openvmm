// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implements the VA mapper, which maintains a linear virtual address space for
//! all memory mapped into a partition.
//!
//! VA mappers come in two modes:
//!
//! - **Eager**: mappings are pushed by the mapping manager when they are added
//!   and replayed when the mapper is created. Page faults on file-backed ranges
//!   fail immediately — the mapping should already be established. This is the
//!   right mode for the VP process, where hypervisors like KVM do not forward
//!   page faults back to the VMM.
//!
//! - **Lazy**: mappings are not pushed proactively. Instead, page faults
//!   trigger an on-demand request to the mapping manager, which finds the
//!   backing mapping and pushes it to the mapper via Rpc. This avoids the cost
//!   of notifying processes that rarely access certain mappings (e.g.,
//!   device-emulation processes with virtio-fs DAX).
//!
//! In both modes, private memory ranges are committed up front (Windows) or
//! handled transparently by the kernel (Linux).
//!
//! On Windows, the **primary** (local) mapper's writable THP-eligible guest RAM
//! (private *and* shared/section) additionally uses a "deferred protect" scheme
//! for soft large pages: the range is committed/mapped read-only, and the first
//! write fault upgrades a full 2 MB window to read-write and prefetches it (via
//! `page_fault` for host-side writes such as the loader, or `resolve` for guest
//! writes). Faulting a uniform 2 MB region in one operation gives the OS the
//! opportunity to back it with a large page (which the hypervisor can map as a
//! 2 MB SLAT entry) instead of the fragmented small pages that result from
//! dribbled per-page writes. Non-primary (device/DMA) mappers use plain 4 KB
//! read-write pages.
//!
//! When such a range is also *prefetched*, it is populated eagerly at build
//! time instead: it stays read-write (the build-time populate cannot access a
//! read-only mapping) and its per-window first-fault bitmap starts fully set, so
//! `resolve` treats every window as already attempted.

// Soft large pages are a Windows-only optimization; other targets get an
// uninhabited stub with the same interface (`SoftLp::new` returns `None`) so the
// fault paths compile without per-item `cfg`s.
#[cfg_attr(not(windows), path = "va_mapper/soft_lp_stub.rs")]
mod soft_lp;

use self::soft_lp::SoftLp;
use super::manager::DmaRegionProvider;
use super::manager::FileMappingMode;
use super::manager::MapperId;
use super::manager::MapperRequest;
use super::manager::MappingBacking;
use super::manager::MappingError;
use super::manager::MappingParams;
use super::manager::MappingRequest;
use super::manager::MemoryPolicy;
use super::ram_plug_state::RamPlugState;
use crate::RemoteProcess;
use futures::FutureExt;
use futures::executor::block_on;
use futures::future::LocalBoxFuture;
use guestmem::GuestMemoryAccess;
use guestmem::GuestMemoryBackingError;
use guestmem::GuestMemoryErrorKind;
use guestmem::GuestMemorySharing;
use guestmem::PageFaultAction;
use guestmem::PageFaultError;
use guestmem::cached::AccessScope;
use guestmem::cached::CacheBacking;
use guestmem::cached::CacheInvalidation;
use guestmem::cached::CacheMapping;
use guestmem::cached::CachePermissions;
use inspect::Inspect;
use inspect_counters::SharedCounter;
use memory_range::MemoryRange;
use mesh::error::RemoteError;
use mesh::rpc::Rpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use sparse_mmap::SparseMapping;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use thiserror::Error;
use virt::ResolveMemoryFault;
#[cfg(windows)]
use windows_sys::Win32::System::Memory::PAGE_READONLY;
#[cfg(windows)]
use windows_sys::Win32::System::Memory::PAGE_READWRITE;
#[cfg(windows)]
use windows_sys::Win32::System::Memory::PAGE_WRITECOPY;
#[cfg(windows)]
use windows_sys::Win32::System::Memory::SECTION_MAP_READ;
#[cfg(windows)]
use windows_sys::Win32::System::Memory::SECTION_MAP_WRITE;

#[derive(Debug, Error)]
#[error("unexpected page fault")]
struct UnexpectedPageFault;

#[derive(Debug, Error)]
#[error("hugetlb RAM is unplugged")]
struct UnpluggedHugetlb;

/// The role of a [`VaMapper`].
///
/// Exactly one mapper per VM is [`Primary`](Self::Primary): the loader's write
/// target and the partition's fault resolver, and the only mapper for which soft
/// large pages (Windows) are worthwhile, since its host backing drives the
/// guest's SLAT. All other guest-memory access — `guest_memory()` in any
/// process, DMA mappers, and remote partition-backing mappers — is
/// [`Secondary`](Self::Secondary) and uses plain read-write 4 KB pages.
///
/// This is a role, not a location: it is set explicitly at construction rather
/// than inferred from whether the mapping is local, so a remote primary mapper
/// or a local secondary mapper (e.g. a device process's own local mapper) is
/// handled correctly.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum MapperRole {
    /// The single loader/partition mapper; eligible for soft large pages.
    Primary {
        /// Whether the partition delivers guest-memory-access faults to the
        /// VMM. Soft large pages map a window read-only and rely on the
        /// resulting write fault being resolved to raise it, so they are only
        /// enabled when this is set. Carried on the `Primary` variant because it
        /// is meaningless for a secondary mapper.
        supports_memory_fault_resolution: bool,
    },
    /// Any other mapper; plain read-write 4 KB pages.
    Secondary,
}

pub(crate) struct VaMapperConfig {
    pub eager: bool,
    pub role: MapperRole,
    pub supports_locking: bool,
    pub supports_reclaim: bool,
}

/// Properties recorded for each active guest-memory mapping, used to answer
/// per-address queries (private vs. shared, soft-large-page state) without a
/// static snapshot of the RAM layout.
#[derive(Debug)]
struct MappingProps {
    /// Backed by memory private to this mapper — anonymous memory (committed
    /// up front) or a copy-on-write file view — rather than a shared
    /// file/section mapping. This is not SNP guest page visibility.
    private: bool,
    writable: bool,
    /// Whether new `guestmem::cached` views may be admitted for this entry.
    /// Cleared while a retiring unmap or overlapping replacement awaits its
    /// RCU grace period so in-flight cached readers drain before the VA changes.
    cacheable: bool,
    hugetlb: bool,
    ram: Option<Box<RamPlugState>>,
    /// General per-mapping fault counters, always present. See [`FaultStats`].
    stats: FaultStats,
    /// Soft-large-page (Windows THP) state, or `None` when the scheme does not
    /// apply (non-primary/device mappers, read-only or non-THP ranges, and every
    /// non-Windows host). See the [`soft_lp`] module.
    soft_lp: Option<SoftLp>,
}

impl MappingProps {
    /// Builds properties for a surviving edge created by splitting an existing
    /// mapping.
    fn split_survivor(&self) -> Self {
        assert!(
            self.soft_lp.is_none(),
            "cannot split a soft-large-page mapping"
        );
        assert!(self.ram.is_none(), "cannot split a reclaimable RAM mapping");
        assert!(!self.hugetlb, "cannot split a hugetlb mapping");
        Self {
            private: self.private,
            writable: self.writable,
            cacheable: true,
            hugetlb: false,
            ram: None,
            stats: FaultStats::default(),
            soft_lp: None,
        }
    }
}

/// Per-mapping fault counters, exposed via `Inspect`.
///
/// Recorded for every mapping regardless of host OS, role, or backing, so
/// general fault accounting is available even on mappings that never use soft
/// large pages. Kept per mapping — one set of counters per backing, and thus
/// per NUMA node — so they scale for large multi-NUMA-node VMs rather than
/// contending on a single global counter. The counters are plain atomics
/// (`SharedCounter`), bumped in place under the mapping-index read lock.
#[derive(Debug, Default, Inspect)]
struct FaultStats {
    /// Guest memory faults resolved for this mapping.
    guest_faults: SharedCounter,
}

/// A virtual address space mapper for guest memory.
///
/// Maintains a reserved VA range and maps file-backed or anonymous memory
/// into it as directed by the mapping manager.
pub struct VaMapper {
    inner: Arc<MapperInner>,
    id: MapperId,
    process: Option<RemoteProcess>,
    _thread: JoinHandle<()>,
}

impl std::fmt::Debug for VaMapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaMapper")
            .field("inner", &self.inner)
            .field("_thread", &self._thread)
            .finish_non_exhaustive()
    }
}

impl Drop for VaMapper {
    fn drop(&mut self) {
        self.inner.published.store(false, Ordering::Release);
        // Do not join the mapper thread here. The mapping manager must process
        // this request before the mapper request channel closes, and joining in
        // Drop could deadlock if the manager task needs the current executor to
        // make progress. Once the manager removes its sender, the mapper thread
        // exits naturally.
        self.inner
            .req_send
            .send(MappingRequest::RemoveMapper(self.id));
    }
}

impl Inspect for VaMapper {
    /// Contributes each mapping's counters to the shared `mappings` node, keyed
    /// by GPA range, so the stats sit alongside the mapping they describe (the
    /// mapping-manager entry with the same range merges with this one). Every
    /// mapping contributes a `faults` child (general fault accounting); only
    /// soft-large-page mappings (the primary mapper's writable THP ranges on
    /// Windows) additionally contribute a `soft_large_pages` child.
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field(
            "mappings",
            inspect::adhoc(|req| {
                let mut resp = req.respond();
                let mappings = self.inner.mappings.read();
                for (range, props) in &mappings.views {
                    resp.field(
                        &range.to_string(),
                        inspect::adhoc(|req| {
                            let mut resp = req.respond();
                            resp.field("faults", &props.stats);
                            if let Some(sl) = &props.soft_lp {
                                resp.field("soft_large_pages", sl);
                            }
                        }),
                    );
                }
            }),
        );
    }
}

#[derive(Debug)]
struct MapperInner {
    mapping: SparseMapping,
    /// Waiters for lazy mapping requests. `None` after the mapper task exits.
    waiters: Mutex<Option<Vec<MapWaiter>>>,
    /// Index of active mappings recorded as they are established, keyed by GPA.
    /// Written by the mapper task on map/unmap and read by the page-fault and
    /// fault-resolution paths. Replaces a static snapshot of the RAM layout, so
    /// hot-added ranges populate it like any other mapping.
    mappings: mapping_state::MappingState,
    /// Whether this mapper receives mappings eagerly (pushed by the
    /// mapping manager) or lazily (on demand via page faults).
    /// Set by the mapping manager task after replay is complete.
    ///
    /// `Relaxed` ordering is sufficient: this flag is only read by the
    /// page-fault handler to decide between eager-fail and lazy-request
    /// paths. A stale `false` (lazy) is harmless — the lazy path
    /// succeeds because the mapping is already established. The flag
    /// is eventually updated after `SetEager` is processed.
    eager: AtomicBool,
    /// Whether this is the **primary** mapper — the one the partition and the
    /// loader run against. Soft large pages (Windows) are only worthwhile here,
    /// since this is the mapping whose host backing drives the guest's SLAT.
    /// Secondary mappers use plain read-write 4 KB pages. See [`MapperRole`].
    primary: bool,
    /// Whether the partition delivers guest-memory-access faults to the VMM.
    /// Soft large pages map a window read-only and rely on the resulting write
    /// fault being resolved to raise it, so without fault resolution they would
    /// wedge on the first guest write; the primary mapper only enables them when
    /// this is set.
    supports_memory_fault_resolution: bool,
    req_send: mesh::Sender<MappingRequest>,
    fault_send: mesh::Sender<(MapperId, MemoryRange)>,
    /// A returned VaMapper handle can own cached views. Failed registration
    /// and final handle drop cannot have any such readers of this reservation.
    published: AtomicBool,
    /// Fixed backing capability for persistent user and kernel page locks.
    /// This does not describe current page access or I/O policy.
    supports_locking: bool,
}

#[derive(Clone)]
struct HostAccess(std::sync::Weak<dyn virt::PartitionHostAccess>);

impl std::fmt::Debug for HostAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HostAccess").finish_non_exhaustive()
    }
}

mod mapping_state {
    use super::CacheBacking;
    use super::CacheInvalidation;
    use super::HostAccess;
    use super::MappingProps;
    use super::MemoryRange;
    use super::UnexpectedPageFault;
    use guestmem::GuestMemoryBackingError;
    use parking_lot::Mutex;
    use parking_lot::RwLock;
    use parking_lot::RwLockReadGuard;
    #[cfg(windows)]
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::OnceLock;
    #[cfg(windows)]
    use std::sync::atomic::AtomicU64;
    #[cfg(windows)]
    use std::sync::atomic::Ordering;

    #[derive(Debug, Default)]
    pub(super) struct MappingIndex {
        /// Disjoint, sorted by guest address. The write guard protects both
        /// the view and its plug bits; readers need no second lock.
        pub views: Vec<(MemoryRange, MappingProps)>,
        /// Only pins observe prepare. Cached readers use the committed bits
        /// until commit invalidates their generation and waits for them.
        withdrawing: Option<MemoryRange>,
    }

    pub(super) enum PinError {
        Unknown(usize),
        Closed(u64),
    }

    impl PinError {
        pub(super) fn into_error(self, gpns: &[u64]) -> GuestMemoryBackingError {
            match self {
                Self::Unknown(i) => GuestMemoryBackingError::other(
                    gpns[i].wrapping_mul(hvdef::HV_PAGE_SIZE),
                    UnexpectedPageFault,
                ),
                Self::Closed(addr) => GuestMemoryBackingError::other(
                    addr,
                    std::io::Error::other("mapping is not lockable"),
                ),
            }
        }
    }

    impl MappingIndex {
        pub(super) fn view(&self, address: u64) -> Option<&(MemoryRange, MappingProps)> {
            let i = self
                .views
                .partition_point(|(range, _)| range.end() <= address);
            self.views
                .get(i)
                .filter(|(range, _)| range.contains_addr(address))
        }

        pub(super) fn is_unplugged_hugetlb(&self, address: u64) -> bool {
            self.view(address).is_some_and(|(_, props)| {
                props.hugetlb
                    && props
                        .ram
                        .as_ref()
                        .is_some_and(|ram| !ram.is_plugged(address))
            })
        }

        pub(super) fn first_unknown(&self, gpns: &[u64]) -> Option<usize> {
            gpns.iter().position(|&gpn| {
                !gpn.checked_mul(hvdef::HV_PAGE_SIZE)
                    .is_some_and(|addr| self.view(addr).is_some())
            })
        }
    }

    /// Incremented on Windows under `mappings.write()` whenever a split or
    /// overlapping replacement transiently tears down and remaps an existing
    /// host VA view. Monotonic process-wide so recycled VA reservations cannot
    /// collide with a prior mapper's generation in `LAST_EAGER_RETRY`.
    #[cfg(windows)]
    static VA_TRANSITION_GEN: AtomicU64 = AtomicU64::new(0);

    /// Committed plug changes invalidate the cache. Retiring old cached
    /// views still requires a separate RCU grace period.
    #[derive(Debug, Default)]
    pub(super) struct MappingState {
        mappings: RwLock<MappingIndex>,
        /// Only requests that include reclaimable RAM need an unlock. Count
        /// their original GPNs, not the current views: guestmem returns the
        /// entire list (including duplicates) even if an overlay has changed.
        pins: Option<Box<Mutex<BTreeMap<u64, usize>>>>,
        invalidation: Arc<CacheInvalidation>,
        /// Weak to avoid a reference cycle with the partition.
        host_access: OnceLock<HostAccess>,
    }

    fn split_out(views: &mut Vec<(MemoryRange, MappingProps)>, cut: MemoryRange) {
        if cut.is_empty() {
            return;
        }
        let start_idx = views.partition_point(|(r, _)| r.end() <= cut.start());
        let end_idx =
            start_idx + views[start_idx..].partition_point(|(r, _)| r.start() < cut.end());
        if start_idx == end_idx {
            return;
        }
        let mut replacements = Vec::new();
        for (view, props) in views.drain(start_idx..end_idx) {
            if view.start() < cut.start() {
                replacements.push((
                    MemoryRange::new(view.start()..cut.start()),
                    props.split_survivor(),
                ));
            }
            if view.end() > cut.end() {
                replacements.push((
                    MemoryRange::new(cut.end()..view.end()),
                    props.split_survivor(),
                ));
            }
        }
        views.splice(start_idx..start_idx, replacements);
    }

    #[cfg(windows)]
    fn restore_cacheable(views: &mut [(MemoryRange, MappingProps)], range: MemoryRange) {
        for (view, props) in views {
            if view.overlaps(&range) {
                props.cacheable = true;
            }
        }
    }

    impl MappingState {
        pub(super) fn new(supports_reclaim: bool) -> Self {
            Self {
                pins: supports_reclaim.then(Default::default),
                ..Self::default()
            }
        }

        pub(super) fn supports_reclaim(&self) -> bool {
            self.pins.is_some()
        }

        pub(super) fn acquire(&self, gpns: &[u64]) -> Result<bool, PinError> {
            let Some(pins) = &self.pins else {
                return Ok(false);
            };
            let index = self.read();
            let mut needs_unlock = false;
            for (i, &gpn) in gpns.iter().enumerate() {
                let addr = gpn
                    .checked_mul(hvdef::HV_PAGE_SIZE)
                    .ok_or(PinError::Unknown(i))?;
                let (_, view) = index.view(addr).ok_or(PinError::Unknown(i))?;
                if let Some(ram) = &view.ram {
                    if !ram.is_plugged(addr)
                        || index.withdrawing.is_some_and(|r| r.contains_addr(addr))
                    {
                        return Err(PinError::Closed(addr));
                    }
                    needs_unlock = true;
                }
            }
            if !needs_unlock {
                return Ok(false);
            }
            let mut pins = pins.lock();
            for &gpn in gpns {
                *pins.entry(gpn).or_default() += 1;
            }
            Ok(true)
        }

        pub(super) fn read(&self) -> RwLockReadGuard<'_, MappingIndex> {
            self.mappings.read()
        }

        pub(super) fn cache_backing(&self) -> CacheBacking {
            CacheBacking::dynamic(self.invalidation.clone())
        }

        pub(super) fn prepare_unplug(&self, range: MemoryRange) -> bool {
            // Pin acquisition holds the read side until its whole list has
            // been recorded. A pin acquired on RAM survives structural unmap.
            let mut index = self.mappings.write();
            let gpns = range.start() / hvdef::HV_PAGE_SIZE..range.end() / hvdef::HV_PAGE_SIZE;
            if self
                .pins
                .as_ref()
                .is_some_and(|pins| pins.lock().range(gpns).next().is_some())
            {
                return false;
            }
            assert!(index.withdrawing.replace(range).is_none());
            true
        }

        pub(super) fn abort_unplug(&self, range: MemoryRange) {
            // Abort is broadcast even to a mapper that returned Busy.
            if let Some(pending) = self.mappings.write().withdrawing.take() {
                assert_eq!(pending, range);
            }
        }

        pub(super) fn set_ram_plugged(&self, range: MemoryRange, plugged: bool) -> bool {
            let mut index = self.mappings.write();
            if !plugged {
                assert_eq!(index.withdrawing.take(), Some(range));
            }
            let mut changed = false;
            for (view, props) in &mut index.views {
                let part = view.intersection(&range);
                if let Some(ram) = &mut props.ram
                    && !part.is_empty()
                {
                    changed |= ram.set_plugged(part, plugged);
                }
            }
            if changed {
                self.invalidation.invalidate();
            }
            changed
        }

        pub(super) fn host_access(&self) -> Option<&HostAccess> {
            self.host_access.get()
        }

        pub(super) fn install_host_access(&self, host_access: Arc<dyn virt::PartitionHostAccess>) {
            assert!(
                self.host_access
                    .set(HostAccess(Arc::downgrade(&host_access)))
                    .is_ok(),
                "host access is already installed"
            );
            self.invalidation.invalidate();
        }

        /// Closes `guestmem::cached` admission for every existing mapping that
        /// overlaps `range`, while keeping the entries present in the index so
        /// guest fault resolution and non-cached accesses continue to see the
        /// still-live VA while RCU readers drain.
        ///
        /// Rejects partial splits of soft-large-page or reclaimable RAM views
        /// before mutating admission or any host VA.
        ///
        /// Returns the bounding range of `range` and all overlapped mappings,
        /// or `None` if no existing mapping overlaps `range`.
        pub(super) fn begin_transition(
            &self,
            range: MemoryRange,
        ) -> Result<Option<MemoryRange>, super::MappingError> {
            if range.is_empty() {
                return Ok(None);
            }
            let mut mappings = self.mappings.write();
            let mut min_start = range.start();
            let mut max_end = range.end();
            let mut overlapped = false;
            for (view, props) in &mappings.views {
                if !view.overlaps(&range) {
                    continue;
                }
                overlapped = true;
                let partial = view.start() < range.start() || view.end() > range.end();
                if partial {
                    if props.soft_lp.is_some() {
                        return Err(super::MappingError::new(
                            range,
                            std::io::Error::new(
                                std::io::ErrorKind::Unsupported,
                                "cannot split a soft-large-page mapping",
                            ),
                        ));
                    }
                    if props.ram.is_some() {
                        return Err(super::MappingError::new(
                            range,
                            std::io::Error::new(
                                std::io::ErrorKind::Unsupported,
                                "cannot split a reclaimable RAM mapping",
                            ),
                        ));
                    }
                }
                min_start = min_start.min(view.start());
                max_end = max_end.max(view.end());
            }
            if !overlapped {
                return Ok(None);
            }
            for (view, props) in &mut mappings.views {
                if view.overlaps(&range) {
                    props.cacheable = false;
                }
            }
            self.invalidation.invalidate();
            Ok(Some(MemoryRange::new(min_start..max_end)))
        }

        /// Executes `unmap_va` while holding the mapping index write lock so
        /// concurrent fault resolvers wait until any platform VA split/remap
        /// completes, then removes `range` and preserves surviving split edges.
        pub(super) fn finish_unmap<E>(
            &self,
            range: MemoryRange,
            unmap_va: impl FnOnce() -> Result<(), E>,
        ) -> Result<(), E> {
            if range.is_empty() {
                return Ok(());
            }
            let mut mappings = self.mappings.write();
            unmap_va()?;
            split_out(&mut mappings.views, range);
            #[cfg(windows)]
            VA_TRANSITION_GEN.fetch_add(1, Ordering::Release);
            self.invalidation.invalidate();
            Ok(())
        }

        /// Executes `map_va` while holding the mapping index write lock so
        /// concurrent fault resolvers wait until any platform VA split/remap
        /// completes, then installs `props` for `range` while preserving
        /// surviving split edges.
        pub(super) fn finish_replace<E>(
            &self,
            range: MemoryRange,
            props: MappingProps,
            is_overlap: bool,
            map_va: impl FnOnce() -> Result<(), E>,
        ) -> Result<(), E> {
            if range.is_empty() {
                return Ok(());
            }
            #[cfg(not(windows))]
            let _ = is_overlap;
            let mut mappings = self.mappings.write();
            match map_va() {
                Ok(()) => {
                    split_out(&mut mappings.views, range);
                    let i = mappings
                        .views
                        .partition_point(|(view, _)| view.end() <= range.start());
                    assert!(
                        mappings
                            .views
                            .get(i)
                            .is_none_or(|(view, _)| view.start() >= range.end()),
                        "mapping index range should be clear after split"
                    );
                    mappings.views.insert(i, (range, props));
                    #[cfg(windows)]
                    if is_overlap {
                        VA_TRANSITION_GEN.fetch_add(1, Ordering::Release);
                    }
                    self.invalidation.invalidate();
                    Ok(())
                }
                Err(err) => {
                    // On Windows, `SparseMapping::map` restores overlapped
                    // shared section views under its lock before returning, so
                    // the prior mappings are live and cache admission can be
                    // reopened immediately. On Unix, a late `mmap(MAP_FIXED)`
                    // failure can discard overlapped VMAs, so leave
                    // `cacheable = false` until `MappingManager` rolls back and
                    // remaps the old slices.
                    #[cfg(windows)]
                    if is_overlap {
                        restore_cacheable(&mut mappings.views, range);
                        VA_TRANSITION_GEN.fetch_add(1, Ordering::Release);
                        self.invalidation.invalidate();
                    }
                    Err(err)
                }
            }
        }

        /// On Windows, checks whether an eager host `page_fault` raced with a
        /// transient `SparseMapping` split/remap window.
        ///
        /// Acquiring `self.mappings.read()` blocks until any in-flight VA
        /// transition completes. Retries at most once per transition generation
        /// on the current thread so genuine faults (e.g. truncated backing
        /// files) still fail cleanly instead of looping.
        #[cfg(windows)]
        pub(super) fn should_retry_eager_fault(
            &self,
            address: u64,
            len: usize,
            write: bool,
        ) -> bool {
            thread_local! {
                static LAST_EAGER_RETRY: Cell<u64> = const { Cell::new(0) };
            }
            let Some(end) = address.checked_add(len as u64) else {
                return false;
            };
            let mappings = self.mappings.read();
            let generation = VA_TRANSITION_GEN.load(Ordering::Acquire);
            if generation == 0 {
                return false;
            }
            let mut cursor = address;
            if len == 0 {
                let Some((_, props)) = mappings.view(cursor) else {
                    return false;
                };
                if write && !props.writable {
                    return false;
                }
            } else {
                while cursor < end {
                    let Some((view, props)) = mappings.view(cursor) else {
                        return false;
                    };
                    if write && !props.writable {
                        return false;
                    }
                    cursor = end.min(view.end());
                }
            }
            if LAST_EAGER_RETRY.get() == generation {
                return false;
            }
            LAST_EAGER_RETRY.set(generation);
            true
        }

        #[cfg(test)]
        pub(super) fn record(&self, range: MemoryRange, props: MappingProps) {
            if range.is_empty() {
                return;
            }
            let mut mappings = self.mappings.write();
            let i = mappings
                .views
                .partition_point(|(view, _)| view.end() <= range.start());
            assert!(
                mappings
                    .views
                    .get(i)
                    .is_none_or(|(view, _)| view.start() >= range.end()),
                "overlap must be retired before mapping"
            );
            mappings.views.insert(i, (range, props));
            self.invalidation.invalidate();
        }

        pub(super) fn retire(&self, range: MemoryRange) {
            if range.is_empty() {
                return;
            }
            let mut mappings = self.mappings.write();
            mappings.views.retain(|(view, _)| !view.overlaps(&range));
            self.invalidation.invalidate();
        }

        pub(super) fn release(&self, gpns: &[u64]) {
            let mut pins = self
                .pins
                .as_ref()
                .expect("only reclaimable RAM needs unlock")
                .lock();
            for &gpn in gpns {
                let count = pins.get_mut(&gpn).expect("balanced page unlock");
                *count -= 1;
                if *count == 0 {
                    pins.remove(&gpn);
                }
            }
        }

        #[cfg(test)]
        pub(super) fn assert_unlocked(&self) {
            assert!(
                self.mappings
                    .try_write_for(std::time::Duration::from_secs(1))
                    .is_some()
            );
        }
    }
}

/// A pending lazy mapping request.
#[derive(Debug)]
struct MapWaiter {
    range: MemoryRange,
    writable: bool,
    done: mesh::OneshotSender<bool>,
}

impl MapWaiter {
    /// Check whether the established mapping satisfies this waiter.
    /// Returns `Some(true)` if fully satisfied, `Some(false)` if the
    /// mapping doesn't meet requirements (e.g., read-only when write
    /// needed), or `None` if the waiter still has remaining range.
    fn complete(&mut self, range: MemoryRange, writable: Option<bool>) -> Option<bool> {
        if range.contains_addr(self.range.start()) {
            if writable.is_none_or(|writable| self.writable && !writable) {
                return Some(false);
            }
            let new_start = self.range.end().min(range.end());
            let remaining = MemoryRange::new(new_start..self.range.end());
            if remaining.is_empty() {
                return Some(true);
            }
            tracing::debug!(%remaining, "waiting for more");
            self.range = remaining;
        }
        None
    }
}

struct MapperTask {
    inner: Arc<MapperInner>,
}

enum PendingVaOpKind {
    Unmap {
        range: MemoryRange,
        rpc: Rpc<(), ()>,
    },
    RetainMapping {
        rpc: Rpc<(), ()>,
    },
    ReplaceEager {
        params: MappingParams,
        rpc: Rpc<(), Result<(), RemoteError>>,
    },
}

struct PendingVaOp {
    /// Bounding range of the retiring operation and any overlapped views, or
    /// `None` when the VA itself is retained (dynamic RAM unplug).
    blocked_range: Option<MemoryRange>,
    kind: PendingVaOpKind,
    drain: LocalBoxFuture<'static, ()>,
}

impl PendingVaOp {
    fn new(
        inner: Arc<MapperInner>,
        blocked_range: Option<MemoryRange>,
        kind: PendingVaOpKind,
        driver: &DefaultDriver,
    ) -> Self {
        let mut timer = PolledTimer::new(driver);
        Self {
            blocked_range,
            kind,
            drain: async move {
                inner.drain_cached_readers(&mut timer).await;
            }
            .boxed_local(),
        }
    }
}

impl MapperTask {
    async fn run(mut self, mut req_recv: mesh::Receiver<MapperRequest>, driver: DefaultDriver) {
        // Retirement closes admission first, then keeps servicing requests:
        // an admitted reader may need an unrelated lazy fault before it exits.
        let mut pending: Option<PendingVaOp> = None;
        loop {
            enum Event {
                Request(Result<MapperRequest, mesh::RecvError>),
                Drained,
            }
            let event = {
                let mut drain = std::pin::pin!(
                    async {
                        if let Some(pending) = &mut pending {
                            pending.drain.as_mut().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }
                    .fuse()
                );
                let mut request = std::pin::pin!(req_recv.recv().fuse());
                futures::select! {
                    request = request => Event::Request(request),
                    () = drain => Event::Drained,
                }
            };
            let req = match event {
                Event::Request(Ok(req)) => req,
                Event::Request(Err(_)) => break,
                Event::Drained => {
                    // No reader can still hold a cached view from before
                    // invalidation. Apply any VA mutation under the mapping
                    // index write lock so concurrent fault resolvers wait for
                    // Windows split/remap transitions. Dynamic unplug keeps
                    // the VA but may reclaim pages once we acknowledge.
                    let pending = pending.take().unwrap();
                    match pending.kind {
                        PendingVaOpKind::Unmap { range, rpc } => {
                            self.inner
                                .mappings
                                .finish_unmap(range, || {
                                    self.inner
                                        .mapping
                                        .unmap(range.start() as usize, range.len() as usize)
                                })
                                .expect("invalidate request should be valid");
                            rpc.complete(());
                        }
                        PendingVaOpKind::RetainMapping { rpc } => {
                            rpc.complete(());
                        }
                        PendingVaOpKind::ReplaceEager { params, rpc } => {
                            let result = self.apply_map(params, true);
                            rpc.complete(result.map_err(RemoteError::new));
                        }
                    }
                    continue;
                }
            };
            match req {
                MapperRequest::PrepareUnplug(rpc) => {
                    rpc.handle_sync(|range| self.inner.mappings.prepare_unplug(range))
                }
                MapperRequest::AbortUnplug(rpc) => rpc.handle_sync(|range| {
                    self.inner.mappings.abort_unplug(range);
                }),
                MapperRequest::DiscardPrivateRam(rpc) => rpc.handle_failable_sync(|range| {
                    anyhow::ensure!(!range.is_empty(), "empty private discard range");
                    anyhow::ensure!(pending.is_none(), "private RAM readers have not drained");
                    let mappings = self.inner.mappings.read();
                    let mut cursor = range.start();
                    while cursor < range.end() {
                        let Some((view, props)) = mappings.view(cursor) else {
                            anyhow::bail!("private discard range is not mapped");
                        };
                        anyhow::ensure!(props.private, "discard range is not private RAM");
                        let part = MemoryRange::new(cursor..range.end().min(view.end()));
                        let Some(ram) = &props.ram else {
                            anyhow::bail!("discard range is not reclaimable RAM");
                        };
                        anyhow::ensure!(
                            ram.bits(part.start(), part.end()).not_any(),
                            "discard range is not closed for reclaim"
                        );
                        cursor = part.end();
                    }
                    self.inner
                        .mapping
                        .decommit(range.start() as usize, range.len() as usize)?;
                    Ok::<_, anyhow::Error>(())
                }),
                MapperRequest::Unmap(rpc) => {
                    assert!(
                        pending.is_none(),
                        "mapping manager serializes invalidations"
                    );
                    let (range, rpc) = rpc.split();
                    tracing::debug!(%range, "invalidate received");
                    let Some(blocked_range) =
                        self.inner.mappings.begin_transition(range).expect(
                            "unsupported partial unmap should be rejected by mapping manager",
                        )
                    else {
                        self.wake_waiters(range, None);
                        rpc.complete(());
                        continue;
                    };
                    self.wake_waiters(range, None);
                    if !self.inner.published.load(Ordering::Acquire) {
                        self.inner
                            .mappings
                            .finish_unmap(range, || {
                                self.inner
                                    .mapping
                                    .unmap(range.start() as usize, range.len() as usize)
                            })
                            .expect("invalidate request should be valid");
                        rpc.complete(());
                        continue;
                    }
                    // Retire cached readers, not long-lived page locks, while
                    // preserving the old VA until readers drain.
                    pending = Some(PendingVaOp::new(
                        self.inner.clone(),
                        Some(blocked_range),
                        PendingVaOpKind::Unmap { range, rpc },
                        &driver,
                    ));
                }
                MapperRequest::SetRamPlugged(rpc) => {
                    let ((range, plugged), rpc) = rpc.split();
                    let changed = self.inner.mappings.set_ram_plugged(range, plugged);
                    if !changed || plugged || !self.inner.published.load(Ordering::Acquire) {
                        rpc.complete(());
                    } else {
                        assert!(pending.is_none(), "mapping manager serializes retirement");
                        pending = Some(PendingVaOp::new(
                            self.inner.clone(),
                            None,
                            PendingVaOpKind::RetainMapping { rpc },
                            &driver,
                        ));
                    }
                }
                MapperRequest::MapEager(rpc) => {
                    let (params, rpc) = rpc.split();
                    // Do not repopulate a retiring range before its readers drain.
                    if pending
                        .as_ref()
                        .is_some_and(|p| p.blocked_range.is_some_and(|r| r.overlaps(&params.range)))
                    {
                        rpc.complete(Err(RemoteError::new(MappingError::new(
                            params.range,
                            std::io::Error::other("mapping is being retired"),
                        ))));
                        continue;
                    }
                    tracing::debug!(range = %params.range, "eager mapping received");
                    match self.inner.mappings.begin_transition(params.range) {
                        Ok(Some(blocked_range)) => {
                            assert!(
                                pending.is_none(),
                                "mapping manager serializes overlapping updates"
                            );
                            self.wake_waiters(params.range, None);
                            if !self.inner.published.load(Ordering::Acquire) {
                                let result = self.apply_map(params, true);
                                rpc.complete(result.map_err(RemoteError::new));
                            } else {
                                // Keep the existing VA live during the RCU grace
                                // period, then atomically replace it (MAP_FIXED on
                                // Linux; write-locked split/remap on Windows).
                                pending = Some(PendingVaOp::new(
                                    self.inner.clone(),
                                    Some(blocked_range),
                                    PendingVaOpKind::ReplaceEager { params, rpc },
                                    &driver,
                                ));
                            }
                        }
                        Ok(None) => {
                            let result = self.apply_map(params, false);
                            rpc.complete(result.map_err(RemoteError::new));
                        }
                        Err(err) => {
                            rpc.complete(Err(RemoteError::new(err)));
                        }
                    }
                }
                MapperRequest::MapLazy(params) => {
                    tracing::debug!(range = %params.range, "lazy mapping received");
                    let (range, writable) = (params.range, params.writable);
                    if pending
                        .as_ref()
                        .is_some_and(|p| p.blocked_range.is_some_and(|r| r.overlaps(&range)))
                    {
                        self.wake_waiters(range, None);
                        continue;
                    }
                    match self.map_lazy(params) {
                        Ok(()) => self.wake_waiters(range, Some(writable)),
                        Err(e) => {
                            tracing::error!(
                                error = &e as &dyn std::error::Error,
                                %range,
                                "failed to map file for range"
                            );
                            self.wake_waiters(range, None);
                        }
                    }
                }
                MapperRequest::NoMapping(range) => {
                    // Wake up waiters. They'll see a failure when they try
                    // to access the VA.
                    tracing::debug!(%range, "no mapping received for range");
                    self.wake_waiters(range, None);
                }
                MapperRequest::SetEager(rpc) => rpc.handle_sync(|()| {
                    tracing::debug!("mapper upgraded to eager");
                    self.inner.eager.store(true, Ordering::Relaxed);
                }),
            }
        }
        // Don't allow more waiters.
        let waiters = self.inner.waiters.lock().take();
        drop(waiters);
        // Channel closure retires the whole reservation, including any pending
        // update. Published handles may still own admitted views.
        self.inner
            .mappings
            .retire(MemoryRange::new(0..self.inner.mapping.len() as u64));
        self.inner
            .drain_cached_readers(&mut PolledTimer::new(&driver))
            .await;
        self.inner
            .mapping
            .unmap(0, self.inner.mapping.len())
            .expect("mapper shutdown range should be valid");
        if let Some(pending) = pending {
            match pending.kind {
                PendingVaOpKind::Unmap { rpc, .. } | PendingVaOpKind::RetainMapping { rpc } => {
                    rpc.complete(())
                }
                PendingVaOpKind::ReplaceEager { params, rpc } => {
                    rpc.complete(Err(RemoteError::new(MappingError::new(
                        params.range,
                        std::io::Error::other("mapper shutting down"),
                    ))));
                }
            }
        }
    }

    /// Establishes a lazy mapping in the VA space without replacing existing
    /// distinct mappings.
    fn map_lazy(&self, params: MappingParams) -> Result<(), MappingError> {
        {
            let mappings = self.inner.mappings.read();
            if mappings
                .view(params.range.start())
                .is_some_and(|(range, _)| *range == params.range)
            {
                // Multiple faults can request the same immutable mapping.
                // Do not replace its VA while existing readers are using it.
                return Ok(());
            }
            if mappings
                .views
                .iter()
                .any(|(r, _)| r.overlaps(&params.range))
            {
                return Err(MappingError::new(
                    params.range,
                    std::io::Error::other("overlapping mapping was not invalidated"),
                ));
            }
        }
        self.apply_map(params, false)
    }

    /// Establishes a mapping in the VA space under the mapping-index write lock,
    /// dispatching on how it is backed.
    fn apply_map(&self, params: MappingParams, is_overlap: bool) -> Result<(), MappingError> {
        // Soft large pages apply only to writable THP-eligible RAM on the primary
        // mapper (Windows); `SoftLp::new` returns `None` otherwise. See the
        // `soft_lp` module. They also depend on the partition delivering write
        // faults to raise deferred-protect windows, so don't even build one when
        // the partition can't resolve faults. Copy-on-write views never use
        // them: the scheme raises each window to `PAGE_READWRITE`, but a
        // copy-on-write view must stay `PAGE_WRITECOPY` so that writes stay
        // private.
        let copy_on_write = matches!(params.backing, MappingBacking::CopyOnWriteFile { .. });
        let soft_lp = if self.inner.supports_memory_fault_resolution && !copy_on_write {
            SoftLp::new(
                params.range,
                &params.policy,
                params.writable,
                self.inner.primary,
            )
        } else {
            None
        };

        // Deferred protect (map read-only, raise on the first write fault) drives
        // the lazy soft-LP path; prefetched ranges are populated read-write
        // eagerly at build time instead.
        let deferred_protect = soft_lp.as_ref().is_some_and(SoftLp::deferred_protect);
        let private = params.backing.is_private();
        let props = MappingProps {
            private,
            writable: params.writable,
            cacheable: true,
            hugetlb: matches!(params.backing, MappingBacking::Hugetlb { .. }),
            ram: params.ram.clone().map(Box::new),
            stats: FaultStats::default(),
            soft_lp,
        };

        self.inner
            .mappings
            .finish_replace(params.range, props, is_overlap, || match &params.backing {
                MappingBacking::File {
                    mappable,
                    file_offset,
                }
                | MappingBacking::Hugetlb {
                    mappable,
                    file_offset,
                    ..
                } => self.map_file(
                    &params,
                    mappable,
                    *file_offset,
                    FileMappingMode::Shared,
                    deferred_protect,
                ),
                MappingBacking::CopyOnWriteFile {
                    mappable,
                    file_offset,
                } => self.map_file(
                    &params,
                    mappable,
                    *file_offset,
                    FileMappingMode::CopyOnWrite,
                    deferred_protect,
                ),
                MappingBacking::Private => self.map_private(&params, deferred_protect),
            })
    }

    /// Maps a file-backed region into the VA space, shared or copy-on-write
    /// according to `mode`, applying NUMA policy where supported.
    fn map_file(
        &self,
        params: &MappingParams,
        mappable: &super::mappable::Mappable,
        file_offset: u64,
        mode: FileMappingMode,
        deferred_protect: bool,
    ) -> Result<(), MappingError> {
        let &MappingParams {
            range,
            backing: _,
            writable,
            mapping_type: _,
            ram: _,
            policy:
                MemoryPolicy {
                    numa_node,
                    transparent_hugepages,
                    prefetch: _,
                },
        } = params;
        #[cfg(target_os = "linux")]
        let hugetlb = matches!(params.backing, MappingBacking::Hugetlb { .. });
        // A deferred-protect range is mapped read-write (so the view has write
        // access and its pages can be raised back to read-write on the first
        // write fault) and then immediately protected down to read-only just
        // below. Mapping the view read-only up front instead would create a view
        // whose pages cannot be raised to read-write later (`VirtualProtect`
        // fails with ERROR_INVALID_PARAMETER). Deferred protect implies
        // `writable`. A writable copy-on-write view is mapped `PAGE_WRITECOPY`
        // with read-only section access, so its writes go to private pages
        // rather than to the section.
        #[cfg(windows)]
        let (protect, access) = match (mode, writable) {
            (_, false) => (PAGE_READONLY, SECTION_MAP_READ),
            (FileMappingMode::Shared, true) => {
                (PAGE_READWRITE, SECTION_MAP_READ | SECTION_MAP_WRITE)
            }
            (FileMappingMode::CopyOnWrite, true) => (PAGE_WRITECOPY, SECTION_MAP_READ),
        };
        // `deferred_protect` is only consulted on Windows below; keep it live on
        // other targets so the shared parameter doesn't warn.
        let _ = deferred_protect;
        let map_result = cfg_select! {
            windows => self.inner.mapping.map_view_of_file_access(
                range.start() as usize,
                range.len() as usize,
                mappable,
                file_offset,
                protect,
                access,
                numa_node,
            ),
            _ => match mode {
                #[cfg(target_os = "linux")]
                FileMappingMode::Shared if hugetlb =>
                    self.inner.mapping.map_file_no_reserve(
                        range.start() as usize,
                        range.len() as usize,
                        mappable,
                        file_offset,
                        writable,
                    ),
                FileMappingMode::Shared => self.inner.mapping.map_file(
                    range.start() as usize,
                    range.len() as usize,
                    mappable,
                    file_offset,
                    writable,
                ),
                FileMappingMode::CopyOnWrite => self.inner.mapping.map_file_copy_on_write(
                    range.start() as usize,
                    range.len() as usize,
                    mappable,
                    file_offset,
                    writable,
                ),
            },
        };

        if let Err(e) = map_result {
            return Err(MappingError::new(range, e));
        }

        // Deferred protect: lower the freshly-mapped writable view to read-only
        // so the first write faults; `page_fault`/`resolve` then raise the
        // touched 2 MB window back to read-write.
        #[cfg(windows)]
        if deferred_protect {
            if let Err(e) = self.inner.mapping.protect(
                range.start() as usize,
                range.len() as usize,
                PAGE_READONLY,
            ) {
                let _ = self
                    .inner
                    .mapping
                    .unmap(range.start() as usize, range.len() as usize);
                return Err(MappingError::new(range, e));
            }
        }

        // Mark shared (file-backed) RAM as THP-eligible. This is advisory:
        // on Linux the kernel honors it for shmem/tmpfs (memfd) mappings
        // according to `/sys/kernel/mm/transparent_hugepage/shmem_enabled`.
        // The kernel may accept the advice without allocating huge pages;
        // advice failures are logged but do not fail the mapping.
        cfg_select! {
            target_os = "linux" => {
                if transparent_hugepages && !hugetlb {
                    if let Err(e) = self
                        .inner
                        .mapping
                        .madvise_hugepage(range.start() as usize, range.len() as usize)
                    {
                        tracing::warn!(
                            error = &e as &dyn std::error::Error,
                            %range,
                            "failed to mark shared RAM as THP eligible"
                        );
                    }
                }
            }
            _ => {
                let _ = transparent_hugepages;
            }
        }

        cfg_select! {
            target_os = "linux" => {
                // Hugetlb startup and plug allocations use the allocating
                // thread's NUMA policy. This binding is for faults through
                // the mapping, not those explicit allocations.
                if let Some(node) = numa_node {
                    if let Err(e) = self.inner.mapping.mbind_at(
                        range.start() as usize,
                        range.len() as usize,
                        node,
                    ) {
                        tracing::error!(
                            error = &e as &dyn std::error::Error,
                            %range,
                            node,
                            "failed to bind shared RAM mapping to host NUMA node"
                        );
                    }
                }
            }
            windows => {
                // NUMA handled by the map_view_of_file_access call above.
                let _ = numa_node;
            }
            _ => {
                assert!(
                    numa_node.is_none(),
                    "NUMA not supported on this platform; should have been rejected at build time"
                );
            }
        }

        Ok(())
    }

    /// Commits private anonymous memory for a range into the VA space.
    ///
    /// This replaces the reserved placeholder at `range` with committed
    /// anonymous pages, optionally bound to a host NUMA node and marked
    /// eligible for Transparent Huge Pages.
    fn map_private(
        &self,
        params: &MappingParams,
        deferred_protect: bool,
    ) -> Result<(), MappingError> {
        let &MappingParams {
            range,
            backing: _,
            writable: _,
            mapping_type: _,
            ram: _,
            policy:
                MemoryPolicy {
                    numa_node,
                    transparent_hugepages,
                    prefetch: _,
                },
        } = params;
        let offset = range.start() as usize;
        let len = range.len() as usize;

        // On Windows, deferred-protect private RAM commits read-only so the first
        // write faults and a full 2 MB window can be raised to read-write and
        // materialized at once, giving the loader (and guest) large pages.
        // Elsewhere this flag is ignored.
        if let Err(e) = self.inner.alloc(offset, len, numa_node, deferred_protect) {
            return Err(MappingError::new(range, e));
        }

        // Name the range so it's identifiable in /proc/{pid}/smaps.
        self.inner
            .mapping
            .set_name(offset, len, "guest-ram-private");

        cfg_select! {
            target_os = "linux" => {
                if transparent_hugepages {
                    if let Err(e) = self.inner.mapping.madvise_hugepage(offset, len) {
                        tracing::warn!(
                            error = &e as &dyn std::error::Error,
                            %range,
                            "failed to mark private RAM as THP eligible"
                        );
                    }
                }
            }
            _ => {
                let _ = transparent_hugepages;
            }
        }

        Ok(())
    }

    fn wake_waiters(&mut self, range: MemoryRange, writable: Option<bool>) {
        let completed = {
            let mut waiters = self.inner.waiters.lock();
            let waiters = waiters.as_mut().unwrap();
            let mut completed = Vec::new();
            let mut i = 0;
            while i < waiters.len() {
                if let Some(success) = waiters[i].complete(range, writable) {
                    completed.push((waiters.swap_remove(i).done, success));
                } else {
                    i += 1;
                }
            }
            completed
        };
        for (done, success) in completed {
            done.send(success);
        }
    }
}

#[derive(Debug, Error)]
pub enum VaMapperError {
    #[error("failed to communicate with the memory manager")]
    MemoryManagerGone(#[source] RpcError),
    #[error("failed to register mapper")]
    Registration(#[source] RemoteError),
    #[error("failed to reserve address space")]
    Reserve(#[source] std::io::Error),
}

/// Error returned when a lazy mapping request cannot be fulfilled.
#[derive(Debug, Error)]
#[error("no mapping for {0}")]
pub struct NoMapping(MemoryRange);

impl MapperInner {
    async fn drain_cached_readers(&self, timer: &mut PolledTimer) {
        if self.published.load(Ordering::Acquire) {
            guestmem::rcu()
                .synchronize(async |duration| {
                    timer.sleep(duration).await;
                })
                .await;
        }
    }

    /// Request that the mapping manager send mappings for the given range.
    ///
    /// Registers a waiter, sends a fault request (fire-and-forget), and
    /// awaits the waiter oneshot. The mapping manager will send `MapLazy`
    /// or `NoMapping` messages to the mapper task, which wakes the waiter.
    async fn request_mapping(
        &self,
        id: MapperId,
        range: MemoryRange,
        writable: bool,
    ) -> Result<(), NoMapping> {
        let (send, recv) = mesh::oneshot();
        self.waiters
            .lock()
            .as_mut()
            .ok_or(NoMapping(range))?
            .push(MapWaiter {
                range,
                writable,
                done: send,
            });

        tracing::debug!(%range, "waiting for mappings");
        self.fault_send.send((id, range));
        match recv.await {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(NoMapping(range)),
        }
    }

    fn lazy_fault_action(&self, address: u64) -> PageFaultAction {
        // Fail faults on unplugged hugetlb RAM instead of retrying: replay
        // installs the mapping but does not allocate backing for the hole.
        if self.mappings.read().is_unplugged_hugetlb(address) {
            PageFaultAction::Fail(PageFaultError::new(
                GuestMemoryErrorKind::OutOfRange,
                UnpluggedHugetlb,
            ))
        } else {
            PageFaultAction::Retry
        }
    }

    /// Commits private anonymous memory for a range, optionally bound to a
    /// specific host NUMA node.
    ///
    /// This replaces the placeholder at the given offset with committed
    /// anonymous memory.
    ///
    /// When `deferred_protect` is set (Windows soft large pages), the memory is
    /// committed read-only instead of read-write, so the first write faults and
    /// [`VaMapper`] can upgrade a full 2 MB window to read-write at once. This
    /// has no effect on other platforms.
    ///
    /// Caution: on Linux, if NUMA binding fails, the allocation itself has
    /// still succeeded — the returned error does not imply the memory is
    /// unmapped.
    fn alloc(
        &self,
        offset: usize,
        len: usize,
        numa_node: Option<u32>,
        deferred_protect: bool,
    ) -> Result<(), std::io::Error> {
        cfg_select! {
            windows => {
                // Deferred protect (soft large pages): commit read-only so the
                // first write faults and the 2 MB window can be raised +
                // materialized as a large page; otherwise commit read-write.
                let protect = if deferred_protect {
                    PAGE_READONLY
                } else {
                    PAGE_READWRITE
                };
                self.mapping.virtual_alloc(offset, len, protect, numa_node)
            }
            target_os = "linux" => {
                let _ = deferred_protect;
                self.mapping.alloc(offset, len)?;
                if let Some(node) = numa_node {
                    self.mapping.mbind_at(offset, len, node)?;
                }
                Ok(())
            }
            _ => {
                let _ = deferred_protect;
                assert!(
                    numa_node.is_none(),
                    "NUMA not supported on this platform; should have been rejected at build time"
                );
                self.mapping.alloc(offset, len)
            }
        }
    }
}

impl VaMapper {
    pub(crate) async fn new(
        req_send: mesh::Sender<MappingRequest>,
        fault_send: mesh::Sender<(MapperId, MemoryRange)>,
        len: u64,
        remote_process: Option<RemoteProcess>,
        minimum_alignment: Option<usize>,
        config: VaMapperConfig,
    ) -> Result<Self, VaMapperError> {
        let VaMapperConfig {
            eager,
            role,
            supports_locking,
            supports_reclaim,
        } = config;
        // Soft large pages apply only to the primary mapper, and only when the
        // partition resolves faults; `supports_memory_fault_resolution` rides on
        // the `Primary` variant.
        let (primary, supports_memory_fault_resolution) = match role {
            MapperRole::Primary {
                supports_memory_fault_resolution,
            } => (true, supports_memory_fault_resolution),
            MapperRole::Secondary => (false, false),
        };
        let mapping = match &remote_process {
            None => SparseMapping::new_with_minimum_alignment(
                len as usize,
                minimum_alignment.unwrap_or(1),
            ),
            Some(process) => match process {
                #[cfg(not(windows))]
                _ => unreachable!(),
                #[cfg(windows)]
                process => SparseMapping::new_remote(
                    process.as_handle().try_clone_to_owned().unwrap().into(),
                    None,
                    len as usize,
                    minimum_alignment.unwrap_or(1),
                ),
            },
        }
        .map_err(VaMapperError::Reserve)?;

        // Name the VA reservation so it's identifiable in /proc/{pid}/smaps.
        mapping.set_name(0, mapping.len(), "guest-memory");

        let (send, req_recv) = mesh::channel();

        let inner = Arc::new(MapperInner {
            mapping,
            waiters: Mutex::new(Some(Vec::new())),
            mappings: mapping_state::MappingState::new(supports_reclaim),
            eager: AtomicBool::new(eager),
            primary,
            supports_memory_fault_resolution,
            req_send,
            fault_send,
            published: AtomicBool::new(false),
            supports_locking,
        });

        // Spawn the mapper thread *before* the AddMapper RPC. The manager
        // replays existing mappings to eager mappers during AddMapper, so
        // the mapper thread must be running to respond to those RPCs.
        //
        // FUTURE: use a task once we resolve the block_ons in the
        // GuestMemoryAccess implementation.
        let thread = std::thread::Builder::new()
            .name("mapper".to_owned())
            .spawn({
                let runner = MapperTask {
                    inner: inner.clone(),
                };
                move || {
                    let mut pool = DefaultPool::new();
                    let driver = pool.driver();
                    pool.run_until(runner.run(req_recv, driver));
                }
            })
            .unwrap();

        let id = match inner
            .req_send
            .call(
                MappingRequest::AddMapper,
                super::manager::AddMapperParams { send, eager },
            )
            .await
        {
            Ok(Ok(id)) => id,
            Ok(Err(e)) => {
                // Drop inner to shut down the mapper thread (closes req_recv).
                drop(inner);
                let _ = thread.join();
                return Err(VaMapperError::Registration(e));
            }
            Err(e) => {
                drop(inner);
                let _ = thread.join();
                return Err(VaMapperError::MemoryManagerGone(e));
            }
        };

        inner.published.store(true, Ordering::Release);
        Ok(VaMapper {
            inner,
            id,
            process: remote_process,
            _thread: thread,
        })
    }

    /// Returns the base pointer of the VA reservation.
    pub fn as_ptr(&self) -> *mut u8 {
        self.inner.mapping.as_ptr().cast()
    }

    /// Installs the callback used to recover eager-mapper faults caused by
    /// missing host permission.
    ///
    /// This callback does not select or change the backing's IO policy.
    pub(crate) fn install_host_access(&self, host_access: Arc<dyn virt::PartitionHostAccess>) {
        self.inner.mappings.install_host_access(host_access);
    }

    /// Returns the length of the VA reservation in bytes.
    pub fn len(&self) -> usize {
        self.inner.mapping.len()
    }

    /// Returns true if this mapper receives mappings eagerly.
    pub fn is_eager(&self) -> bool {
        self.inner.eager.load(Ordering::Relaxed)
    }

    /// Returns the mapper's ID, used internally for upgrade requests.
    pub(crate) fn mapper_id(&self) -> MapperId {
        self.id
    }

    /// Returns the remote process, if this mapper maps into a remote process.
    pub fn process(&self) -> Option<&RemoteProcess> {
        self.process.as_ref()
    }

    /// Whether this backing supports persistent guest-memory locks and exports.
    pub(crate) fn supports_locking(&self) -> bool {
        self.inner.supports_locking
    }
}

// SAFETY:
// * `mapping` returns the start of `self.inner.mapping`, a VA reservation of
//   `max_address()` bytes owned by the shared `MapperInner`, so it stays
//   reserved for the lifetime of this object (sub-ranges are only unmapped,
//   never released) and is unaffected by moving this object. This crate does
//   not create Rust references to the reserved memory.
// * `refresh_cache` only translates ranges present in the mapping index, into
//   the same reservation. Every index change invalidates the shared
//   `CacheBacking` domain returned by `cache_backing`, and an unmapped range's
//   VA is only retired after an RCU grace period (see `MapperTask`).
// * No access bitmaps or read/write fallbacks are provided.
unsafe impl GuestMemoryAccess for VaMapper {
    fn supports_kernel_lock(&self) -> bool {
        self.inner.supports_locking
    }

    fn supports_user_lock(&self) -> bool {
        self.inner.supports_locking
    }

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        let mut i = match self.inner.mappings.acquire(gpns) {
            Err(mapping_state::PinError::Unknown(i)) => i,
            result => return result.map_err(|e| e.into_error(gpns)),
        };
        // A lazy pin cannot classify a hole from its GPA. Resolve missing
        // views without holding either partial pins or an index lock, then
        // admit the whole list against the mappings that are actually there.
        loop {
            let gpn = gpns[i];
            let addr = gpn.wrapping_mul(hvdef::HV_PAGE_SIZE);
            if self.is_eager() || gpn >= self.len() as u64 / hvdef::HV_PAGE_SIZE {
                return Err(GuestMemoryBackingError::other(addr, UnexpectedPageFault));
            }
            let page = MemoryRange::new(addr..addr + hvdef::HV_PAGE_SIZE);
            block_on(self.inner.request_mapping(self.id, page, false))
                .map_err(|e| GuestMemoryBackingError::other(addr, e))?;
            let Some(next) = self.inner.mappings.read().first_unknown(&gpns[i + 1..]) else {
                break;
            };
            i += next + 1;
        }
        self.inner
            .mappings
            .acquire(gpns)
            .map_err(|e| e.into_error(gpns))
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_kernel_gpns(gpns)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        self.inner.mappings.release(gpns);
    }

    fn mapping(&self) -> Option<NonNull<u8>> {
        // No one should be using this as a GuestMemoryAccess for remote
        // mappings, but it's convenient to have the same type for both local
        // and remote mappings for the sake of simplicity in
        // `PartitionRegionMapper`.
        assert!(self.inner.mapping.is_local());

        NonNull::new(self.inner.mapping.as_ptr().cast())
    }

    fn max_address(&self) -> u64 {
        self.inner.mapping.len() as u64
    }

    fn cache_backing(&self) -> Option<CacheBacking> {
        Some(self.inner.mappings.cache_backing())
    }

    fn refresh_cache(
        &self,
        _scope: &AccessScope,
        address: u64,
        len: usize,
    ) -> Option<CacheMapping> {
        if self.inner.mappings.host_access().is_some() {
            return None;
        }
        let end = address
            .checked_add(len as u64)
            .filter(|&end| end <= self.inner.mapping.len() as u64)?;
        // An unplugged block still has a VA, but must not grant a cached view.
        let index = self.inner.mappings.read();
        let mut cursor = address;
        let mut writable = true;
        while cursor < end {
            let (view, props) = index.view(cursor)?;
            let part_end = end.min(view.end());
            // Deferred-protect/host-access mappings retain fault resolution
            // until their permission transitions participate in this protocol.
            // Retiring mappings also deny new cached views until their RCU
            // grace period and VA update complete.
            if !props.cacheable
                || props.soft_lp.is_some()
                || props
                    .ram
                    .as_ref()
                    .is_some_and(|ram| !ram.bits(cursor, part_end).all())
            {
                return None;
            }
            writable &= props.writable;
            cursor = part_end;
        }
        Some(CacheMapping {
            pointer: NonNull::new(
                self.inner
                    .mapping
                    .as_ptr()
                    .cast::<u8>()
                    .wrapping_add(address as usize),
            )?,
            permissions: CachePermissions {
                read: true,
                write: writable,
            },
        })
    }

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        assert!(!bitmap_failure, "bitmaps are not used");

        // Soft large pages (Windows): THP-eligible ranges on the primary mapper
        // are committed/mapped read-only, so the first *write* traps here (reads
        // are served by the zero page and don't fault). This is the loader's
        // path; `SoftLp::on_host_write` raises (and prefetches) the covering
        // 2 MB window, then the write is retried. The mapping-index read lock is
        // held across the raise; it only blocks a concurrent *writer* (a
        // structural map/unmap), which is rare.
        #[cfg(windows)]
        if write {
            let mappings = self.inner.mappings.read();
            if let Some((range, props)) = mappings.view(address) {
                if let Some(sl) = &props.soft_lp {
                    return match sl.on_host_write(
                        &self.inner.mapping,
                        address,
                        range.start(),
                        range.end() - 1,
                    ) {
                        Ok(()) => PageFaultAction::Retry,
                        Err(err) => PageFaultAction::Fail(PageFaultError::new(
                            GuestMemoryErrorKind::Other,
                            err,
                        )),
                    };
                }
            }
        }

        if self.inner.eager.load(Ordering::Relaxed) {
            // The guest-memory VA is already mapped for an eager mapper. For
            // isolated guests, a fault can instead mean that the hypervisor has
            // not granted userspace access to a shared page.
            if let Some(host_access) = self
                .inner
                .mappings
                .host_access()
                .and_then(|host_access| host_access.0.upgrade())
            {
                // Grant the remaining range only after an access faults. The
                // OS can omit the fault address, so it may start at offset zero.
                let start = address & !(hvdef::HV_PAGE_SIZE - 1);
                let Some(end) = address
                    .checked_add(len as u64)
                    .and_then(|end| end.checked_add(hvdef::HV_PAGE_SIZE - 1))
                    .map(|end| end & !(hvdef::HV_PAGE_SIZE - 1))
                else {
                    return PageFaultAction::Fail(PageFaultError::new(
                        GuestMemoryErrorKind::OutOfRange,
                        UnexpectedPageFault,
                    ));
                };
                match host_access.acquire_host_access(start, end - start, write) {
                    Ok(()) => return PageFaultAction::Retry,
                    Err(err) => {
                        return PageFaultAction::Fail(PageFaultError::new(
                            GuestMemoryErrorKind::Other,
                            std::io::Error::other(err),
                        ));
                    }
                }
            }

            // On Windows, an overlapping map or partial unmap transiently
            // unmaps and remaps an existing view while holding the mapping
            // index write lock. Wait for any in-flight transition and retry
            // once per transition generation if the range is mapped.
            #[cfg(windows)]
            if self
                .inner
                .mappings
                .should_retry_eager_fault(address, len, write)
            {
                return PageFaultAction::Retry;
            }

            // Eager mapper: file-backed mappings are established proactively.
            // If we get a page fault, the mapping was never set up or was
            // torn down.
            return PageFaultAction::Fail(PageFaultError::new(
                GuestMemoryErrorKind::OutOfRange,
                UnexpectedPageFault,
            ));
        }

        // Lazy mapper: request the mapping on demand from the mapping manager.
        let range = MemoryRange::bounding(address..address + len as u64);
        if let Err(err) = block_on(self.inner.request_mapping(self.id, range, write)) {
            return PageFaultAction::Fail(PageFaultError::new(
                GuestMemoryErrorKind::OutOfRange,
                err,
            ));
        }
        self.inner.lazy_fault_action(address)
    }

    fn sharing(&self) -> Option<GuestMemorySharing> {
        // An external consumer cannot participate in pin withdrawal, even if
        // this lazy mapper has not materialized a RAM view yet.
        if !self.inner.supports_locking || self.inner.mappings.supports_reclaim() {
            return None;
        }
        let index = self.inner.mappings.read();
        if index.views.iter().any(|(_, p)| p.private) {
            return None;
        }
        Some(GuestMemorySharing::new(DmaRegionProvider {
            req_send: self.inner.req_send.clone(),
        }))
    }
}

impl ResolveMemoryFault for VaMapper {
    fn resolve(
        &self,
        fault: MemoryRange,
        write: bool,
        populate: &mut dyn FnMut(MemoryRange),
    ) -> Result<(), GuestMemoryBackingError> {
        if fault.end() > self.inner.mapping.len() as u64 {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                fault.start(),
                UnexpectedPageFault,
            ));
        }

        // Hold the mapping-index read lock across both fault preparation and
        // `populate`. This blocks a faulting VP while a concurrent Windows
        // `SparseMapping` split/remap holds the write lock, and prevents a new
        // VA transition from starting while the partition populates the SLAT.
        // Other faulting VPs are readers and proceed in parallel.
        let mappings = self.inner.mappings.read();
        let Some((range, props)) = mappings.view(fault.start()) else {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                fault.start(),
                UnexpectedPageFault,
            ));
        };
        // The trait contract requires the resolved range to stay within the
        // single uniform mapping that covers `fault.start()`. Today the only
        // caller faults one page at a time, so a fault never spans two mappings;
        // guard against a future caller passing a wider range that starts in this
        // mapping but extends past its end. Also reject writes to read-only
        // sub-mappings (e.g. read-only files mapped inside a writable device
        // region).
        if !range.contains(&fault) || (write && !props.writable) {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                fault.start(),
                UnexpectedPageFault,
            ));
        }
        props.stats.guest_faults.increment();

        // Soft large pages (Windows) raise the covering 2 MB window on the first
        // write and may resolve to the whole window; every other mapping (and
        // every non-Windows host) resolves to the single faulting page.
        match &props.soft_lp {
            Some(sl) => match sl.resolve(
                &self.inner.mapping,
                fault,
                write,
                range.start(),
                range.end() - 1,
            ) {
                Ok(resolved) => {
                    populate(resolved);
                    Ok(())
                }
                Err(err) => {
                    populate(fault);
                    Err(GuestMemoryBackingError::new(
                        GuestMemoryErrorKind::Other,
                        fault.start(),
                        err,
                    ))
                }
            },
            None => {
                populate(fault);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::GuestMemory;
    use guestmem::cached::with_access;
    use range_map_vec::RangeMap;
    use sparse_mmap::SparseMapping;
    use test_with_tracing::test;

    #[derive(Debug, PartialEq, Eq)]
    enum HostEvent {
        Acquire(u64, u64, bool),
    }

    struct TestHost {
        events: Arc<Mutex<Vec<HostEvent>>>,
        fail_acquire: AtomicBool,
        rewrite_prefix: AtomicBool,
        mapper: std::sync::Weak<MapperInner>,
        ram: Arc<Mutex<RangeMap<u64, bool>>>,
    }

    impl virt::PartitionHostAccess for TestHost {
        fn acquire_host_access(&self, addr: u64, size: u64, write: bool) -> anyhow::Result<()> {
            let mut events = self.events.lock();
            // No caller-held mapping-index lock may span this callback.
            // Allow other faulting threads to complete their callbacks.
            self.mapper.upgrade().unwrap().mappings.assert_unlocked();
            events.push(HostEvent::Acquire(addr, size, write));
            anyhow::ensure!(
                !self.fail_acquire.load(Ordering::Relaxed),
                "acquire failure"
            );
            let mapper = self.mapper.upgrade().unwrap();
            let end = addr.checked_add(size).unwrap();
            {
                let ram = self.ram.lock();
                for page in (addr..end).step_by(hvdef::HV_PAGE_SIZE as usize) {
                    anyhow::ensure!(
                        ram.get_entry(&page).is_some_and(|(_, last, writable)| page
                            + hvdef::HV_PAGE_SIZE
                            - 1
                            <= *last
                            && (!write || *writable)),
                        "unmapped or read-only host-access page"
                    );
                }
            }
            // Like the real backend, validate the entire range before granting
            // any access. Only the test mapping population happens per page.
            for page in (addr..end).step_by(hvdef::HV_PAGE_SIZE as usize) {
                if mapper.mapping.read_at(page as usize, &mut [0]).is_err() {
                    mapper
                        .mapping
                        .alloc(page as usize, hvdef::HV_PAGE_SIZE as usize)?;
                }
            }
            if self.rewrite_prefix.load(Ordering::Relaxed) {
                mapper.mapping.write_at(0, &[0x77; 64])?;
            }
            Ok(())
        }
    }

    struct TestMapper {
        mapper: Arc<VaMapper>,
        ram: Arc<Mutex<RangeMap<u64, bool>>>,
    }

    impl std::ops::Deref for TestMapper {
        type Target = Arc<VaMapper>;

        fn deref(&self) -> &Self::Target {
            &self.mapper
        }
    }

    struct TestMapperConfig {
        populated: bool,
        supports_locking: bool,
    }

    fn test_mapper_with_locking(config: TestMapperConfig) -> TestMapper {
        let mapping = SparseMapping::new(4 * SparseMapping::page_size()).unwrap();
        if config.populated {
            mapping.alloc(0, mapping.len()).unwrap();
        }
        let (req_send, _req_recv) = mesh::channel();
        let (fault_send, _fault_recv) = mesh::channel();
        let mapper = Arc::new(VaMapper {
            inner: Arc::new(MapperInner {
                mapping,
                waiters: Mutex::new(Some(Vec::new())),
                mappings: mapping_state::MappingState::default(),
                eager: AtomicBool::new(true),
                primary: true,
                supports_memory_fault_resolution: false,
                req_send,
                fault_send,
                published: AtomicBool::new(true),
                supports_locking: config.supports_locking,
            }),
            id: MapperId(0),
            process: None,
            _thread: std::thread::spawn(|| {}),
        });
        TestMapper {
            mapper,
            ram: Arc::new(Mutex::new(RangeMap::new())),
        }
    }

    fn test_mapper(populated: bool) -> TestMapper {
        test_mapper_with_locking(TestMapperConfig {
            populated,
            supports_locking: false,
        })
    }

    fn record(mapper: &TestMapper, start: u64, end: u64, writable: bool) {
        assert!(mapper.ram.lock().insert(start..=end - 1, writable));
        mapper.inner.mappings.record(
            MemoryRange::new(start..end),
            MappingProps {
                private: false,
                writable,
                cacheable: true,
                hugetlb: false,
                ram: None,
                stats: FaultStats::default(),
                soft_lp: None,
            },
        );
    }

    #[test]
    fn hugetlb_fault_admission_tracks_committed_plug_state() {
        let page = SparseMapping::page_size() as u64;
        let range = MemoryRange::new(0..2 * page);
        let unplugged = MemoryRange::new(page..2 * page);
        let mapper = test_mapper(false);
        let mut ram = RamPlugState::new(range, page, true);
        ram.set_plugged(unplugged, false);
        mapper.inner.mappings.record(
            range,
            MappingProps {
                private: false,
                writable: true,
                cacheable: true,
                hugetlb: true,
                ram: Some(Box::new(ram)),
                stats: FaultStats::default(),
                soft_lp: None,
            },
        );
        assert!(matches!(
            mapper.inner.lazy_fault_action(0),
            PageFaultAction::Retry
        ));
        assert!(matches!(
            mapper.inner.lazy_fault_action(page),
            PageFaultAction::Fail(_)
        ));
        mapper.inner.mappings.set_ram_plugged(unplugged, true);
        assert!(matches!(
            mapper.inner.lazy_fault_action(page),
            PageFaultAction::Retry
        ));
    }

    fn install_test_host(mapper: &TestMapper) -> Arc<TestHost> {
        let host = Arc::new(TestHost {
            events: Arc::new(Mutex::new(Vec::new())),
            fail_acquire: AtomicBool::new(false),
            rewrite_prefix: AtomicBool::new(false),
            mapper: Arc::downgrade(&mapper.inner),
            ram: mapper.ram.clone(),
        });
        mapper.install_host_access(host.clone());
        host
    }

    #[test]
    fn fixed_only_locks_need_neither_view_lookup_nor_unlock() {
        let mapper = test_mapper_with_locking(TestMapperConfig {
            populated: true,
            supports_locking: true,
        });
        // The VA is accessible but no view was recorded. Fixed-only mappers
        // leave probing to guestmem and do not request an unlock callback.
        assert!(!mapper.lock_user_gpns(&[0, 1, 0]).unwrap());
        assert!(!mapper.lock_kernel_gpns(&[0, 1, 0]).unwrap());
    }

    #[pal_async::async_test]
    async fn prepared_unplug_blocks_pins_but_not_cache_refresh(spawn: impl pal_async::task::Spawn) {
        use crate::mapping_manager::MappingManager;
        use crate::mapping_manager::MappingManagerConfig;
        use crate::region_manager::MappingType;
        use guestmem::AccessType;

        let page = SparseMapping::page_size() as u64;
        let view = MemoryRange::new(0..3 * page);
        let withdrawing = MemoryRange::new(0..2 * page);
        let (manager, mapper) = MappingManager::new(
            spawn,
            view.end(),
            None,
            MappingManagerConfig {
                supports_memory_fault_resolution: false,
                supports_locking: true,
                supports_reclaim: true,
            },
        )
        .await
        .unwrap();
        let mut ram = RamPlugState::new(view, page, true);
        ram.set_plugged(MemoryRange::new(page..2 * page), false);
        manager
            .client()
            .add_mapping(MappingParams {
                range: view,
                backing: MappingBacking::Private,
                writable: true,
                mapping_type: MappingType::Ram,
                policy: MemoryPolicy::none(),
                ram: Some(ram),
            })
            .await
            .unwrap();
        let memory = GuestMemory::new("prepared", mapper.clone());
        let pin = |addr| memory.lock_user_gpns(AccessType::Read, &[addr / hvdef::HV_PAGE_SIZE]);
        assert!(mapper.inner.mappings.prepare_unplug(withdrawing));
        assert!(pin(0).is_err());
        assert!(pin(2 * page).is_ok());
        with_access(|scope| {
            assert!(mapper.refresh_cache(scope, 0, page as usize).is_some());
            assert!(mapper.refresh_cache(scope, page - 1, 2).is_none());
        });
        mapper.inner.mappings.abort_unplug(withdrawing);
        assert!(pin(0).is_ok());
        assert!(pin(page).is_err());
    }

    #[test]
    fn accessible_mapper_does_not_acquire_host_access() {
        let mapper = test_mapper_with_locking(TestMapperConfig {
            populated: true,
            supports_locking: true,
        });
        record(&mapper, 0, mapper.len() as u64, true);
        let host = install_test_host(&mapper);
        let gm = GuestMemory::new("direct", mapper.clone());
        assert!(gm.supports_kernel_lock());
        assert!(gm.supports_user_lock());
        gm.write_plain(8, &42u64).unwrap();
        assert_eq!(gm.read_plain::<u64>(8).unwrap(), 42);
        assert!(host.events.lock().is_empty());
    }

    #[test]
    fn installing_host_access_invalidates_warmed_direct_translations() {
        let mapper = test_mapper(true);
        let page = SparseMapping::page_size() as u64;
        record(&mapper, 0, page, true);
        let gm = GuestMemory::new("cached-host-access", mapper.clone());
        let mut cache = gm.cache_range(0, 8);
        with_access(|scope| {
            cache.access(scope).write_plain(0, &42u64).unwrap();
        });

        let host = install_test_host(&mapper);
        mapper.inner.mapping.unmap(0, page as usize).unwrap();
        with_access(|scope| {
            assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0);
        });
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(0, page, false)]
        );
    }

    #[test]
    fn non_lockable_mapper_denies_usermode_and_kernel_page_locks() {
        let mapper = test_mapper(false);
        record(&mapper, 0, mapper.len() as u64, true);
        let gm = GuestMemory::new("copy-only", mapper.clone());
        let range = gm
            .subrange(0, SparseMapping::page_size() as u64, false)
            .unwrap();
        for memory in [&gm, &range] {
            assert!(!memory.supports_user_lock());
            assert!(!memory.supports_kernel_lock());
            assert!(memory.full_mapping().is_none());
            for access in [guestmem::AccessType::Read, guestmem::AccessType::Write] {
                assert!(memory.lock_kernel_gpns(access, &[0]).is_err());
                assert!(memory.lock_kernel_gpns(access, &[]).is_err());
                assert!(memory.lock_user_gpns(access, &[0]).is_err());
                assert!(memory.lock_user_gpns(access, &[]).is_err());
            }
        }
        let host = install_test_host(&mapper);
        assert!(!gm.supports_user_lock());
        assert!(!gm.supports_kernel_lock());
        assert!(host.events.lock().is_empty());
    }

    #[test]
    fn host_access_faults_grant_the_remaining_range() {
        let mapper = test_mapper(false);
        let page = SparseMapping::page_size() as u64;
        record(&mapper, 0, page, true);
        record(&mapper, page, 2 * page, false);
        record(&mapper, 3 * page, 4 * page, true);
        let gm = GuestMemory::new("scoped", mapper.clone());
        let range = gm.subrange(0, page, false).unwrap();
        assert!(gm.full_mapping().is_none());
        let host = install_test_host(&mapper);
        assert!(gm.full_mapping().is_none());
        assert!(!gm.supports_kernel_lock());
        assert!(!gm.supports_user_lock());
        gm.read_at(page - 1, &mut [0; 2]).unwrap();
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(0, 2 * page, false)]
        );
        // Fault the read-only range again, now for a write.
        mapper.inner.mapping.unmap(0, 2 * page as usize).unwrap();
        gm.write_at(page - 1, &[0; 2]).unwrap_err();
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(0, 2 * page, true)]
        );
        // Backend validation rejects the whole grant, including its valid
        // prefix. A new copy must still fault to acquire that prefix.
        assert!(mapper.inner.mapping.read_at(0, &mut [0]).is_err());
        gm.write_plain(page - 1, &0x55u8).unwrap();
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(0, page, true)]
        );
        gm.read_at(2 * page - 1, &mut [0; 2]).unwrap_err();
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(page, 2 * page, false)]
        );
        assert!(
            mapper
                .inner
                .mapping
                .read_at(page as usize, &mut [0])
                .is_err()
        );
        gm.read_at(4 * page - 1, &mut [0; 2]).unwrap_err();
        gm.read_at(0, &mut []).unwrap();
        gm.read_plain::<()>(0).unwrap();
        assert!(host.events.lock().is_empty());
        mapper.inner.mapping.unmap(0, page as usize).unwrap();
        range.fill_at(8, 0, 8).unwrap();
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(0, page, true)]
        );
        drop(host);
        assert!(!gm.supports_kernel_lock());
        assert!(!gm.supports_user_lock());
        gm.read_plain::<u8>(0).unwrap();
    }

    #[test]
    fn overflowing_fault_grant_range_fails_without_backend_call() {
        let mapper = test_mapper(false);
        let host = install_test_host(&mapper);
        for (address, len) in [(u64::MAX - 1, 4), (u64::MAX - 4095, 4095)] {
            assert!(matches!(
                mapper.page_fault(address, len, false, false),
                PageFaultAction::Fail(_)
            ));
        }
        assert!(host.events.lock().is_empty());
    }

    #[test]
    fn denied_fault_grant_is_an_io_error_not_sticky_poison() {
        let mapper = test_mapper(false);
        record(&mapper, 0, mapper.len() as u64, true);
        let host = install_test_host(&mapper);
        let gm = GuestMemory::new("scoped", mapper.clone());
        host.fail_acquire.store(true, Ordering::Relaxed);
        let err = gm.read_plain::<u8>(8).unwrap_err();
        assert_eq!(err.kind(), GuestMemoryErrorKind::Other);
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(
                0,
                SparseMapping::page_size() as u64,
                false
            )]
        );
        host.fail_acquire.store(false, Ordering::Relaxed);
        gm.write_plain(8, &42u64).unwrap();
        assert_eq!(gm.read_plain::<u64>(8).unwrap(), 42);
        assert_eq!(host.events.lock().len(), 1);
    }

    #[test]
    fn non_lockable_mapper_retries_the_full_partial_read_and_write() {
        let mapper = test_mapper(false);
        record(&mapper, 0, mapper.len() as u64, true);
        let host = install_test_host(&mapper);
        let gm = GuestMemory::new("retry", mapper.clone());
        let page = SparseMapping::page_size();
        mapper.inner.mapping.alloc(0, page).unwrap();
        mapper.inner.mapping.write_at(0, &[0x11; 64]).unwrap();
        host.rewrite_prefix.store(true, Ordering::Relaxed);
        let mut bytes = vec![0xff; 3 * page];
        gm.read_at(0, &mut bytes).unwrap();
        assert_eq!(&bytes[..64], &[0x77; 64]);
        assert!(bytes[page..].iter().all(|byte| *byte == 0));
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(page as u64, 2 * page as u64, false)]
        );
        mapper.inner.mapping.unmap(page, 2 * page).unwrap();
        bytes.fill(0x42);
        gm.write_at(0, &bytes).unwrap();
        gm.read_at(0, &mut bytes).unwrap();
        assert!(bytes.iter().all(|byte| *byte == 0x42));
        assert_eq!(
            std::mem::take(&mut *host.events.lock()),
            [HostEvent::Acquire(page as u64, 2 * page as u64, true)]
        );
    }

    #[test]
    fn non_lockable_primitives_acquire_only_on_fault() {
        let mapper = test_mapper(false);
        let page = SparseMapping::page_size();
        record(&mapper, 0, mapper.len() as u64, true);
        let host = install_test_host(&mapper);
        let gm = GuestMemory::new("primitives", mapper.clone());
        for (operation, write) in [
            (0, false),
            (1, true),
            (2, false),
            (3, true),
            (4, true),
            (5, true),
            (6, false),
            (7, true),
        ] {
            mapper.inner.mapping.unmap(0, page).unwrap();
            match operation {
                0 => assert_eq!(gm.read_plain::<u8>(8).unwrap(), 0),
                1 => gm.write_plain(8, &42u8).unwrap(),
                2 => assert_eq!(gm.read_plain::<u64>(8).unwrap(), 0),
                3 => gm.write_plain(8, &42u64).unwrap(),
                4 => gm.fill_at(8, 0x42, 64).unwrap(),
                5 => assert!(gm.compare_exchange(8, 0u64, 42).unwrap().is_ok()),
                6 => gm.probe_gpa_readable(8).unwrap(),
                7 => gm.probe_gpa_writable(8).unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(
                std::mem::take(&mut *host.events.lock()),
                [HostEvent::Acquire(0, page as u64, write)]
            );
            gm.read_plain::<u8>(8).unwrap();
            assert!(host.events.lock().is_empty());
        }
        mapper.inner.mapping.unmap(0, page).unwrap();
        gm.read_at(0, &mut []).unwrap();
        gm.write_at(0, &[]).unwrap();
        gm.fill_at(0, 0, 0).unwrap();
        assert!(host.events.lock().is_empty());
    }

    #[test]
    fn concurrent_non_lockable_faults_do_not_take_copy_leases() {
        let mapper = test_mapper(false);
        record(&mapper, 0, mapper.len() as u64, true);
        let host = install_test_host(&mapper);
        let gm = GuestMemory::new("concurrent", mapper.clone());
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    assert_eq!(gm.read_plain::<u64>(0).unwrap(), 0);
                });
            }
        });
        assert!(!host.events.lock().is_empty());
        gm.read_plain::<u64>(0).unwrap();
    }

    /// Tests that private RAM pages can be allocated, written to, and read from.
    #[test]
    fn test_private_ram_alloc_write_read() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate (commit) the first two pages.
        mapping.alloc(0, 2 * page_size).unwrap();

        // Write and read through SparseMapping methods.
        let data = [0xABu8; 128];
        mapping.write_at(0, &data).unwrap();

        let mut buf = [0u8; 128];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, data);

        // Verify zeros at an untouched offset within committed range.
        let mut zero_buf = [0xFFu8; 64];
        mapping.read_at(page_size, &mut zero_buf).unwrap();
        assert!(
            zero_buf.iter().all(|&b| b == 0),
            "untouched committed memory should be zeros"
        );
    }

    /// Tests that commit is idempotent (committing already-committed pages is
    /// a no-op).
    #[test]
    fn test_private_ram_commit_idempotent() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Alloc then commit the same range again.
        mapping.alloc(0, 2 * page_size).unwrap();
        mapping.commit(0, 2 * page_size).unwrap();
        mapping.commit(0, page_size).unwrap();

        // Write and read should work.
        let pattern = vec![0xEFu8; 64];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; 64];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    #[test]
    fn resolve_stalls_during_va_transition_and_rejects_ro_writes() {
        use std::sync::mpsc;
        use std::time::Duration;

        let mapper = test_mapper(true);
        let page = SparseMapping::page_size() as u64;
        record(&mapper, 0, 2 * page, true);
        record(&mapper, 2 * page, 3 * page, false);

        // Read-only sub-mapping rejects writes without invoking `populate`,
        // while reads invoke `populate`.
        let mut populated = Vec::new();
        let err = mapper
            .resolve(MemoryRange::new(2 * page..3 * page), true, &mut |r| {
                populated.push(r)
            })
            .unwrap_err();
        assert_eq!(err.kind, GuestMemoryErrorKind::OutOfRange);
        assert!(populated.is_empty());

        mapper
            .resolve(MemoryRange::new(2 * page..3 * page), false, &mut |r| {
                populated.push(r)
            })
            .unwrap();
        assert_eq!(populated, [MemoryRange::new(2 * page..3 * page)]);

        // Unmapped page rejects without invoking `populate`.
        populated.clear();
        let err = mapper
            .resolve(MemoryRange::new(3 * page..4 * page), false, &mut |r| {
                populated.push(r)
            })
            .unwrap_err();
        assert_eq!(err.kind, GuestMemoryErrorKind::OutOfRange);
        assert!(populated.is_empty());

        // While a VA transition holds the write lock inside `finish_replace`,
        // `resolve` must block until the transition completes and then observe
        // the updated mapping.
        let (entered_send, entered_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let (resolved_send, resolved_recv) = mpsc::channel();
        let mapper_for_update = mapper.mapper.clone();
        let updater = std::thread::spawn(move || {
            mapper_for_update
                .inner
                .mappings
                .finish_replace(
                    MemoryRange::new(page..2 * page),
                    MappingProps {
                        private: false,
                        writable: false,
                        cacheable: true,
                        hugetlb: false,
                        ram: None,
                        stats: FaultStats::default(),
                        soft_lp: None,
                    },
                    true,
                    || -> Result<(), ()> {
                        entered_send.send(()).unwrap();
                        release_recv.recv().unwrap();
                        Ok(())
                    },
                )
                .unwrap();
        });

        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();

        let mapper_for_vp = mapper.mapper.clone();
        let vp = std::thread::spawn(move || {
            let mut called = false;
            let res = mapper_for_vp.resolve(MemoryRange::new(page..2 * page), true, &mut |_| {
                called = true;
            });
            resolved_send.send((res.is_ok(), called)).unwrap();
        });

        // VP must stay blocked while the VA transition is in progress.
        assert!(
            resolved_recv
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "resolve did not block while VA transition held write lock"
        );

        release_send.send(()).unwrap();
        updater.join().unwrap();
        let (ok, called) = resolved_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        vp.join().unwrap();
        // After the transition replaced page 1 with a read-only mapping, the
        // write fault must see the updated read-only state and not populate.
        assert!(!ok);
        assert!(!called);
    }

    #[cfg(windows)]
    #[test]
    fn eager_page_fault_retries_once_per_va_transition() {
        let mapper = test_mapper(true);
        let page = SparseMapping::page_size() as u64;
        record(&mapper, 0, 2 * page, true);

        // Before any VA transition has happened, eager page faults fail immediately.
        assert!(matches!(
            mapper.page_fault(0, 8, false, false),
            PageFaultAction::Fail(_)
        ));

        // Simulate an overlapping VA transition bumping va_transition_gen.
        mapper
            .inner
            .mappings
            .finish_replace(
                MemoryRange::new(page..2 * page),
                MappingProps {
                    private: false,
                    writable: false,
                    cacheable: true,
                    hugetlb: false,
                    ram: None,
                    stats: FaultStats::default(),
                    soft_lp: None,
                },
                true,
                || Ok::<(), ()>(()),
            )
            .unwrap();

        // First fault on a mapped range retries once; a second fault at the
        // same generation fails so real errors (e.g. truncated files) do not loop.
        assert!(matches!(
            mapper.page_fault(0, 8, true, false),
            PageFaultAction::Retry
        ));
        assert!(matches!(
            mapper.page_fault(0, 8, true, false),
            PageFaultAction::Fail(_)
        ));

        // Writes to a read-only mapping and accesses to unmapped ranges fail
        // immediately even after a fresh VA transition.
        mapper
            .inner
            .mappings
            .finish_replace(
                MemoryRange::new(page..2 * page),
                MappingProps {
                    private: false,
                    writable: false,
                    cacheable: true,
                    hugetlb: false,
                    ram: None,
                    stats: FaultStats::default(),
                    soft_lp: None,
                },
                true,
                || Ok::<(), ()>(()),
            )
            .unwrap();
        assert!(matches!(
            mapper.page_fault(page, 8, true, false),
            PageFaultAction::Fail(_)
        ));
        assert!(matches!(
            mapper.page_fault(3 * page, 8, false, false),
            PageFaultAction::Fail(_)
        ));
        // A valid read on the read-only range still gets its one retry.
        assert!(matches!(
            mapper.page_fault(page, 8, false, false),
            PageFaultAction::Retry
        ));
    }
}
