// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Interfaces to read and write guest memory.

// UNSAFETY: This crate's whole purpose is manual memory mapping and management.
#![expect(unsafe_code)]
#![expect(missing_docs)]

pub mod cached;
pub mod ranges;

use guestmem_core::ranges::PagedRange;
use inspect::Inspect;
use pal_event::Event;
use sparse_mmap::AsMappableRef;
use std::any::Any;
use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::ops::Deref;
use std::ops::DerefMut;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

pub use guestmem_core::AccessError;
pub use guestmem_core::GuestMemoryBackingError;
pub use guestmem_core::GuestMemoryError;
pub use guestmem_core::GuestMemoryErrorKind;
pub use guestmem_core::GuestMemoryOperation;
pub use guestmem_core::InvalidGpn;
pub use guestmem_core::Limit;
pub use guestmem_core::MemoryRead;
pub use guestmem_core::MemoryWrite;
pub use guestmem_core::PAGE_SIZE;
pub use guestmem_core::Page;
pub use guestmem_core::PageFaultError;

use guestmem_core::gpn_to_gpa;

const PAGE_SIZE64: u64 = 4096;

#[derive(Debug, Error)]
#[error("no memory at address")]
struct OutOfRange;

#[derive(Debug, Error)]
#[error("memory not lockable")]
struct NotLockable;

#[derive(Debug, Error)]
#[error("no fallback for this operation")]
struct NoFallback;

#[derive(Debug, Error)]
#[error("the specified page is not mapped")]
struct NotMapped;

#[derive(Debug, Error)]
#[error("page inaccessible in bitmap")]
struct BitmapFailure;

/// A trait for a guest memory backing that is fully available via a virtual
/// address mapping, as opposed to the fallback functions such as
/// [`GuestMemoryAccess::read_fallback`].
///
/// By implementing this trait, a type guarantees that its
/// [`GuestMemoryAccess::mapping`] will return `Some(_)` and that all of its
/// memory can be accessed through that mapping, without needing to call the
/// fallback functions.
pub trait LinearGuestMemory: GuestMemoryAccess {}

// SAFETY: the allocation will stay valid for the lifetime of the object.
unsafe impl GuestMemoryAccess for sparse_mmap::alloc::SharedMem {
    fn mapping(&self) -> Option<NonNull<u8>> {
        NonNull::new(self.as_ptr().cast_mut().cast())
    }

    fn max_address(&self) -> u64 {
        self.len() as u64
    }
}

impl LinearGuestMemory for sparse_mmap::alloc::SharedMem {}

/// A page-aligned heap allocation for use with [`GuestMemory`].
pub struct AlignedHeapMemory {
    pages: Box<[AlignedPage]>,
    cache_invalidation: Arc<cached::CacheInvalidation>,
}

impl Debug for AlignedHeapMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedHeapMemory")
            .field("len", &self.len())
            .finish()
    }
}

#[repr(C, align(4096))]
struct AlignedPage([AtomicU8; PAGE_SIZE]);

impl AlignedHeapMemory {
    /// Allocates a new memory of `size` bytes, rounded up to a page size.
    pub fn new(size: usize) -> Self {
        #[expect(clippy::declare_interior_mutable_const)] // <https://github.com/rust-lang/rust-clippy/issues/7665>
        const ZERO: AtomicU8 = AtomicU8::new(0);
        #[expect(clippy::declare_interior_mutable_const)]
        const ZERO_PAGE: AlignedPage = AlignedPage([ZERO; PAGE_SIZE]);
        let mut pages = Vec::new();
        pages.resize_with(size.div_ceil(PAGE_SIZE), || ZERO_PAGE);
        Self {
            pages: pages.into_boxed_slice(),
            cache_invalidation: Arc::new(cached::CacheInvalidation::default()),
        }
    }

    /// Returns the length of the memory in bytes.
    pub fn len(&self) -> usize {
        self.pages.len() * PAGE_SIZE
    }

    /// Returns an immutable slice of bytes.
    ///
    /// This must take `&mut self` since the buffer is mutable via interior
    /// mutability with just `&self`.
    pub fn as_bytes(&mut self) -> &[u8] {
        self.as_mut()
    }

    /// Returns a mutable slice of bytes.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.as_mut()
    }
}

impl Deref for AlignedHeapMemory {
    type Target = [AtomicU8];

    fn deref(&self) -> &Self::Target {
        // SAFETY: the buffer has the correct size and validity.
        unsafe { std::slice::from_raw_parts(self.pages.as_ptr().cast(), self.len()) }
    }
}

impl DerefMut for AlignedHeapMemory {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the buffer is unaliased and valid.
        unsafe { std::slice::from_raw_parts_mut(self.pages.as_mut_ptr().cast(), self.len()) }
    }
}

impl AsRef<[AtomicU8]> for AlignedHeapMemory {
    fn as_ref(&self) -> &[AtomicU8] {
        self
    }
}

impl AsMut<[AtomicU8]> for AlignedHeapMemory {
    fn as_mut(&mut self) -> &mut [AtomicU8] {
        self
    }
}

impl AsMut<[u8]> for AlignedHeapMemory {
    fn as_mut(&mut self) -> &mut [u8] {
        // FUTURE: use AtomicU8::get_mut_slice once stabilized.
        // SAFETY: the buffer is unaliased, so it is fine to cast away the atomicness of the
        // slice.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr().cast(), self.len()) }
    }
}

// SAFETY: the allocation remains alive and valid for the lifetime of the
// object.
unsafe impl GuestMemoryAccess for AlignedHeapMemory {
    fn mapping(&self) -> Option<NonNull<u8>> {
        NonNull::new(self.pages.as_ptr().cast_mut().cast())
    }

    fn max_address(&self) -> u64 {
        (self.pages.len() * PAGE_SIZE) as u64
    }

    fn cache_backing(&self) -> Option<cached::CacheBacking> {
        Some(cached::CacheBacking::mapped(
            self.cache_invalidation.clone(),
            cached::CacheMapping {
                pointer: self.mapping()?,
                permissions: cached::CachePermissions::READ_WRITE,
            },
        ))
    }
}

impl LinearGuestMemory for AlignedHeapMemory {}

/// A backing adapter that disables usermode and kernel page locking.
///
/// CPU mappings, faults, fallback access, and file sharing retain the backing's
/// contracts. Subranges use the default bounded view of this adapter, not the
/// backing's custom views, so they cannot restore locking or lock preemptively.
pub struct NonLockable<T>(pub T);

// SAFETY: the owned backing keeps its mapping and bitmaps alive. Accesses are
// forwarded unchanged, while default subranges retain this adapter.
unsafe impl<T: GuestMemoryAccess> GuestMemoryAccess for NonLockable<T> {
    fn mapping(&self) -> Option<NonNull<u8>> {
        self.0.mapping()
    }

    fn max_address(&self) -> u64 {
        self.0.max_address()
    }

    #[cfg(feature = "bitmap")]
    fn access_bitmap(&self) -> Option<BitmapInfo> {
        self.0.access_bitmap()
    }

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        self.0.page_fault(address, len, write, bitmap_failure)
    }

    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
        unsafe { self.0.read_fallback(addr, dest, len) }
    }

    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `src[..len]` is valid for reads.
        unsafe { self.0.write_fallback(addr, src, len) }
    }

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        self.0.fill_fallback(addr, val, len)
    }

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        self.0.compare_exchange_fallback(addr, current, new)
    }

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        self.0.expose_va(address, len)
    }

    fn base_iova(&self) -> Option<u64> {
        self.0.base_iova()
    }

    fn lock_kernel_gpns(&self, _gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        Err(GuestMemoryBackingError::other(0, NotLockable))
    }

    fn supports_kernel_lock(&self) -> bool {
        false
    }

    fn supports_user_lock(&self) -> bool {
        false
    }

    fn sharing(&self) -> Option<GuestMemorySharing> {
        self.0.sharing()
    }
}

/// A shareable region of guest memory backed by a file (Unix) or
/// section handle (Windows).
///
/// The backing file must already contain committed data for the region —
/// the consumer will map it directly, without any guestmem-managed lazy
/// commitment or fault handling. All bytes in the range must be accessible
/// without triggering SIGSEGV or SIGBUS due to missing backing. Normal OS
/// demand paging and minor faults on first access are still expected; this
/// requirement is specifically incompatible with bitmap-gated access or
/// lazy fault-in schemes.
pub struct ShareableRegion {
    /// Guest physical address of this region.
    pub guest_address: u64,
    /// Size in bytes.
    pub size: u64,
    /// Backing file/handle, shared via `Arc` to avoid OS-level `dup()`.
    pub file: Arc<sparse_mmap::Mappable>,
    /// Offset into `file` where this region starts.
    pub file_offset: u64,
}

/// Error type for [`ProvideShareableRegions::get_regions`].
pub type ShareableRegionError = Box<dyn std::error::Error + Send + Sync>;

/// Opaque control object for accessing the shareable backing of guest
/// memory. Not all `GuestMemory` instances support this — those backed
/// by private memory or heap allocations return `None`.
///
/// # Contract
///
/// * The regions returned by [`get_regions`](Self::get_regions) must have
///   fully committed backing — the consumer will map them directly,
///   without guestmem-managed fault handling.
/// * The set of regions is currently static for the lifetime of the VM.
///   Hotplug and hot-remove of shareable regions are not yet supported;
///   once they are, additional methods will be added here to notify
///   consumers of changes.
pub struct GuestMemorySharing {
    inner: Box<dyn DynProvideShareableRegions>,
}

impl GuestMemorySharing {
    /// Construct from a trait implementation. Called by `GuestMemoryAccess`
    /// implementations (e.g., `VaMapper` in membacking).
    pub fn new(inner: impl ProvideShareableRegions + 'static) -> Self {
        Self {
            inner: Box::new(inner),
        }
    }

    /// Return the current set of shareable backing regions.
    pub async fn get_regions(&self) -> Result<Vec<ShareableRegion>, ShareableRegionError> {
        self.inner.get_regions().await
    }
}

/// Trait for providing shareable region information.
///
/// Implementors must return regions whose backing files have fully
/// committed data — consumers will map them directly without
/// guestmem-managed fault handling. The region set is currently static;
/// dynamic updates (hotplug / hot-remove) are not yet supported.
///
/// This trait must be public so that crates like `membacking` can
/// implement it, but callers should interact with
/// [`GuestMemorySharing`]'s methods rather than this trait directly.
pub trait ProvideShareableRegions: Send + Sync {
    /// Return the current set of shareable backing regions.
    fn get_regions(
        &self,
    ) -> impl Future<Output = Result<Vec<ShareableRegion>, ShareableRegionError>> + Send + '_;
}

/// Dyn-compatible version of [`ProvideShareableRegions`].
trait DynProvideShareableRegions: Send + Sync {
    fn get_regions(
        &self,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<ShareableRegion>, ShareableRegionError>> + Send + '_>,
    >;
}

impl<T: ProvideShareableRegions> DynProvideShareableRegions for T {
    fn get_regions(
        &self,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<ShareableRegion>, ShareableRegionError>> + Send + '_>,
    > {
        Box::pin(ProvideShareableRegions::get_regions(self))
    }
}

/// A trait for a guest memory backing.
///
/// Guest memory may be backed by a virtual memory mapping, in which case this
/// trait can provide the VA and length of that mapping. Alternatively, it may
/// be backed by some other means, in which case this trait can provide fallback
/// methods for reading and writing memory.
///
/// Memory access should first be attempted via the virtual address mapping. If
/// this fails or is not present, the caller should fall back to `read_fallback`
/// or `write_fallback`. This allows an implementation to have a fast path using
/// the mapping, and a slow path using the fallback functions.
///
/// # Safety
///
/// The implementor must follow the contract documented on each method.
pub unsafe trait GuestMemoryAccess: 'static + Send + Sync {
    /// Returns a stable VA mapping for guest memory.
    ///
    /// The size of the mapping is the same as `max_address`.
    ///
    /// The VA is guaranteed to remain reserved, but individual ranges may be
    /// uncommitted.
    fn mapping(&self) -> Option<NonNull<u8>>;

    /// The maximum address that can be passed to the `*_fallback` methods, as
    /// well as the maximum offset into the VA range described by `mapping`.
    fn max_address(&self) -> u64;

    /// Establishes the backing's cache capability at GuestMemory construction.
    ///
    /// Return a fixed mapping or opt in to [`Self::refresh_cache`] for dynamic
    /// range translations. This method runs outside RCU and must not consult
    /// state whose lifetime requires a reader. Returning `None` retains ordinary
    /// fallible access even when a mapping or page locking is available.
    ///
    /// Every byte permitted by the capability or refreshed translation and
    /// the access bitmaps must be directly accessible. All aliases must share
    /// an invalidation domain. Before changing accessible backing or reducing
    /// permissions, close admission (for example by clearing bitmap bits),
    /// invalidate that domain and synchronize [`rcu()`] before retiring the old
    /// mapping. Never wait for synchronization while holding a lock or service
    /// needed by memory accessors. Invalidate again after granting access.
    ///
    /// Invalidation must not make an already admitted view fault before its
    /// RCU scope ends. Unexpected cached-access faults are returned as errors,
    /// without retrying through ordinary GuestMemory access.
    ///
    fn cache_backing(&self) -> Option<cached::CacheBacking> {
        None
    }

    /// Prepares a dynamic range's current pointer and readiness together.
    ///
    /// GuestMemory calls this for a [`cached::CacheBacking::dynamic`] capability.
    /// The scope guarantees caller-held guestmem RCU, but this safe method must
    /// also handle calls made before capability selection. The range is relative
    /// to this backing; implementations must check its bounds before using it.
    /// Fixed mappings do not call this method. Access bitmaps and the final
    /// invalidation generation are validated separately by GuestMemory.
    ///
    /// The pointer may change after invalidation and need not belong to a full
    /// linear `mapping()`. Permitted bytes must remain accessible until readers
    /// drain. This must not wait for the caller's grace period. Return `None`
    /// when a contiguous direct translation is unavailable or not ready;
    /// ordinary access can resolve faults before a later refresh.
    ///
    /// Publishing a different pointer must follow invalidation and synchronize
    /// with readers so observing that pointer also orders the preceding
    /// invalidation before the reader's final generation check.
    ///
    /// A refresh cannot be called without a scope:
    ///
    /// ```compile_fail
    /// use guestmem::{AlignedHeapMemory, GuestMemoryAccess};
    /// let backing = AlignedHeapMemory::new(4096);
    /// backing.refresh_cache(0, 8);
    /// ```
    fn refresh_cache(
        &self,
        scope: &cached::AccessScope,
        address: u64,
        len: usize,
    ) -> Option<cached::CacheMapping> {
        let _ = (scope, address, len);
        None
    }

    /// The bitmaps to check for validity, one bit per page. If a bit is set,
    /// then the page is valid to access via the mapping; if it is clear, then
    /// the page will not be accessed.
    ///
    /// The bitmaps must be at least `ceil(bitmap_start + max_address() /
    /// PAGE_SIZE)` bits long, and they must be valid for atomic read access for
    /// the lifetime of this object from any thread.
    ///
    /// The bitmaps are checked for ordinary mapped access and direct cached
    /// translations, including cached translations without a full linear
    /// mapping. If a check fails, the associated ordinary `*_fallback` routine
    /// handles the error.
    ///
    /// Bitmap checks are performed under the [`rcu()`] RCU domain, with relaxed
    /// accesses. After a thread updates the bitmap to be more restrictive, it
    /// must call [minircu::RcuDomain::synchronize()] on [`minircu::global()`]
    /// to ensure that all threads see the update before taking any action that
    /// depends on the bitmap update being visible.
    #[cfg(feature = "bitmap")]
    fn access_bitmap(&self) -> Option<BitmapInfo> {
        None
    }

    // Returns an accessor for a subrange, or `None` to use the default
    // implementation.
    fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        let _ = (offset, len, allow_preemptive_locking);
        Ok(None)
    }

    /// Called when access to memory via the mapped range fails, either due to a
    /// bitmap failure or due to a failure when accessing the virtual address.
    ///
    /// `address` is the address where the access failed. `len` is the remainder
    /// of the access; it is not necessarily the case that all `len` bytes are
    /// inaccessible in the bitmap or mapping.
    /// If the OS cannot identify the precise address, `address` can be the
    /// start of a memory operand that straddles the inaccessible page. Fault
    /// resolution must account for the remaining range, not assume its first
    /// page is necessarily the inaccessible one.
    ///
    /// Returns whether the faulting operation should be retried, failed, or that
    /// one of the fallback operations (e.g. `read_fallback`) should be called.
    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        let _ = (address, len, write);
        let err = if bitmap_failure {
            PageFaultError::other(BitmapFailure)
        } else {
            PageFaultError::other(NotMapped)
        };
        PageFaultAction::Fail(err)
    }

    /// Fallback called if a read fails via direct access to `mapped_range`.
    ///
    /// This is only called if `mapping()` returns `None` or if `page_fault()`
    /// returns `PageFaultAction::Fallback`.
    ///
    /// Implementors must ensure that `dest[..len]` is fully initialized on
    /// successful return.
    ///
    /// # Safety
    /// The caller must ensure that `dest[..len]` is valid for write. Note,
    /// however, that `dest` might be aliased by other threads, the guest, or
    /// the kernel.
    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let _ = (dest, len);
        Err(GuestMemoryBackingError::other(addr, NoFallback))
    }

    /// Fallback called if a write fails via direct access to `mapped_range`.
    ///
    /// This is only called if `mapping()` returns `None` or if `page_fault()`
    /// returns `PageFaultAction::Fallback`.
    ///
    /// # Safety
    /// The caller must ensure that `src[..len]` is valid for read. Note,
    /// however, that `src` might be aliased by other threads, the guest, or
    /// the kernel.
    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let _ = (src, len);
        Err(GuestMemoryBackingError::other(addr, NoFallback))
    }

    /// Fallback called if a fill fails via direct access to `mapped_range`.
    ///
    /// This is only called if `mapping()` returns `None` or if `page_fault()`
    /// returns `PageFaultAction::Fallback`.
    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        let _ = (val, len);
        Err(GuestMemoryBackingError::other(addr, NoFallback))
    }

    /// Fallback called if a compare exchange fails via direct access to `mapped_range`.
    ///
    /// On compare failure, returns `Ok(false)` and updates `current`.
    ///
    /// This is only called if `mapping()` returns `None` or if `page_fault()`
    /// returns `PageFaultAction::Fallback`.
    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        let _ = (current, new);
        Err(GuestMemoryBackingError::other(addr, NoFallback))
    }

    /// Prepares a guest page for having its virtual address exposed as part of
    /// a lock call.
    ///
    /// This is useful to ensure that the address is mapped in a way that it can
    /// be passed to the kernel for DMA.
    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        let _ = (address, len);
        Ok(())
    }

    /// Returns the base IO virtual address for the mapping.
    ///
    /// This is the base address that should be used for DMA from a user-mode
    /// device driver whose device is not otherwise configured to go through an
    /// IOMMU.
    fn base_iova(&self) -> Option<u64> {
        None
    }

    /// Locks the specified guest physical pages (GPNs), preventing any mapping
    /// or permission changes until they are unlocked.
    ///
    /// Returns a boolean indicating whether unlocking is required.
    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        let _ = gpns;
        Ok(false)
    }

    /// Locks guest pages for direct access by usermode.
    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_kernel_gpns(gpns)
    }

    /// Unlocks the specified guest physical pages (GPNs) after exclusive access.
    ///
    /// Panics if asked to unlock a page that was not previously locked. The
    /// caller must ensure that the given slice has the same ordering as the
    /// one passed to `lock_kernel_gpns` or `lock_user_gpns`.
    fn unlock_gpns(&self, gpns: &[u64]) {
        let _ = gpns;
    }

    /// Return a sharing control object if this memory backing supports
    /// file-based sharing (e.g., memfd on Linux, section on Windows).
    ///
    /// Returns `None` for private memory, heap-backed test memory, or
    /// other non-shareable backings.
    fn sharing(&self) -> Option<GuestMemorySharing> {
        None
    }

    /// Returns whether this backing supports locking pages via
    /// [`lock_kernel_gpns`](Self::lock_kernel_gpns).
    ///
    /// The result must remain fixed for the backing's lifetime. Each
    /// [`GuestMemory`] captures it once during construction.
    ///
    /// Locking requires a stable host mapping (see
    /// [`mapping`](Self::mapping)), so the default returns whether a mapping
    /// is present. Backings that translate each access on demand (e.g., memory
    /// behind an emulated IOMMU) have no mapping and thus report `false`.
    /// Callers that use locking as a zero-copy fast path should check this and
    /// fall back to a copying path when it returns `false`.
    ///
    /// This is authoritative: when it returns `false`, the corresponding
    /// [`GuestMemory`] locking APIs fail without invoking
    /// [`lock_kernel_gpns`](Self::lock_kernel_gpns).
    fn supports_kernel_lock(&self) -> bool {
        self.mapping().is_some()
    }

    /// Returns whether pages can be locked for direct access by usermode.
    ///
    /// The result must remain fixed for the backing's lifetime. Each
    /// [`GuestMemory`] captures it once during construction.
    fn supports_user_lock(&self) -> bool {
        self.mapping().is_some()
    }
}

trait DynGuestMemoryAccess: 'static + Send + Sync + Any {
    fn refresh_cache(
        &self,
        scope: &cached::AccessScope,
        region: usize,
        address: u64,
        len: usize,
    ) -> Option<cached::CacheMapping>;

    fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError>;

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction;

    /// # Safety
    /// See [`GuestMemoryAccess::read_fallback`].
    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError>;

    /// # Safety
    /// See [`GuestMemoryAccess::write_fallback`].
    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError>;

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError>;

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError>;

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError>;

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError>;

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError>;

    fn unlock_gpns(&self, gpns: &[u64]);

    fn sharing(&self) -> Option<GuestMemorySharing>;
}

impl<T: GuestMemoryAccess> DynGuestMemoryAccess for T {
    fn refresh_cache(
        &self,
        scope: &cached::AccessScope,
        _region: usize,
        address: u64,
        len: usize,
    ) -> Option<cached::CacheMapping> {
        self.refresh_cache(scope, address, len)
    }

    fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        self.subrange(offset, len, allow_preemptive_locking)
    }

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        self.page_fault(address, len, write, bitmap_failure)
    }

    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
        unsafe { self.read_fallback(addr, dest, len) }
    }

    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `src[..len]` is valid for reads.
        unsafe { self.write_fallback(addr, src, len) }
    }

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        self.fill_fallback(addr, val, len)
    }

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        self.compare_exchange_fallback(addr, current, new)
    }

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        self.expose_va(address, len)
    }

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_kernel_gpns(gpns)
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_user_gpns(gpns)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        self.unlock_gpns(gpns)
    }

    fn sharing(&self) -> Option<GuestMemorySharing> {
        self.sharing()
    }
}

/// The action to take after [`GuestMemoryAccess::page_fault`] returns to
/// continue the operation.
pub enum PageFaultAction {
    /// Fail the operation.
    Fail(PageFaultError),
    /// Retry the operation.
    Retry,
    /// Use the fallback method to access the memory.
    Fallback,
}

/// Returned by [`GuestMemoryAccess::access_bitmap`].
#[cfg(feature = "bitmap")]
pub struct BitmapInfo {
    /// A pointer to the bitmap for read access.
    pub read_bitmap: NonNull<u8>,
    /// A pointer to the bitmap for write access.
    pub write_bitmap: NonNull<u8>,
    /// The bit offset of the beginning of the bitmap.
    ///
    /// Typically this is zero, but it is needed to support subranges that are
    /// not 8-page multiples.
    pub bit_offset: u8,
}

// SAFETY: every method is forwarded to the inner `T`, which upholds the
// contract, and the `Arc` keeps `T` (and so its mapping) alive.
unsafe impl<T: GuestMemoryAccess> GuestMemoryAccess for Arc<T> {
    fn mapping(&self) -> Option<NonNull<u8>> {
        self.as_ref().mapping()
    }

    fn max_address(&self) -> u64 {
        self.as_ref().max_address()
    }

    fn cache_backing(&self) -> Option<cached::CacheBacking> {
        self.as_ref().cache_backing()
    }

    fn refresh_cache(
        &self,
        scope: &cached::AccessScope,
        address: u64,
        len: usize,
    ) -> Option<cached::CacheMapping> {
        self.as_ref().refresh_cache(scope, address, len)
    }

    #[cfg(feature = "bitmap")]
    fn access_bitmap(&self) -> Option<BitmapInfo> {
        self.as_ref().access_bitmap()
    }

    fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        self.as_ref()
            .subrange(offset, len, allow_preemptive_locking)
    }

    fn page_fault(
        &self,
        addr: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        self.as_ref().page_fault(addr, len, write, bitmap_failure)
    }

    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
        unsafe { self.as_ref().read_fallback(addr, dest, len) }
    }

    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller guarantees `src[..len]` is valid for reads.
        unsafe { self.as_ref().write_fallback(addr, src, len) }
    }

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        self.as_ref().fill_fallback(addr, val, len)
    }

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        self.as_ref().compare_exchange_fallback(addr, current, new)
    }

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        self.as_ref().expose_va(address, len)
    }

    fn base_iova(&self) -> Option<u64> {
        self.as_ref().base_iova()
    }

    fn sharing(&self) -> Option<GuestMemorySharing> {
        self.as_ref().sharing()
    }

    fn supports_kernel_lock(&self) -> bool {
        self.as_ref().supports_kernel_lock()
    }

    fn supports_user_lock(&self) -> bool {
        self.as_ref().supports_user_lock()
    }

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.as_ref().lock_kernel_gpns(gpns)
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.as_ref().lock_user_gpns(gpns)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        self.as_ref().unlock_gpns(gpns)
    }
}

// SAFETY: a local `SparseMapping` reserves its full VA range for the lifetime
// of the object. A remote mapping's address is not valid in this process, so
// no mapping is reported for it.
unsafe impl GuestMemoryAccess for sparse_mmap::SparseMapping {
    fn mapping(&self) -> Option<NonNull<u8>> {
        if !self.is_local() {
            return None;
        }
        NonNull::new(self.as_ptr().cast())
    }

    fn max_address(&self) -> u64 {
        self.len() as u64
    }
}

/// Default guest memory range type, enforcing access boundaries.
struct GuestMemoryAccessRange {
    base: Arc<GuestMemoryInner>,
    offset: u64,
    len: u64,
    region: usize,
    /// Every enclosing subrange must start on a page boundary for page locks.
    lockable: bool,
}

impl GuestMemoryAccessRange {
    fn adjust_range(&self, address: u64, len: u64) -> Result<u64, GuestMemoryBackingError> {
        if address <= self.len && len <= self.len - address {
            Ok(self.offset + address)
        } else {
            Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                address,
                OutOfRange,
            ))
        }
    }

    fn translate_gpns(&self, gpns: &[u64]) -> Result<Vec<u64>, GuestMemoryBackingError> {
        // GPNs are relative to this subrange. Convert them to the backing's
        // page numbers before calling its lock or unlock methods.
        // Check each full page; the lock probe checks only its first byte.
        if !self.lockable {
            return Err(GuestMemoryBackingError::other(self.offset, NotLockable));
        }
        gpns.iter()
            .map(|&gpn| {
                let address = gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?;
                Ok(self.adjust_range(address, PAGE_SIZE64)? / PAGE_SIZE64)
            })
            .collect()
    }
}

// SAFETY: the subrange lies entirely within one region of `base` (validated at
// construction), so its mapping and bitmaps are subranges of the base
// backing's, which `base` keeps alive. All other methods translate the address
// and forward to the base backing.
unsafe impl GuestMemoryAccess for GuestMemoryAccessRange {
    // A mapped subrange must not regain locking denied by its parent.
    fn supports_kernel_lock(&self) -> bool {
        self.lockable && self.base.supports_kernel_lock
    }

    fn supports_user_lock(&self) -> bool {
        self.lockable && self.base.supports_user_lock
    }

    fn mapping(&self) -> Option<NonNull<u8>> {
        let region = &self.base.regions[self.region];
        region.mapping.and_then(|mapping| {
            let offset = self.offset & self.base.region_def.region_mask;
            // This is guaranteed by construction.
            assert!(region.len >= offset + self.len);
            NonNull::new(mapping.0.as_ptr().wrapping_add(offset as usize))
        })
    }

    fn max_address(&self) -> u64 {
        self.len
    }

    #[cfg(feature = "bitmap")]
    fn access_bitmap(&self) -> Option<BitmapInfo> {
        let region = &self.base.regions[self.region];
        region.bitmaps.map(|bitmaps| {
            let offset =
                (self.offset & self.base.region_def.region_mask) + region.bitmap_page_offset as u64;
            let bit_offset = region.bitmap_start as u64 + offset / PAGE_SIZE64;
            let [read_bitmap, write_bitmap] = bitmaps.map(|SendPtrU8(ptr)| {
                // The bitmap is big enough for the region by construction.
                NonNull::new(ptr.as_ptr().wrapping_add((bit_offset / 8) as usize)).unwrap()
            });
            let bitmap_start = (bit_offset % 8) as u8;
            BitmapInfo {
                read_bitmap,
                write_bitmap,
                bit_offset: bitmap_start,
            }
        })
    }

    fn subrange(
        &self,
        offset: u64,
        len: u64,
        _allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        let address = self.adjust_range(offset, len)?;
        Ok(Some(GuestMemory::new_subrange(
            self.base.debug_name.clone(),
            GuestMemoryAccessRange {
                base: self.base.clone(),
                offset: address,
                len,
                region: self.region,
                lockable: self.lockable && offset.is_multiple_of(PAGE_SIZE64),
            },
        )))
    }

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        let address = self
            .adjust_range(address, len as u64)
            .expect("the caller should have validated the range was in the mapping");

        self.base
            .imp
            .page_fault(address, len, write, bitmap_failure)
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let address = self.adjust_range(address, len as u64)?;
        // SAFETY: the caller guarantees `src[..len]` is valid for reads.
        unsafe { self.base.imp.write_fallback(address, src, len) }
    }

    fn fill_fallback(
        &self,
        address: u64,
        val: u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let address = self.adjust_range(address, len as u64)?;
        self.base.imp.fill_fallback(address, val, len)
    }

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        let address = self.adjust_range(addr, new.len() as u64)?;
        self.base
            .imp
            .compare_exchange_fallback(address, current, new)
    }

    unsafe fn read_fallback(
        &self,
        address: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let address = self.adjust_range(address, len as u64)?;
        // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
        unsafe { self.base.imp.read_fallback(address, dest, len) }
    }

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        let address = self.adjust_range(address, len)?;
        self.base.imp.expose_va(address, len)
    }

    fn base_iova(&self) -> Option<u64> {
        let region = &self.base.regions[self.region];
        Some(region.base_iova? + (self.offset & self.base.region_def.region_mask))
    }

    // Let the backing prevent permission changes while these pages are locked.
    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.base.imp.lock_kernel_gpns(&self.translate_gpns(gpns)?)
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.base.imp.lock_user_gpns(&self.translate_gpns(gpns)?)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        let gpns = self
            .translate_gpns(gpns)
            .expect("previously locked subrange pages must remain valid");
        self.base.imp.unlock_gpns(&gpns);
    }
}

/// Create a default guest memory subrange that verifies range limits and calls
/// back into the base implementation.
fn create_memory_subrange(
    base: Arc<GuestMemoryInner>,
    offset: u64,
    len: u64,
    _allow_preemptive_locking: bool,
) -> Result<GuestMemory, GuestMemoryBackingError> {
    let (_, _, region) = base.region(offset, len)?;
    Ok(GuestMemory::new_subrange(
        base.debug_name.clone(),
        GuestMemoryAccessRange {
            base,
            offset,
            len,
            region,
            lockable: offset.is_multiple_of(PAGE_SIZE64),
        },
    ))
}

struct MultiRegionGuestMemoryAccess<T> {
    imps: Vec<Option<T>>,
    region_def: RegionDefinition,
}

impl<T> MultiRegionGuestMemoryAccess<T> {
    fn region(&self, gpa: u64, len: u64) -> Result<(&T, u64), GuestMemoryBackingError> {
        let (i, offset) = self.region_def.region(gpa, len)?;
        let imp = self.imps[i].as_ref().ok_or(GuestMemoryBackingError::new(
            GuestMemoryErrorKind::OutOfRange,
            gpa,
            OutOfRange,
        ))?;
        Ok((imp, offset))
    }
}

impl<T: GuestMemoryAccess> MultiRegionGuestMemoryAccess<T> {
    fn lock_region_gpns(
        &self,
        gpns: &[u64],
        lock: impl Fn(&T, &[u64]) -> Result<bool, GuestMemoryBackingError>,
    ) -> Result<bool, GuestMemoryBackingError> {
        let mut acquired = Vec::new();
        let result = (|| {
            for &gpn in gpns {
                let (region, offset) = self.region(
                    gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?,
                    PAGE_SIZE64,
                )?;
                let relative = offset / PAGE_SIZE64;
                if lock(region, &[relative])? {
                    acquired.push((region, relative));
                }
            }
            Ok(!acquired.is_empty())
        })();
        if result.is_err() {
            for (region, relative) in acquired {
                region.unlock_gpns(&[relative]);
            }
        }
        result
    }
}

impl<T: GuestMemoryAccess> DynGuestMemoryAccess for MultiRegionGuestMemoryAccess<T> {
    fn refresh_cache(
        &self,
        scope: &cached::AccessScope,
        region: usize,
        address: u64,
        len: usize,
    ) -> Option<cached::CacheMapping> {
        self.imps
            .get(region)?
            .as_ref()?
            .refresh_cache(scope, address, len)
    }

    fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(offset, len)?;
        region.subrange(offset_in_region, len, allow_preemptive_locking)
    }

    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(addr, len as u64)?;
        // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
        unsafe { region.read_fallback(offset_in_region, dest, len) }
    }

    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(addr, len as u64)?;
        // SAFETY: the caller guarantees `src[..len]` is valid for reads.
        unsafe { region.write_fallback(offset_in_region, src, len) }
    }

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(addr, len as u64)?;
        region.fill_fallback(offset_in_region, val, len)
    }

    fn compare_exchange_fallback(
        &self,
        addr: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(addr, new.len() as u64)?;
        region.compare_exchange_fallback(offset_in_region, current, new)
    }

    fn expose_va(&self, address: u64, len: u64) -> Result<(), GuestMemoryBackingError> {
        let (region, offset_in_region) = self.region(address, len)?;
        region.expose_va(offset_in_region, len)
    }

    fn page_fault(
        &self,
        address: u64,
        len: usize,
        write: bool,
        bitmap_failure: bool,
    ) -> PageFaultAction {
        match self.region(address, len as u64) {
            Ok((region, offset_in_region)) => {
                region.page_fault(offset_in_region, len, write, bitmap_failure)
            }
            Err(err) => PageFaultAction::Fail(PageFaultError {
                kind: err.kind,
                err: err.err,
            }),
        }
    }

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_region_gpns(gpns, GuestMemoryAccess::lock_kernel_gpns)
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.lock_region_gpns(gpns, GuestMemoryAccess::lock_user_gpns)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        for gpn in gpns {
            let (region, offset_in_region) = self.region(gpn * PAGE_SIZE64, PAGE_SIZE64).unwrap();
            region.unlock_gpns(&[offset_in_region / PAGE_SIZE64]);
        }
    }

    fn sharing(&self) -> Option<GuestMemorySharing> {
        // FUTURE: multi-region setups could aggregate shareable regions from
        // their sub-regions. For now, sharing is only supported for
        // single-region guest memory (the common case). If a VM uses
        // MultiRegionGuestMemoryAccess with vhost-user, this will return
        // None and the vhost-user backend will fail to initialize.
        None
    }
}

/// A wrapper around a `GuestMemoryAccess` that provides methods for safely
/// reading and writing guest memory.
// NOTE: this type uses `inspect(skip)`, as it end up being a dependency of
// _many_ objects, and littering the inspect graph with references to the same
// node would be silly.
#[derive(Debug, Clone, Inspect)]
#[inspect(skip)]
pub struct GuestMemory {
    inner: Arc<GuestMemoryInner>,
}

struct GuestMemoryInner<T: ?Sized = dyn DynGuestMemoryAccess> {
    region_def: RegionDefinition,
    regions: Vec<MemoryRegion>,
    debug_name: Arc<str>,
    allocated: bool,
    /// Cached backing capabilities for hot zero-copy paths.
    supports_kernel_lock: bool,
    supports_user_lock: bool,
    imp: T,
}

impl<T: ?Sized> Debug for GuestMemoryInner<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestMemoryInner")
            .field("region_def", &self.region_def)
            .field("regions", &self.regions)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default)]
struct MemoryRegion {
    mapping: Option<SendPtrU8>,
    cache: Option<cached::CacheBacking>,
    #[cfg(feature = "bitmap")]
    bitmaps: Option<[SendPtrU8; 2]>,
    #[cfg(feature = "bitmap")]
    bitmap_start: u8,
    #[cfg(feature = "bitmap")]
    bitmap_page_offset: u16,
    len: u64,
    base_iova: Option<u64>,
}

/// The type of access that guest memory will be used for.
///
/// The discriminants correspond to bitmap indexes (read = 0, write = 1) and
/// must not be reordered.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AccessType {
    /// Read access.
    Read = 0,
    /// Write access.
    Write = 1,
}

/// `NonNull<u8>` that implements `Send+Sync`.
///
/// Rust makes pointers `!Send+!Sync` by default to force you to think about the
/// ownership model and thread safety of types using pointers--there is nothing
/// safety-related about `Send`/`Sync` on pointers by themselves since all such
/// accesses to pointers require `unsafe` blocks anyway.
///
/// However, in practice, this leads to spurious manual `Send+Sync` impls on
/// types containing pointers, especially those containing generics. Define a
/// wrapping pointer type that implements `Send+Sync` so that the normal auto
/// trait rules apply to types containing these pointers.
#[derive(Debug, Copy, Clone)]
struct SendPtrU8(NonNull<u8>);

// SAFETY: see type description.
unsafe impl Send for SendPtrU8 {}
// SAFETY: see type description.
unsafe impl Sync for SendPtrU8 {}

impl MemoryRegion {
    fn new(imp: &impl GuestMemoryAccess) -> Self {
        #[cfg(feature = "bitmap")]
        let (bitmaps, bitmap_start) = {
            let bitmap_info = imp.access_bitmap();
            let bitmaps = bitmap_info
                .as_ref()
                .map(|bm| [SendPtrU8(bm.read_bitmap), SendPtrU8(bm.write_bitmap)]);
            let bitmap_start = bitmap_info.map_or(0, |bi| bi.bit_offset);
            (bitmaps, bitmap_start)
        };
        Self {
            mapping: imp.mapping().map(SendPtrU8),
            cache: imp.cache_backing(),
            #[cfg(feature = "bitmap")]
            bitmaps,
            #[cfg(feature = "bitmap")]
            bitmap_start,
            #[cfg(feature = "bitmap")]
            bitmap_page_offset: 0,
            len: imp.max_address(),
            base_iova: imp.base_iova(),
        }
    }

    /// # Safety
    ///
    /// The caller must ensure that `offset + len` fits in this region (`len`
    /// as returned by the backing's `max_address`), and that the backing that
    /// supplied this region's bitmaps is still alive, so that the bitmaps are
    /// valid for atomic reads.
    unsafe fn check_access(
        &self,
        access_type: AccessType,
        offset: u64,
        len: u64,
    ) -> Result<(), u64> {
        debug_assert!(self.len >= offset + len);
        #[cfg(not(feature = "bitmap"))]
        let _ = access_type;

        #[cfg(feature = "bitmap")]
        if len == 0 {
            return Ok(());
        } else if let Some(bitmaps) = &self.bitmaps {
            let SendPtrU8(bitmap) = bitmaps[access_type as usize];
            let offset = offset + self.bitmap_page_offset as u64;
            let start = offset / PAGE_SIZE64;
            let end = (offset + len - 1) / PAGE_SIZE64;
            // FUTURE: consider optimizing this separately for multi-page and
            // single-page accesses.
            for gpn in start..=end {
                let bit_offset = self.bitmap_start as u64 + gpn;
                // SAFETY: the backing guarantees the bitmap has at least
                // `bitmap_start + (bitmap_page_offset + self.len).div_ceil(PAGE_SIZE)`
                // bits and is valid for atomic reads while it is alive, which
                // the caller ensures. `gpn` is within the region since
                // `offset + len` is.
                let bit = unsafe {
                    (*bitmap
                        .as_ptr()
                        .cast_const()
                        .cast::<AtomicU8>()
                        .add(bit_offset as usize / 8))
                    .load(std::sync::atomic::Ordering::Relaxed)
                        & (1 << (bit_offset % 8))
                };
                if bit == 0 {
                    return Err((gpn * PAGE_SIZE64).saturating_sub(offset));
                }
            }
        }

        Ok(())
    }
}

/// The default implementation is [`GuestMemory::empty`].
impl Default for GuestMemory {
    fn default() -> Self {
        Self::empty()
    }
}

struct Empty;

// SAFETY: the mapping is empty, so all requirements are trivially satisfied.
unsafe impl GuestMemoryAccess for Empty {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        0
    }

    fn supports_kernel_lock(&self) -> bool {
        // This implementation trivially supports locking since there are no
        // pages to lock.
        true
    }

    fn supports_user_lock(&self) -> bool {
        true
    }
}

#[derive(Debug, Error)]
pub enum MultiRegionError {
    #[error("region size {0:#x} is not a power of 2")]
    NotPowerOfTwo(u64),
    #[error("region size {0:#x} is smaller than a page")]
    RegionSizeTooSmall(u64),
    #[error(
        "too many regions ({region_count}) for region size {region_size:#x}; max is {max_region_count}"
    )]
    TooManyRegions {
        region_count: usize,
        max_region_count: usize,
        region_size: u64,
    },
    #[error("backing size {backing_size:#x} is too large for region size {region_size:#x}")]
    BackingTooLarge { backing_size: u64, region_size: u64 },
}

/// The RCU domain for cached and bitmap-checked memory access.
/// Backings must synchronize this domain before retiring mappings admitted
/// through those paths. See [`GuestMemoryAccess`] for the backing contract.
///
/// This is currently the global domain, but this is reexported here to make
/// calling code clearer.
#[inline]
pub fn rcu() -> minircu::RcuDomain {
    // Use the global domain unless we find a reason to do something else.
    minircu::global()
}

impl GuestMemory {
    /// Returns a new instance using `imp` as the backing.
    ///
    /// `debug_name` is used to specify which guest memory is being accessed in
    /// error messages.
    pub fn new(debug_name: impl Into<Arc<str>>, imp: impl GuestMemoryAccess) -> Self {
        // Install signal handlers on unix if a mapping is present.
        //
        // Skip this on miri even when there is a mapping, since the mapping may
        // never be accessed by the code under test.
        if imp.mapping().is_some() && !cfg!(miri) {
            trycopy::initialize_try_copy();
        }
        Self::new_inner(debug_name.into(), imp, false)
    }

    fn new_inner(debug_name: Arc<str>, imp: impl GuestMemoryAccess, allocated: bool) -> Self {
        let regions = vec![MemoryRegion::new(&imp)];
        let supports_kernel_lock = imp.supports_kernel_lock();
        let supports_user_lock = imp.supports_user_lock();
        Self {
            inner: Arc::new(GuestMemoryInner {
                imp,
                debug_name,
                region_def: RegionDefinition {
                    invalid_mask: 1 << 63,
                    region_mask: !0 >> 1,
                    region_bits: 63, // right shift of 64 isn't valid, so restrict the space
                },
                regions,
                allocated,
                supports_kernel_lock,
                supports_user_lock,
            }),
        }
    }

    fn new_subrange(debug_name: Arc<str>, imp: GuestMemoryAccessRange) -> Self {
        #[cfg(feature = "bitmap")]
        let bitmap_page_offset = {
            let region = &imp.base.regions[imp.region];
            (((imp.offset & imp.base.region_def.region_mask) + region.bitmap_page_offset as u64)
                % PAGE_SIZE64) as u16
        };
        #[cfg_attr(not(feature = "bitmap"), expect(unused_mut))]
        let mut gm = Self::new(debug_name, imp);
        #[cfg(feature = "bitmap")]
        {
            Arc::get_mut(&mut gm.inner).unwrap().regions[0].bitmap_page_offset = bitmap_page_offset;
        }
        gm
    }

    /// Creates a new multi-region guest memory, made up of multiple mappings.
    /// This allows you to create a very large sparse layout (up to the limits
    /// of the VM's physical address space) without having to allocate an
    /// enormous amount of virtual address space.
    ///
    /// Each region will be `region_size` bytes and will start immediately after
    /// the last one. This must be a power of two, be at least a page in size,
    /// and cannot fill the full 64-bit address space.
    ///
    /// `imps` must be a list of [`GuestMemoryAccess`] implementations, one for
    /// each region. Use `None` if the corresponding region is empty.
    ///
    /// A region's mapping cannot fully fill the region. This is necessary to
    /// avoid callers expecting to be able to access a memory range that spans
    /// two regions.
    pub fn new_multi_region(
        debug_name: impl Into<Arc<str>>,
        region_size: u64,
        mut imps: Vec<Option<impl GuestMemoryAccess>>,
    ) -> Result<Self, MultiRegionError> {
        // Install signal handlers.
        trycopy::initialize_try_copy();

        if !region_size.is_power_of_two() {
            return Err(MultiRegionError::NotPowerOfTwo(region_size));
        }
        if region_size < PAGE_SIZE64 {
            return Err(MultiRegionError::RegionSizeTooSmall(region_size));
        }
        let region_bits = region_size.trailing_zeros();

        let max_region_count = 1 << (63 - region_bits);

        let region_count = imps.len().next_power_of_two();
        if region_count > max_region_count {
            return Err(MultiRegionError::TooManyRegions {
                region_count,
                max_region_count,
                region_size,
            });
        }

        let valid_bits = region_bits + region_count.trailing_zeros();
        assert!(valid_bits < 64);
        let invalid_mask = !0 << valid_bits;

        let mut regions = vec![MemoryRegion::default(); region_count];
        for (imp, region) in imps.iter().zip(&mut regions) {
            let Some(imp) = imp else { continue };
            let backing_size = imp.max_address();
            if backing_size > region_size {
                return Err(MultiRegionError::BackingTooLarge {
                    backing_size,
                    region_size,
                });
            }
            *region = MemoryRegion::new(imp);
        }

        let region_def = RegionDefinition {
            invalid_mask,
            region_mask: region_size - 1,
            region_bits,
        };

        imps.resize_with(region_count, || None);
        let supports_kernel_lock = imps
            .iter()
            .flatten()
            .all(GuestMemoryAccess::supports_kernel_lock);
        let supports_user_lock = imps
            .iter()
            .flatten()
            .all(GuestMemoryAccess::supports_user_lock);
        let imp = MultiRegionGuestMemoryAccess { imps, region_def };

        let inner = GuestMemoryInner {
            debug_name: debug_name.into(),
            region_def,
            regions,
            imp,
            allocated: false,
            supports_kernel_lock,
            supports_user_lock,
        };

        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Allocates a guest memory object on the heap with the given size in
    /// bytes.
    ///
    /// `size` will be rounded up to the page size. The backing buffer will be
    /// page aligned.
    ///
    /// The debug name in errors will be "heap". If you want to provide a
    /// different debug name, manually use `GuestMemory::new` with
    /// [`AlignedHeapMemory`].
    pub fn allocate(size: usize) -> Self {
        Self::new_inner("heap".into(), AlignedHeapMemory::new(size), true)
    }

    /// If this memory is unaliased and was created via
    /// [`GuestMemory::allocate`], returns the backing buffer.
    ///
    /// Returns `Err(self)` if there are other references to this memory (via
    /// `clone()`).
    pub fn into_inner_buf(mut self) -> Result<AlignedHeapMemory, Self> {
        if !self.inner.allocated {
            return Err(self);
        }
        let Some(inner) = Arc::get_mut(&mut self.inner) else {
            return Err(self);
        };
        let imp: &mut dyn Any = &mut inner.imp;
        let Some(buf) = imp.downcast_mut::<AlignedHeapMemory>() else {
            return Err(self);
        };
        // Leave an empty buffer behind; `self` is dropped immediately after.
        Ok(std::mem::replace(buf, AlignedHeapMemory::new(0)))
    }

    /// If this memory was created via [`GuestMemory::allocate`], returns a slice to
    /// the allocated buffer.
    pub fn inner_buf(&self) -> Option<&[AtomicU8]> {
        if !self.inner.allocated {
            return None;
        }
        let imp: &dyn Any = &self.inner.imp;
        Some(imp.downcast_ref::<AlignedHeapMemory>()?)
    }

    /// If this memory was created via [`GuestMemory::allocate`] and there are
    /// no other references to it, returns a mutable slice to the backing
    /// buffer.
    pub fn inner_buf_mut(&mut self) -> Option<&mut [u8]> {
        if !self.inner.allocated {
            return None;
        }
        let inner = Arc::get_mut(&mut self.inner)?;
        let imp: &mut dyn Any = &mut inner.imp;
        Some(imp.downcast_mut::<AlignedHeapMemory>()?.as_mut())
    }

    /// Returns an empty guest memory, which fails every operation.
    pub fn empty() -> Self {
        GuestMemory::new("empty", Empty)
    }

    fn wrap_err(
        &self,
        gpa_len: Option<(u64, u64)>,
        op: GuestMemoryOperation,
        err: GuestMemoryBackingError,
    ) -> GuestMemoryError {
        let range = gpa_len.map(|(gpa, len)| gpa..gpa.wrapping_add(len));
        GuestMemoryError::new(&self.inner.debug_name, range, op, err)
    }

    fn with_op<T>(
        &self,
        gpa_len: Option<(u64, u64)>,
        op: GuestMemoryOperation,
        f: impl FnOnce() -> Result<T, GuestMemoryBackingError>,
    ) -> Result<T, GuestMemoryError> {
        f().map_err(|err| self.wrap_err(gpa_len, op, err))
    }

    /// Creates a smaller view into guest memory, constraining accesses within the new boundaries. For smaller ranges,
    /// some memory implementations (e.g. HDV) may choose to lock the pages into memory for faster access. Locking
    /// random guest memory may cause issues, so only opt in to this behavior when the range can be considered "owned"
    /// by the caller.
    pub fn subrange(
        &self,
        offset: u64,
        len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<GuestMemory, GuestMemoryError> {
        self.with_op(Some((offset, len)), GuestMemoryOperation::Subrange, || {
            let allow_preemptive_locking = allow_preemptive_locking && self.supports_kernel_lock();
            if let Some(guest_memory) =
                self.inner
                    .imp
                    .subrange(offset, len, allow_preemptive_locking)?
            {
                Ok(guest_memory)
            } else {
                create_memory_subrange(self.inner.clone(), offset, len, allow_preemptive_locking)
            }
        })
    }

    /// Returns a subrange where pages from the subrange can be locked.
    pub fn lockable_subrange(
        &self,
        offset: u64,
        len: u64,
    ) -> Result<GuestMemory, GuestMemoryError> {
        // TODO: Enforce subrange is actually lockable.
        self.subrange(offset, len, true)
    }

    /// Returns the mapping for all of guest memory.
    ///
    /// Returns `None` if there is more than one region or if the memory is not
    /// mapped or usermode locking is unsupported.
    pub fn full_mapping(&self) -> Option<(*mut u8, usize)> {
        if !self.inner.supports_user_lock {
            return None;
        }
        if let [region] = self.inner.regions.as_slice() {
            #[cfg(feature = "bitmap")]
            if region.bitmaps.is_some() {
                return None;
            }
            region
                .mapping
                .map(|SendPtrU8(ptr)| (ptr.as_ptr(), region.len as usize))
        } else {
            None
        }
    }

    /// Gets the IO address for DMAing to `gpa` from a user-mode driver not
    /// going through an IOMMU.
    pub fn iova(&self, gpa: u64) -> Option<u64> {
        let (region, offset, _) = self.inner.region(gpa, 1).ok()?;
        Some(region.base_iova? + offset)
    }

    /// Returns a sharing object if this memory supports
    /// file-based sharing. See [`GuestMemorySharing`].
    pub fn sharing(&self) -> Option<GuestMemorySharing> {
        self.inner.imp.sharing()
    }

    /// Returns whether this memory supports locking pages via
    /// [`lock_kernel_gpns`](Self::lock_kernel_gpns) and [`lock_range`](Self::lock_range).
    ///
    /// Memory behind an emulated IOMMU has no stable host mapping and cannot
    /// be locked; zero-copy callers should check this and fall back to a
    /// copying path when it returns `false`. This is authoritative: when it
    /// returns `false`, [`lock_kernel_gpns`](Self::lock_kernel_gpns) and
    /// [`lock_range`](Self::lock_range) fail with a `NotLockable` error.
    pub fn supports_kernel_lock(&self) -> bool {
        self.inner.supports_kernel_lock
    }

    /// Returns whether this view can lock pages for direct access by usermode.
    pub fn supports_user_lock(&self) -> bool {
        self.inner.supports_user_lock
    }

    /// Gets a pointer to the VA range for `gpa..gpa+len`.
    ///
    /// Returns `Ok(None)` if there is no mapping. Returns `Err(_)` if the
    /// memory is out of range.
    fn mapping_range(
        &self,
        access_type: AccessType,
        gpa: u64,
        len: usize,
    ) -> Result<Option<*mut u8>, GuestMemoryBackingError> {
        let (region, offset, _) = self.inner.region(gpa, len as u64)?;
        if let Some(SendPtrU8(ptr)) = region.mapping {
            loop {
                // SAFETY: `region()` checked that `offset + len` is inside the
                // region, and `self` keeps the backing (and its bitmaps) alive.
                let fault_offset = unsafe {
                    match region.check_access(access_type, offset, len as u64) {
                        Ok(()) => return Ok(Some(ptr.as_ptr().add(offset as usize))),
                        Err(n) => n,
                    }
                };

                // Resolve the fault and try again.
                match self.inner.imp.page_fault(
                    gpa + fault_offset,
                    len - fault_offset as usize,
                    access_type == AccessType::Write,
                    true,
                ) {
                    PageFaultAction::Fail(err) => {
                        return Err(GuestMemoryBackingError::new(
                            err.kind,
                            gpa + fault_offset,
                            err.err,
                        ));
                    }
                    PageFaultAction::Retry => {}
                    PageFaultAction::Fallback => break,
                }
            }
        }
        Ok(None)
    }

    /// Runs `f` with a pointer to the mapped memory. If `f` fails, tries to
    /// resolve the fault (failing on error), then loops.
    ///
    /// If there is no mapping for the memory, or if the fault handler requests
    /// it, call `fallback` instead. `fallback` will not be called unless `gpa`
    /// and `len` are in range.
    fn run_on_mapping<T, P>(
        &self,
        access_type: AccessType,
        gpa: u64,
        len: usize,
        mut param: P,
        mut f: impl FnMut(&mut P, *mut u8) -> Result<T, trycopy::MemoryError>,
        fallback: impl FnOnce(&mut P) -> Result<T, GuestMemoryBackingError>,
    ) -> Result<T, GuestMemoryBackingError> {
        let op = || {
            let Some(mapping) = self.mapping_range(access_type, gpa, len)? else {
                return fallback(&mut param);
            };

            // Try until the fault fails to resolve.
            loop {
                match f(&mut param, mapping) {
                    Ok(t) => return Ok(t),
                    Err(fault) => match fault.kind() {
                        trycopy::MemoryErrorKind::UnalignedAtomicAccess
                        | trycopy::MemoryErrorKind::UnsupportedAtomicAccess => {
                            return Err(GuestMemoryBackingError::other(gpa, fault));
                        }
                        trycopy::MemoryErrorKind::AccessViolation => {
                            match self.inner.imp.page_fault(
                                gpa + fault.offset() as u64,
                                len - fault.offset(),
                                access_type == AccessType::Write,
                                false,
                            ) {
                                PageFaultAction::Fail(err) => {
                                    return Err(GuestMemoryBackingError::new(
                                        err.kind,
                                        gpa + fault.offset() as u64,
                                        err.err,
                                    ));
                                }
                                PageFaultAction::Retry => {}
                                PageFaultAction::Fallback => return fallback(&mut param),
                            }
                        }
                    },
                }
            }
        };
        // If the `bitmap` feature is enabled, run the function in an RCU
        // critical section. This will allow callers to flush concurrent
        // accesses after bitmap updates.
        #[cfg(feature = "bitmap")]
        return rcu().run(op);
        #[cfg(not(feature = "bitmap"))]
        op()
    }

    /// # Safety
    ///
    /// The caller must ensure that `src`..`src + len` is a valid buffer for reads.
    unsafe fn write_ptr(
        &self,
        gpa: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        if len == 0 {
            return Ok(());
        }
        self.run_on_mapping(
            AccessType::Write,
            gpa,
            len,
            (),
            |(), dest| {
                // SAFETY: dest..dest+len is guaranteed to point to a reserved VA
                // range, and src..src+len is guaranteed by the caller to be a valid
                // buffer for reads.
                unsafe { trycopy::try_copy(src, dest, len) }
            },
            |()| {
                // SAFETY: src..src+len is guaranteed by the caller to point to a valid
                // buffer for reads.
                unsafe { self.inner.imp.write_fallback(gpa, src, len) }
            },
        )
    }

    /// Writes `src` into guest memory at address `gpa`.
    pub fn write_at(&self, gpa: u64, src: &[u8]) -> Result<(), GuestMemoryError> {
        self.with_op(
            Some((gpa, src.len() as u64)),
            GuestMemoryOperation::Write,
            || self.write_at_inner(gpa, src),
        )
    }

    fn write_at_inner(&self, gpa: u64, src: &[u8]) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: `src` is a valid buffer for reads.
        unsafe { self.write_ptr(gpa, src.as_ptr(), src.len()) }
    }

    /// Writes `src` into guest memory at address `gpa`.
    pub fn write_from_atomic(&self, gpa: u64, src: &[AtomicU8]) -> Result<(), GuestMemoryError> {
        self.with_op(
            Some((gpa, src.len() as u64)),
            GuestMemoryOperation::Write,
            || {
                // SAFETY: `src` is a valid buffer for reads.
                unsafe { self.write_ptr(gpa, src.as_ptr().cast(), src.len()) }
            },
        )
    }

    /// Writes `len` bytes of `val` into guest memory at address `gpa`.
    pub fn fill_at(&self, gpa: u64, val: u8, len: usize) -> Result<(), GuestMemoryError> {
        self.with_op(Some((gpa, len as u64)), GuestMemoryOperation::Fill, || {
            self.fill_at_inner(gpa, val, len)
        })
    }

    fn fill_at_inner(&self, gpa: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        if len == 0 {
            return Ok(());
        }
        self.run_on_mapping(
            AccessType::Write,
            gpa,
            len,
            (),
            |(), dest| {
                // SAFETY: dest..dest+len is guaranteed to point to a reserved VA range.
                unsafe { trycopy::try_write_bytes(dest, val, len) }
            },
            |()| self.inner.imp.fill_fallback(gpa, val, len),
        )
    }

    /// Reads from guest memory into `dest..dest+len`.
    ///
    /// # Safety
    /// The caller must ensure dest..dest+len is a valid buffer for writes.
    unsafe fn read_ptr(
        &self,
        gpa: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        if len == 0 {
            return Ok(());
        }
        self.run_on_mapping(
            AccessType::Read,
            gpa,
            len,
            (),
            |(), src| {
                // SAFETY: src..src+len is guaranteed to point to a reserved VA
                // range, and dest..dest+len is guaranteed by the caller to be a
                // valid buffer for writes.
                unsafe { trycopy::try_copy(src, dest, len) }
            },
            |()| {
                // SAFETY: dest..dest+len is guaranteed by the caller to point to a
                // valid buffer for writes.
                unsafe { self.inner.imp.read_fallback(gpa, dest, len) }
            },
        )
    }

    fn read_at_inner(&self, gpa: u64, dest: &mut [u8]) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: `dest` is a valid buffer for writes.
        unsafe { self.read_ptr(gpa, dest.as_mut_ptr(), dest.len()) }
    }

    /// Reads from guest memory address `gpa` into `dest`.
    pub fn read_at(&self, gpa: u64, dest: &mut [u8]) -> Result<(), GuestMemoryError> {
        self.with_op(
            Some((gpa, dest.len() as u64)),
            GuestMemoryOperation::Read,
            || self.read_at_inner(gpa, dest),
        )
    }

    /// Reads from guest memory address `gpa` into `dest`.
    pub fn read_to_atomic(&self, gpa: u64, dest: &[AtomicU8]) -> Result<(), GuestMemoryError> {
        self.with_op(
            Some((gpa, dest.len() as u64)),
            GuestMemoryOperation::Read,
            // SAFETY: `dest` is a valid buffer for writes.
            || unsafe { self.read_ptr(gpa, dest.as_ptr() as *mut u8, dest.len()) },
        )
    }

    /// Writes an object to guest memory at address `gpa`.
    ///
    /// If the object is 1, 2, 4, or 8 bytes and the address is naturally
    /// aligned, then the write will be performed atomically. Here, this means
    /// that concurrent readers (via `read_plain`) cannot observe a torn write
    /// but will observe either the old or new value.
    ///
    /// The memory ordering of the write is unspecified.
    ///
    /// FUTURE: once we are on Rust 1.79, add a method specifically for atomic
    /// accesses that const asserts that the size is appropriate.
    pub fn write_plain<T: IntoBytes + Immutable + KnownLayout>(
        &self,
        gpa: u64,
        b: &T,
    ) -> Result<(), GuestMemoryError> {
        // Note that this is const, so the match below will compile out.
        let len = size_of::<T>();
        self.with_op(Some((gpa, len as u64)), GuestMemoryOperation::Write, || {
            self.run_on_mapping(
                AccessType::Write,
                gpa,
                len,
                (),
                |(), dest| {
                    // SAFETY: dest..dest+len is guaranteed to point to
                    // a reserved VA range.
                    unsafe { trycopy::try_write_volatile(dest.cast(), b) }
                },
                |()| {
                    // SAFETY: b is a valid buffer for reads.
                    unsafe {
                        self.inner
                            .imp
                            .write_fallback(gpa, b.as_bytes().as_ptr(), len)
                    }
                },
            )
        })
    }

    /// Attempts a sequentially-consistent compare exchange of the value at `gpa`.
    ///
    /// `T` must be 1, 2, 4, 8, or 16 bytes, with an alignment of at least its
    /// size.
    ///
    /// Direct accesses to unaligned host addresses are supported where the
    /// platform supports them; otherwise, they return an error.
    /// On x86_64, direct 16-byte accesses also require CMPXCHG16B support.
    pub fn compare_exchange<T: IntoBytes + FromBytes + Immutable + KnownLayout + Copy>(
        &self,
        gpa: u64,
        current: T,
        new: T,
    ) -> Result<Result<T, T>, GuestMemoryError> {
        const {
            assert!(matches!(size_of::<T>(), 1 | 2 | 4 | 8 | 16));
            assert!(align_of::<T>() >= size_of::<T>());
        };
        let len = size_of_val(&new);
        self.with_op(
            Some((gpa, len as u64)),
            GuestMemoryOperation::CompareExchange,
            || {
                // Assume that if write is allowed, then read is allowed.
                self.run_on_mapping(
                    AccessType::Write,
                    gpa,
                    len,
                    (),
                    |(), dest| {
                        // SAFETY: `mapping_range` returned `dest` such that
                        // `dest..dest+len` is within the backing's reserved VA
                        // range, which is never referenced by Rust references.
                        unsafe { trycopy::try_compare_exchange(dest.cast(), current, new) }
                    },
                    |()| {
                        let mut current = current;
                        let success = self.inner.imp.compare_exchange_fallback(
                            gpa,
                            current.as_mut_bytes(),
                            new.as_bytes(),
                        )?;

                        Ok(if success { Ok(new) } else { Err(current) })
                    },
                )
            },
        )
    }

    /// Reads an object from guest memory at address `gpa`.
    ///
    /// If the object is 1, 2, 4, or 8 bytes and the address is naturally
    /// aligned, then the read will be performed atomically. Here, this means
    /// that when there is a concurrent writer, callers will observe either the
    /// old or new value, but not a torn read.
    ///
    /// The memory ordering of the read is unspecified.
    ///
    /// FUTURE: once we are on Rust 1.79, add a method specifically for atomic
    /// accesses that const asserts that the size is appropriate.
    pub fn read_plain<T: FromBytes + Immutable + KnownLayout>(
        &self,
        gpa: u64,
    ) -> Result<T, GuestMemoryError> {
        self.with_op(
            Some((gpa, size_of::<T>() as u64)),
            GuestMemoryOperation::Read,
            || self.read_plain_inner(gpa),
        )
    }

    fn read_plain_inner<T: FromBytes + Immutable + KnownLayout>(
        &self,
        gpa: u64,
    ) -> Result<T, GuestMemoryBackingError> {
        let len = size_of::<T>();
        self.run_on_mapping(
            AccessType::Read,
            gpa,
            len,
            (),
            |(), src| {
                // SAFETY: src..src+len is guaranteed to point to a reserved VA
                // range.
                unsafe { trycopy::try_read_volatile(src.cast::<T>()) }
            },
            |()| {
                let mut obj = T::new_zeroed();
                // SAFETY: `obj` is a local of `len` bytes, so it is valid for
                // writes and unaliased. `T: FromBytes`, so any bytes written
                // leave it a valid `T`.
                unsafe {
                    self.inner
                        .imp
                        .read_fallback(gpa, (&raw mut obj).cast(), len)?;
                }
                Ok(obj)
            },
        )
    }

    fn probe_page_for_lock(
        &self,
        access: AccessType,
        with_kernel_access: bool,
        gpa: u64,
    ) -> Result<*const AtomicU8, GuestMemoryBackingError> {
        let (region, offset, _) = self.inner.region(gpa, 1)?;
        let Some(SendPtrU8(ptr)) = region.mapping else {
            return Err(GuestMemoryBackingError::other(gpa, NotLockable));
        };
        // Ensure the virtual address can be exposed.
        if with_kernel_access {
            self.inner.imp.expose_va(gpa, 1)?;
        }
        // Fault the page in for the access the caller will perform through the
        // returned pointer. A write lock must fault for *write* so that a
        // read-only-until-write backing (e.g. Windows soft large pages, which
        // map guest RAM read-only until the first write raises it to
        // read-write) is made writable before the caller writes; otherwise the
        // write would hit a read-only page and access-violate. A read-only lock
        // only faults for read, so it neither forces writability (which
        // genuinely read-only memory would reject) nor needlessly promotes soft
        // large pages.
        match access {
            AccessType::Read => {
                self.read_plain_inner::<u8>(gpa)?;
            }
            AccessType::Write => {
                self.probe_mapped_page_writable(gpa)?;
            }
        }
        // `region()` checked that `offset` is in the mapping.
        let page = ptr.as_ptr().wrapping_add(offset as usize);
        Ok(page.cast())
    }

    /// Faults a single **mapped** guest page in for write without changing its
    /// contents, so that a read-only-until-write backing (e.g. Windows soft
    /// large pages) is raised to read-write before a write lock hands out a
    /// pointer to it.
    ///
    /// This is a helper for the locking path and requires the page to be backed
    /// by a host mapping. It works by performing a no-op compare-exchange
    /// against the mapping: on a read-only page the locked read-modify-write
    /// triggers the write fault handler (raising the window to read-write), and
    /// once writable the exchange leaves the value unchanged (writing back the
    /// same value on a match and nothing on a mismatch).
    ///
    /// It deliberately does **not** fall back to
    /// [`GuestMemoryAccess::compare_exchange_fallback`]: the write-probe is
    /// meaningless without a mapping (there is nothing to fault in), and not all
    /// backings implement that fallback. Callers must only reach this after
    /// confirming the page is mapped, as the lock path does via
    /// [`GuestMemory::supports_kernel_lock`]. A non-mapping backing therefore fails
    /// with a clear error rather than silently taking an unsupported path.
    fn probe_mapped_page_writable(&self, gpa: u64) -> Result<(), GuestMemoryBackingError> {
        self.run_on_mapping(
            AccessType::Write,
            gpa,
            1,
            (),
            |(), dest| {
                // SAFETY: dest points to a reserved VA range of at least one byte.
                unsafe { trycopy::try_compare_exchange::<u8>(dest.cast(), 0, 0).map(|_| ()) }
            },
            |()| {
                // Only reachable without a mapping (or if a backing's
                // `page_fault` requests the fallback). The write-probe only
                // makes sense for mapping-based backings, so fail clearly here
                // instead of invoking `compare_exchange_fallback`, which many
                // backings do not implement.
                Err(GuestMemoryBackingError::other(gpa, NotLockable))
            },
        )
    }

    /// Locks the specified guest pages (by GPN), returning handles that expose
    /// their host VA for zero-copy access.
    ///
    /// `access` selects whether the pages will be read from or written to: a
    /// write lock faults each page in for write so that a
    /// read-only-until-write backing (e.g. Windows soft large pages) is raised
    /// to read-write before the caller writes through the returned pointer,
    /// while a read-only lock (e.g. read-only DMA) only faults for read.
    pub fn lock_kernel_gpns(
        &self,
        access: AccessType,
        gpns: &[u64],
    ) -> Result<LockedPages, GuestMemoryError> {
        self.lock_pages(access, true, gpns)
    }

    /// Locks guest pages for direct access by usermode.
    pub fn lock_user_gpns(
        &self,
        access: AccessType,
        gpns: &[u64],
    ) -> Result<UserLockedPages, GuestMemoryError> {
        self.lock_pages(access, false, gpns).map(UserLockedPages)
    }

    fn lock_pages(
        &self,
        access: AccessType,
        with_kernel_access: bool,
        gpns: &[u64],
    ) -> Result<LockedPages, GuestMemoryError> {
        self.with_op(None, GuestMemoryOperation::Lock, || {
            let supports_locking = if with_kernel_access {
                self.supports_kernel_lock()
            } else {
                self.supports_user_lock()
            };
            if !supports_locking {
                let gpa = gpns.first().map_or(0, |&gpn| gpn.wrapping_mul(PAGE_SIZE64));
                return Err(GuestMemoryBackingError::other(gpa, NotLockable));
            }
            let mut lock = PendingPageLock::acquire(&self.inner, gpns, with_kernel_access)?;
            let mut pages = Vec::with_capacity(gpns.len());
            for &gpn in gpns {
                let gpa = gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?;
                let page = self.probe_page_for_lock(access, with_kernel_access, gpa)?;
                pages.push(PagePtr(page));
            }
            Ok(LockedPages {
                pages: pages.into_boxed_slice(),
                gpns: lock.gpns.take(),
                mem: self.inner.clone(),
            })
        })
    }

    pub fn probe_gpns(&self, gpns: &[u64]) -> Result<(), GuestMemoryError> {
        self.with_op(None, GuestMemoryOperation::Probe, || {
            for &gpn in gpns {
                self.read_plain_inner::<u8>(
                    gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?,
                )?;
            }
            Ok(())
        })
    }

    /// Check if a given GPA is readable or not.
    pub fn probe_gpa_readable(&self, gpa: u64) -> Result<(), GuestMemoryErrorKind> {
        let mut b = [0];
        self.read_at_inner(gpa, &mut b).map_err(|err| err.kind)
    }

    /// Check if a given GPA is writeable or not.
    pub fn probe_gpa_writable(&self, gpa: u64) -> Result<(), GuestMemoryErrorKind> {
        let _ = self
            .compare_exchange(gpa, 0u8, 0)
            .map_err(|err| err.kind())?;
        Ok(())
    }

    /// Gets a slice of guest memory assuming the memory was already locked and
    /// probed for `access`, as in [`GuestMemory::lock_range`].
    ///
    /// This is dangerous--if the pages have not been locked, then it could
    /// cause an access violation or guest memory corruption.
    ///
    /// Note that this is not `unsafe` since this cannot cause memory corruption
    /// in this process. Even if there is an access violation, the underlying VA
    /// space is known to be reserved.
    ///
    /// Panics if the requested buffer is out of range or not accessible for
    /// `access`.
    fn dangerous_access_pre_locked_memory(
        &self,
        access: AccessType,
        gpa: u64,
        len: usize,
    ) -> &[AtomicU8] {
        let addr = self.mapping_range(access, gpa, len).unwrap().unwrap();
        // SAFETY: `mapping_range` checked that `addr..addr+len` is within the
        // backing's reserved VA range, which lives as long as `self`, and is
        // never referenced by non-atomic Rust references. The caller has
        // locked and probed every page in the range, so it is mapped and
        // will stay mapped while the lock (which borrows `self`) is held.
        // `AtomicU8` tolerates concurrent modification by the guest.
        unsafe { std::slice::from_raw_parts(addr.cast(), len) }
    }

    fn op_range<F: FnMut(u64, Range<usize>) -> Result<(), GuestMemoryBackingError>>(
        &self,
        op: GuestMemoryOperation,
        range: &PagedRange<'_>,
        mut f: F,
    ) -> Result<(), GuestMemoryError> {
        self.with_op(None, op, || {
            let gpns = range.gpns();
            let offset = range.offset();

            // Perform the operation in three phases: the first page (if it is not a
            // full page), the full pages, and the last page (if it is not a full
            // page).
            let mut byte_index = 0;
            let mut len = range.len();
            let mut page = 0;
            if !offset.is_multiple_of(PAGE_SIZE) {
                let head_len = std::cmp::min(len, PAGE_SIZE - (offset % PAGE_SIZE));
                let addr = gpn_to_gpa(gpns[page]).map_err(GuestMemoryBackingError::gpn)?
                    + offset as u64 % PAGE_SIZE64;
                f(addr, byte_index..byte_index + head_len)?;
                byte_index += head_len;
                len -= head_len;
                page += 1;
            }
            while len >= PAGE_SIZE {
                f(
                    gpn_to_gpa(gpns[page]).map_err(GuestMemoryBackingError::gpn)?,
                    byte_index..byte_index + PAGE_SIZE,
                )?;
                byte_index += PAGE_SIZE;
                len -= PAGE_SIZE;
                page += 1;
            }
            if len > 0 {
                f(
                    gpn_to_gpa(gpns[page]).map_err(GuestMemoryBackingError::gpn)?,
                    byte_index..byte_index + len,
                )?;
            }

            Ok(())
        })
    }

    pub fn write_range(&self, range: &PagedRange<'_>, data: &[u8]) -> Result<(), GuestMemoryError> {
        assert!(data.len() == range.len());
        self.op_range(GuestMemoryOperation::Write, range, move |addr, r| {
            self.write_at_inner(addr, &data[r])
        })
    }

    pub fn fill_range(&self, range: &PagedRange<'_>, val: u8) -> Result<(), GuestMemoryError> {
        self.op_range(GuestMemoryOperation::Fill, range, move |addr, r| {
            self.fill_at_inner(addr, val, r.len())
        })
    }

    pub fn zero_range(&self, range: &PagedRange<'_>) -> Result<(), GuestMemoryError> {
        self.op_range(GuestMemoryOperation::Fill, range, move |addr, r| {
            self.fill_at_inner(addr, 0, r.len())
        })
    }

    pub fn read_range(
        &self,
        range: &PagedRange<'_>,
        data: &mut [u8],
    ) -> Result<(), GuestMemoryError> {
        assert!(data.len() == range.len());
        self.op_range(GuestMemoryOperation::Read, range, move |addr, r| {
            self.read_at_inner(addr, &mut data[r])
        })
    }

    pub fn write_range_from_atomic(
        &self,
        range: &PagedRange<'_>,
        data: &[AtomicU8],
    ) -> Result<(), GuestMemoryError> {
        assert!(data.len() == range.len());
        self.op_range(GuestMemoryOperation::Write, range, move |addr, r| {
            let src = &data[r];
            // SAFETY: `src` is a valid buffer for reads.
            unsafe { self.write_ptr(addr, src.as_ptr().cast(), src.len()) }
        })
    }

    pub fn read_range_to_atomic(
        &self,
        range: &PagedRange<'_>,
        data: &[AtomicU8],
    ) -> Result<(), GuestMemoryError> {
        assert!(data.len() == range.len());
        self.op_range(GuestMemoryOperation::Read, range, move |addr, r| {
            let dest = &data[r];
            // SAFETY: `dest` is a valid buffer for writes.
            unsafe { self.read_ptr(addr, dest.as_ptr().cast_mut().cast(), dest.len()) }
        })
    }

    /// Locks the guest pages spanned by the specified `PagedRange`.
    ///
    /// # Arguments
    /// * 'access' - Whether the locked pages will be read from or written to.
    ///   A write lock faults each page in for write so that a
    ///   read-only-until-write backing (e.g. Windows soft large pages) is
    ///   raised to read-write before the caller writes through the returned
    ///   VA; a read-only lock (e.g. read-only DMA) only faults for read.
    /// * 'paged_range' - The guest memory range to lock.
    /// * 'locked_range' - Receives a list of VA ranges to which each contiguous physical sub-range in `paged_range`
    ///   has been mapped. Must be initially empty.
    pub fn lock_range<'a, T: LockedRange<'a>>(
        &'a self,
        access: AccessType,
        paged_range: PagedRange<'_>,
        mut locked_range: T,
    ) -> Result<LockedRangeImpl<'a, T>, GuestMemoryError> {
        self.with_op(None, GuestMemoryOperation::Lock, || {
            let gpns = paged_range.gpns();
            if !self.supports_kernel_lock() {
                let gpa = gpns.first().map_or(0, |&gpn| gpn.wrapping_mul(PAGE_SIZE64));
                return Err(GuestMemoryBackingError::other(gpa, NotLockable));
            }
            let mut lock = PendingPageLock::acquire(&self.inner, gpns, true)?;
            for &gpn in gpns {
                let gpa = gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?;
                self.probe_page_for_lock(access, true, gpa)?;
            }
            for range in paged_range.ranges() {
                let range = range.map_err(GuestMemoryBackingError::gpn)?;
                locked_range.push_sub_range(self.dangerous_access_pre_locked_memory(
                    access,
                    range.start,
                    range.len() as usize,
                ));
            }
            Ok(LockedRangeImpl {
                mem: &self.inner,
                gpns: lock.gpns.take(),
                inner: locked_range,
            })
        })
    }
}

#[derive(Debug, Copy, Clone, Default)]
struct RegionDefinition {
    invalid_mask: u64,
    region_mask: u64,
    region_bits: u32,
}

impl RegionDefinition {
    fn region(&self, gpa: u64, len: u64) -> Result<(usize, u64), GuestMemoryBackingError> {
        if (gpa | len) & self.invalid_mask != 0 {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                gpa,
                OutOfRange,
            ));
        }
        let offset = gpa & self.region_mask;
        if offset.wrapping_add(len) & !self.region_mask != 0 {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                gpa,
                OutOfRange,
            ));
        }
        let index = (gpa >> self.region_bits) as usize;
        Ok((index, offset))
    }
}

impl GuestMemoryInner {
    fn region(
        &self,
        gpa: u64,
        len: u64,
    ) -> Result<(&MemoryRegion, u64, usize), GuestMemoryBackingError> {
        let (index, offset) = self.region_def.region(gpa, len)?;
        let region = &self.regions[index];
        if offset + len > region.len {
            return Err(GuestMemoryBackingError::new(
                GuestMemoryErrorKind::OutOfRange,
                gpa,
                OutOfRange,
            ));
        }
        Ok((&self.regions[index], offset, index))
    }
}

struct PendingPageLock<'a> {
    mem: &'a GuestMemoryInner,
    gpns: Option<Box<[u64]>>,
}

impl<'a> PendingPageLock<'a> {
    fn acquire(
        mem: &'a GuestMemoryInner,
        gpns: &[u64],
        kernel: bool,
    ) -> Result<Self, GuestMemoryBackingError> {
        for &gpn in gpns {
            mem.region(
                gpn_to_gpa(gpn).map_err(GuestMemoryBackingError::gpn)?,
                PAGE_SIZE64,
            )?;
        }
        let needs_unlock = if kernel {
            mem.imp.lock_kernel_gpns(gpns)?
        } else {
            mem.imp.lock_user_gpns(gpns)?
        };
        Ok(Self {
            mem,
            gpns: needs_unlock.then(|| gpns.to_vec().into_boxed_slice()),
        })
    }
}

impl Drop for PendingPageLock<'_> {
    fn drop(&mut self) {
        if let Some(gpns) = &self.gpns {
            self.mem.imp.unlock_gpns(gpns);
        }
    }
}

pub struct LockedPages {
    pages: Box<[PagePtr]>,
    gpns: Option<Box<[u64]>>,
    // maintain a reference to the backing memory
    mem: Arc<GuestMemoryInner>,
}

impl Drop for LockedPages {
    fn drop(&mut self) {
        if let Some(gpns) = &self.gpns {
            self.mem.imp.unlock_gpns(gpns);
        }
    }
}

impl Debug for LockedPages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedPages")
            .field("page_count", &self.pages.len())
            .finish_non_exhaustive()
    }
}

/// A pointer to the start of a locked page.
///
/// This must be `repr(transparent)` so that `[PagePtr]` can be reinterpreted
/// as `[&Page]`.
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
struct PagePtr(*const AtomicU8);

// SAFETY: PagePtr is just a pointer with no methods and has no inherent safety
// constraints.
unsafe impl Send for PagePtr {}
// SAFETY: see above comment
unsafe impl Sync for PagePtr {}

impl LockedPages {
    #[inline]
    pub fn pages(&self) -> &[&Page] {
        // SAFETY: `PagePtr` is `repr(transparent)` over a raw pointer, which
        // has the same layout as `&Page`. Each pointer is non-null and points
        // to the start of a full page in the backing's mapping (checked by
        // `region()` and `probe_page_for_lock`), and the page stays locked and
        // mapped until `self` is dropped; `self.mem` keeps the mapping alive.
        // `Page` is an array of `AtomicU8` (alignment 1), so concurrent
        // modification by the guest is permitted through `&Page`. The
        // returned lifetime is bounded by `&self`.
        unsafe { std::slice::from_raw_parts(self.pages.as_ptr().cast::<&Page>(), self.pages.len()) }
    }
}

impl<'a> AsRef<[&'a Page]> for &'a LockedPages {
    fn as_ref(&self) -> &[&'a Page] {
        self.pages()
    }
}

/// Guest pages locked for direct access by usermode.
#[derive(Debug)]
pub struct UserLockedPages(LockedPages);

impl UserLockedPages {
    /// Returns pages for direct access by usermode for the lifetime of this lock.
    pub fn pages(&self) -> &[&Page] {
        self.0.pages()
    }

    /// Iterates a byte range in lock order, not necessarily GPA or VA order.
    fn chunks(&self, offset: usize, len: usize) -> impl Iterator<Item = (*mut u8, usize)> + '_ {
        let end = offset.strict_add(len);
        let pages = &self.0.pages[offset / PAGE_SIZE..end.div_ceil(PAGE_SIZE)];
        let mut start = offset % PAGE_SIZE;
        let mut remaining = len;
        pages.iter().map(move |page| {
            let count = remaining.min(PAGE_SIZE - start);
            let ptr = page.0.wrapping_add(start).cast_mut().cast();
            start = 0;
            remaining -= count;
            (ptr, count)
        })
    }

    /// Reads bytes from the concatenation of the locked pages.
    pub fn read_at(&self, offset: usize, mut data: &mut [u8]) {
        for (src, count) in self.chunks(offset, data.len()) {
            let (chunk, rest) = data.split_at_mut(count);
            // SAFETY: Each chunk is within a locked page and the output is exclusive.
            unsafe { trycopy::try_copy(src, chunk.as_mut_ptr(), count) }
                .expect("locked page read failed");
            data = rest;
        }
    }

    /// Writes bytes to the concatenation of the pages locked for writing.
    pub fn write_at(&self, offset: usize, mut data: &[u8]) {
        for (dst, count) in self.chunks(offset, data.len()) {
            let (chunk, rest) = data.split_at(count);
            // SAFETY: Each chunk is within a locked mapping with no ordinary Rust references.
            unsafe { trycopy::try_copy(chunk.as_ptr(), dst, count) }
                .expect("locked page write failed");
            data = rest;
        }
    }

    fn in_page(&self, offset: usize, len: usize) -> *mut u8 {
        let start = offset % PAGE_SIZE;
        assert!(len <= PAGE_SIZE - start);
        self.0.pages[offset / PAGE_SIZE]
            .0
            .wrapping_add(start)
            .cast_mut()
            .cast()
    }

    /// Loads an aligned control word with sequential consistency.
    pub fn load_u32(&self, offset: usize) -> u32 {
        let src = self.in_page(offset, size_of::<u32>());
        // SAFETY: The checked word is contained in one locked page.
        unsafe { trycopy::try_atomic_load_u32(src.cast()) }
            .expect("locked page control load failed")
    }

    /// Stores an aligned control word in a page locked for writing with
    /// sequential consistency.
    pub fn store_u32(&self, offset: usize, value: u32) {
        let dst = self.in_page(offset, size_of::<u32>());
        // SAFETY: The word fits in a locked page with no ordinary Rust references.
        unsafe { trycopy::try_atomic_store_u32(dst.cast(), value) }
            .expect("locked page control store failed")
    }
}

/// Represents a range of locked guest pages as an ordered list of the VA sub-ranges
/// to which the guest pages are mapped.
/// The range may only partially span the first and last page and must fully span all
/// intermediate pages.
///
/// # Safety
///
/// Implementations must not expose the supplied references beyond the lifetime
/// of the owning `LockedRangeImpl`, including when construction unwinds.
pub unsafe trait LockedRange<'a> {
    /// Adds a sub-range to this range.
    fn push_sub_range(&mut self, sub_range: &'a [AtomicU8]);
}

pub struct LockedRangeImpl<'a, T: LockedRange<'a>> {
    mem: &'a GuestMemoryInner,
    gpns: Option<Box<[u64]>>,
    inner: T,
}

impl<'a, T: LockedRange<'a>> LockedRangeImpl<'a, T> {
    pub fn get(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<'a, T: LockedRange<'a>> Drop for LockedRangeImpl<'a, T> {
    fn drop(&mut self) {
        if let Some(gpns) = &self.gpns {
            self.mem.imp.unlock_gpns(gpns);
        }
    }
}

/// Trait implemented to allow mapping and unmapping a region of memory at
/// a particular guest address.
pub trait MappableGuestMemory: Send + Sync {
    /// Maps the memory into the guest.
    ///
    /// `writable` specifies whether the guest can write to the memory region.
    /// If a guest tries to write to a non-writable region, the virtual
    /// processor will exit for MMIO handling.
    fn map_to_guest(&mut self, gpa: u64, writable: bool) -> io::Result<()>;

    fn unmap_from_guest(&mut self);
}

/// Trait implemented for a region of memory that can have memory mapped into
/// it.
pub trait MappedMemoryRegion: Send + Sync {
    /// Maps an object at `offset` in the region.
    ///
    /// Behaves like mmap--overwrites and splits existing mappings.
    fn map(
        &self,
        offset: usize,
        section: &dyn AsMappableRef,
        file_offset: u64,
        len: usize,
        writable: bool,
    ) -> io::Result<()>;

    /// Unmaps any mappings in the specified range within the region.
    fn unmap(&self, offset: usize, len: usize) -> io::Result<()>;
}

/// Trait implemented to allow the creation of memory regions.
pub trait MemoryMapper: Send + Sync {
    /// Creates a new memory region that can later be mapped into the guest.
    ///
    /// Returns both an interface for mapping/unmapping the region and for
    /// adding internal mappings.
    fn new_region(
        &self,
        len: usize,
        debug_name: String,
    ) -> io::Result<(Box<dyn MappableGuestMemory>, Arc<dyn MappedMemoryRegion>)>;
}

/// Doorbell provides a mechanism to register for notifications on writes to specific addresses in guest memory.
pub trait DoorbellRegistration: Send + Sync {
    /// Register a doorbell event.
    fn register_doorbell(
        &self,
        guest_address: u64,
        value: Option<u64>,
        length: Option<u32>,
        event: &Event,
    ) -> io::Result<Box<dyn Send + Sync>>;
}

/// Trait to map a ROM at one or more locations in guest memory.
pub trait MapRom: Send + Sync {
    /// Maps the specified portion of the ROM into guest memory at `gpa`.
    ///
    /// The returned object will implicitly unmap the ROM when dropped.
    fn map_rom(&self, gpa: u64, offset: u64, len: u64) -> io::Result<Box<dyn UnmapRom>>;

    /// Returns the length of the ROM in bytes.
    fn len(&self) -> u64;
}

/// Trait to unmap a ROM from guest memory.
pub trait UnmapRom: Send + Sync {
    /// Unmaps the ROM from guest memory.
    fn unmap_rom(self);
}

#[cfg(test)]
mod tests {
    use crate::AccessType;
    use crate::AlignedHeapMemory;
    use crate::GuestMemory;
    use crate::GuestMemoryAccess;
    use crate::GuestMemoryBackingError;
    use crate::GuestMemoryError;
    use crate::GuestMemorySharing;
    use crate::NonLockable;
    use crate::PAGE_SIZE64;
    use crate::PageFaultAction;
    use crate::PageFaultError;
    use crate::ProvideShareableRegions;
    use crate::ShareableRegion;
    use crate::ShareableRegionError;

    use parking_lot::Mutex;
    use sparse_mmap::SparseMapping;
    use std::ptr::NonNull;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;
    use thiserror::Error;

    #[derive(Debug, PartialEq, Eq)]
    enum LockOperation {
        Lock(Vec<u64>),
        Unlock(Vec<u64>),
    }

    struct LockMapping {
        mapping: SparseMapping,
        lockable: bool,
        unlock_required: bool,
        reject_lock: bool,
        operations: Mutex<Vec<LockOperation>>,
    }

    impl LockMapping {
        fn new(size: usize, lockable: bool, unlock_required: bool) -> Self {
            let mapping = SparseMapping::new(size).unwrap();
            mapping.alloc(0, size).unwrap();
            Self {
                mapping,
                lockable,
                unlock_required,
                reject_lock: false,
                operations: Mutex::new(Vec::new()),
            }
        }

        fn take_operations(&self) -> Vec<LockOperation> {
            std::mem::take(&mut *self.operations.lock())
        }
    }

    // SAFETY: the mapping remains allocated for the full reported range.
    unsafe impl GuestMemoryAccess for LockMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        fn supports_kernel_lock(&self) -> bool {
            self.lockable
        }

        fn supports_user_lock(&self) -> bool {
            self.lockable
        }

        fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
            if self.reject_lock {
                return Err(GuestMemoryBackingError::other(0, super::NotLockable));
            }
            self.operations
                .lock()
                .push(LockOperation::Lock(gpns.to_vec()));
            Ok(self.unlock_required)
        }

        fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
            GuestMemoryAccess::lock_kernel_gpns(self, gpns)
        }

        fn unlock_gpns(&self, gpns: &[u64]) {
            self.operations
                .lock()
                .push(LockOperation::Unlock(gpns.to_vec()));
        }
    }

    fn lock_pages(
        memory: &GuestMemory,
        access: AccessType,
        kernel: bool,
        gpns: &[u64],
    ) -> Result<(), GuestMemoryError> {
        if kernel {
            memory.lock_kernel_gpns(access, gpns).map(drop)
        } else {
            memory.lock_user_gpns(access, gpns).map(drop)
        }
    }

    fn check_locks(memory: &GuestMemory, backing: &LockMapping, gpns: &[u64], expected: &[u64]) {
        for access in [AccessType::Read, AccessType::Write] {
            for kernel in [false, true] {
                lock_pages(memory, access, kernel, gpns).unwrap();
                let mut operations = vec![LockOperation::Lock(expected.to_vec())];
                if backing.unlock_required {
                    operations.push(LockOperation::Unlock(expected.to_vec()));
                }
                assert_eq!(backing.take_operations(), operations);
            }
        }
    }

    #[test]
    fn locked_page_io_follows_lock_order_across_boundaries() {
        let gm = GuestMemory::allocate(3 * PAGE_SIZE);
        let pages = gm.lock_user_gpns(AccessType::Write, &[2, 0, 2]).unwrap();
        pages.write_at(PAGE_SIZE - 2, &[1, 2, 3, 4]);
        assert_eq!(
            gm.read_plain::<[u8; 2]>((3 * PAGE_SIZE - 2) as u64)
                .unwrap(),
            [1, 2]
        );
        assert_eq!(gm.read_plain::<[u8; 2]>(0).unwrap(), [3, 4]);
        assert_eq!(gm.read_plain::<u8>(PAGE_SIZE as u64).unwrap(), 0);
        pages.store_u32(2 * PAGE_SIZE, 0x12345678);
        assert_eq!(pages.load_u32(0), 0x12345678);
        let mut data = [0; 6];
        pages.read_at(PAGE_SIZE - 3, &mut data);
        assert_eq!(data, [0, 1, 2, 3, 4, 0]);
    }

    #[test]
    fn arc_preserves_locking_support_and_hooks() {
        for lockable in [false, true] {
            let backing = Arc::new(LockMapping::new(PAGE_SIZE * 2, lockable, true));
            let memory = GuestMemory::new("arc-locking", backing.clone());
            assert_eq!(memory.supports_kernel_lock(), lockable);
            assert_eq!(memory.supports_user_lock(), lockable);
            if lockable {
                check_locks(&memory, &backing, &[1, 0], &[1, 0]);
            } else {
                for access in [AccessType::Read, AccessType::Write] {
                    for kernel in [false, true] {
                        assert!(lock_pages(&memory, access, kernel, &[0]).is_err());
                    }
                }
                assert!(backing.take_operations().is_empty());
            }
        }
    }

    #[test]
    fn subranges_preserve_locking_support() {
        for lockable in [false, true] {
            let backing = Arc::new(LockMapping::new(PAGE_SIZE * 4, lockable, true));
            let memory = GuestMemory::new("subrange-locking", backing.clone());
            let range = memory
                .subrange(PAGE_SIZE64, PAGE_SIZE64 * 2, false)
                .unwrap();
            let nested = range.subrange(PAGE_SIZE64, PAGE_SIZE64, false).unwrap();
            for view in [&range, &nested] {
                assert_eq!(view.supports_kernel_lock(), lockable);
                assert_eq!(view.supports_user_lock(), lockable);
                for access in [AccessType::Read, AccessType::Write] {
                    for kernel in [false, true] {
                        assert_eq!(lock_pages(view, access, kernel, &[0]).is_ok(), lockable);
                    }
                }
            }
            if !lockable {
                assert!(backing.take_operations().is_empty());
            }
        }
    }

    #[test]
    fn subranges_forward_lock_hooks_with_offsets() {
        for unlock_required in [false, true] {
            let backing = Arc::new(LockMapping::new(PAGE_SIZE * 5, true, unlock_required));
            let memory = GuestMemory::new("subrange-hooks", backing.clone());
            let range = memory
                .subrange(PAGE_SIZE64, PAGE_SIZE64 * 3, false)
                .unwrap();
            check_locks(&range, &backing, &[2, 0], &[3, 1]);
            let nested = range.subrange(PAGE_SIZE64, PAGE_SIZE64 * 2, false).unwrap();
            check_locks(&nested, &backing, &[1, 0], &[3, 2]);
        }
    }

    #[test]
    fn multi_region_subranges_preserve_parent_support_and_translate_gpns() {
        for first in [false, true] {
            for second in [false, true] {
                let backings = [
                    Arc::new(LockMapping::new(PAGE_SIZE, first, true)),
                    Arc::new(LockMapping::new(PAGE_SIZE, second, true)),
                ];
                let memory = GuestMemory::new_multi_region(
                    "multi-subrange",
                    PAGE_SIZE64 * 2,
                    backings.iter().cloned().map(Some).collect(),
                )
                .unwrap();
                let range = memory
                    .subrange(PAGE_SIZE64 * 2, PAGE_SIZE64, false)
                    .unwrap();
                assert_eq!(range.supports_kernel_lock(), first && second);
                assert_eq!(range.supports_user_lock(), first && second);
                if first && second {
                    check_locks(&range, &backings[1], &[0], &[0]);
                } else {
                    for access in [AccessType::Read, AccessType::Write] {
                        for kernel in [false, true] {
                            assert!(lock_pages(&range, access, kernel, &[0]).is_err());
                        }
                    }
                    assert!(backings[1].take_operations().is_empty());
                }
                assert!(backings[0].take_operations().is_empty());
            }
        }
    }

    #[test]
    fn unaligned_subranges_allow_copies_but_not_page_locks() {
        let backing = Arc::new(LockMapping::new(PAGE_SIZE * 4, true, true));
        let memory = GuestMemory::new("unaligned-subrange", backing.clone());
        let range = memory.subrange(1, PAGE_SIZE64 * 2, false).unwrap();
        let nested = range.subrange(PAGE_SIZE64 - 1, PAGE_SIZE64, false).unwrap();
        for view in [&range, &nested] {
            view.write_at(0, &[0x5a]).unwrap();
            let mut value = [0];
            view.read_at(0, &mut value).unwrap();
            assert_eq!(value, [0x5a]);
            assert!(!view.supports_kernel_lock());
            assert!(!view.supports_user_lock());
            for access in [AccessType::Read, AccessType::Write] {
                for kernel in [false, true] {
                    assert!(lock_pages(view, access, kernel, &[0]).is_err());
                }
            }
        }
        assert!(backing.take_operations().is_empty());
    }

    #[test]
    fn subrange_locks_reject_partial_pages_and_invalid_gpns() {
        let backing = Arc::new(LockMapping::new(PAGE_SIZE * 4, true, true));
        let memory = GuestMemory::new("subrange-bounds", backing.clone());
        let range = memory
            .subrange(PAGE_SIZE64, PAGE_SIZE64 + 1, false)
            .unwrap();
        for access in [AccessType::Read, AccessType::Write] {
            for kernel in [false, true] {
                for gpns in [&[1][..], &[2], &[0, u64::MAX]] {
                    assert!(lock_pages(&range, access, kernel, gpns).is_err());
                    assert!(backing.take_operations().is_empty());
                }
            }
        }
    }
    #[derive(Debug, PartialEq, Eq)]
    enum AccessEvent {
        Fault,
        Fallback,
    }

    #[derive(Clone, Copy)]
    enum ScopedFault {
        Retry,
        RetryDelayed,
        RetryOnePage,
        Fail,
        Fallback,
    }

    struct ScopedMapping {
        mapping: SparseMapping,
        events: Mutex<Vec<AccessEvent>>,
        fault: ScopedFault,
        fallback: Option<GuestMemory>,
        mapped: bool,
        preemptive_locks: AtomicUsize,
    }

    impl ScopedMapping {
        fn new(populated: bool, fault: ScopedFault) -> Self {
            let mapping = SparseMapping::new(4 * PAGE_SIZE).unwrap();
            if populated {
                mapping.alloc(0, mapping.len()).unwrap();
            }
            Self {
                mapping,
                events: Mutex::new(Vec::new()),
                fault,
                fallback: None,
                mapped: true,
                preemptive_locks: AtomicUsize::new(0),
            }
        }

        fn take_events(&self) -> Vec<AccessEvent> {
            std::mem::take(&mut *self.events.lock())
        }
    }

    // SAFETY: the SparseMapping reserves the full reported range.
    unsafe impl GuestMemoryAccess for ScopedMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            self.mapped
                .then(|| NonNull::new(self.mapping.as_ptr().cast()).unwrap())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        fn supports_kernel_lock(&self) -> bool {
            false
        }

        fn supports_user_lock(&self) -> bool {
            false
        }

        fn subrange(
            &self,
            _offset: u64,
            _len: u64,
            allow_preemptive_locking: bool,
        ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
            if allow_preemptive_locking {
                self.preemptive_locks.fetch_add(1, Ordering::Relaxed);
            }
            Ok(None)
        }

        fn page_fault(
            &self,
            address: u64,
            _len: usize,
            _write: bool,
            _bitmap: bool,
        ) -> PageFaultAction {
            self.events.lock().push(AccessEvent::Fault);
            match self.fault {
                ScopedFault::Retry => {
                    self.mapping.alloc(0, self.mapping.len()).unwrap();
                    PageFaultAction::Retry
                }
                ScopedFault::RetryDelayed => {
                    if self.events.lock().len() == 3 {
                        self.mapping.alloc(0, self.mapping.len()).unwrap();
                    }
                    PageFaultAction::Retry
                }
                ScopedFault::RetryOnePage => {
                    self.mapping
                        .alloc(address as usize & !(PAGE_SIZE - 1), PAGE_SIZE)
                        .unwrap();
                    PageFaultAction::Retry
                }
                ScopedFault::Fail => {
                    PageFaultAction::Fail(PageFaultError::other(crate::OutOfRange))
                }
                ScopedFault::Fallback => PageFaultAction::Fallback,
            }
        }

        unsafe fn read_fallback(
            &self,
            address: u64,
            dest: *mut u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            self.events.lock().push(AccessEvent::Fallback);
            // SAFETY: the caller guarantees `dest[..len]` is valid for writes.
            unsafe { self.fallback.as_ref().unwrap().read_ptr(address, dest, len) }
        }
    }

    struct AdapterBacking {
        memory: AlignedHeapMemory,
        fallback: Mutex<Vec<u8>>,
        mapped: bool,
        #[cfg(feature = "bitmap")]
        bitmap: std::sync::atomic::AtomicU8,
    }

    impl ProvideShareableRegions for () {
        async fn get_regions(&self) -> Result<Vec<ShareableRegion>, ShareableRegionError> {
            Ok(Vec::new())
        }
    }

    // SAFETY: the owned allocation and bitmap remain valid for this object's
    // lifetime. The fallback storage is separate from the exposed mapping.
    unsafe impl GuestMemoryAccess for AdapterBacking {
        fn mapping(&self) -> Option<NonNull<u8>> {
            self.mapped.then(|| self.memory.mapping().unwrap())
        }

        fn max_address(&self) -> u64 {
            self.memory.max_address()
        }

        #[cfg(feature = "bitmap")]
        fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
            let bitmap = NonNull::new(self.bitmap.as_ptr()).unwrap();
            Some(crate::BitmapInfo {
                read_bitmap: bitmap,
                write_bitmap: bitmap,
                bit_offset: 0,
            })
        }

        fn subrange(
            &self,
            _offset: u64,
            len: u64,
            _allow_preemptive_locking: bool,
        ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
            Ok(Some(GuestMemory::allocate(len as usize)))
        }

        fn page_fault(&self, _: u64, _: usize, _: bool, _: bool) -> PageFaultAction {
            PageFaultAction::Fallback
        }

        unsafe fn read_fallback(
            &self,
            addr: u64,
            dest: *mut u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let bytes = &self.fallback.lock()[addr as usize..][..len];
            // SAFETY: the caller guarantees `dest[..len]` is valid for writes,
            // and the private fallback storage cannot overlap it.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, len) };
            Ok(())
        }

        unsafe fn write_fallback(
            &self,
            addr: u64,
            src: *const u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let mut bytes = self.fallback.lock();
            let bytes = &mut bytes[addr as usize..][..len];
            // SAFETY: the caller guarantees `src[..len]` is valid for reads,
            // and the private fallback storage cannot overlap it.
            unsafe { std::ptr::copy_nonoverlapping(src, bytes.as_mut_ptr(), len) };
            Ok(())
        }

        fn fill_fallback(
            &self,
            addr: u64,
            val: u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            self.fallback.lock()[addr as usize..][..len].fill(val);
            Ok(())
        }

        fn compare_exchange_fallback(
            &self,
            addr: u64,
            current: &mut [u8],
            new: &[u8],
        ) -> Result<bool, GuestMemoryBackingError> {
            let mut bytes = self.fallback.lock();
            let bytes = &mut bytes[addr as usize..][..new.len()];
            if bytes == current {
                bytes.copy_from_slice(new);
                Ok(true)
            } else {
                current.copy_from_slice(bytes);
                Ok(false)
            }
        }

        fn sharing(&self) -> Option<GuestMemorySharing> {
            Some(GuestMemorySharing::new(()))
        }
    }

    fn check_non_lockable_copies(memory: &GuestMemory) {
        let range = memory.subrange(0, PAGE_SIZE64, true).unwrap();
        let nested = range.subrange(0, PAGE_SIZE64, true).unwrap();
        for memory in [memory, &range, &nested] {
            assert!(!memory.supports_kernel_lock());
            assert!(!memory.supports_user_lock());
            assert!(memory.full_mapping().is_none());
            for access in [AccessType::Read, AccessType::Write] {
                assert!(memory.lock_kernel_gpns(access, &[0]).is_err());
                assert!(memory.lock_user_gpns(access, &[0]).is_err());
            }
            memory.write_at(0, &[1, 2, 3, 4]).unwrap();
            assert_eq!(memory.read_plain::<[u8; 4]>(0).unwrap(), [1, 2, 3, 4]);
            memory.fill_at(0, 9, 4).unwrap();
            assert_eq!(
                memory.read_plain::<u32>(0).unwrap(),
                u32::from_ne_bytes([9; 4])
            );
            memory.write_plain(0, &7u32).unwrap();
            assert_eq!(memory.compare_exchange(0, 7u32, 8u32).unwrap(), Ok(8));
            assert_eq!(memory.compare_exchange(0, 7u32, 9u32).unwrap(), Err(8));
        }
        nested.write_plain(8, &0x37u8).unwrap();
        assert_eq!(memory.read_plain::<u8>(8).unwrap(), 0x37);
        assert!(range.read_plain::<u8>(PAGE_SIZE64).is_err());
        assert!(range.write_at(PAGE_SIZE64 - 1, &[1, 2]).is_err());
    }

    #[test]
    fn non_lockable_mapped_copies_and_subranges() {
        let memory = GuestMemory::new(
            "non-lockable",
            NonLockable(AlignedHeapMemory::new(PAGE_SIZE * 4)),
        );
        check_non_lockable_copies(&memory);
        assert!(memory.sharing().is_none());
    }

    #[test]
    fn non_lockable_adapter_preserves_faults_fallbacks_and_custom_view_restrictions() {
        for mapped in [false, true] {
            let backing = Arc::new(AdapterBacking {
                memory: AlignedHeapMemory::new(PAGE_SIZE * 4),
                fallback: Mutex::new(vec![0; PAGE_SIZE * 4]),
                mapped,
                #[cfg(feature = "bitmap")]
                bitmap: 0.into(),
            });
            let memory = GuestMemory::new("adapter", NonLockable(backing.clone()));
            check_non_lockable_copies(&memory);
            assert!(memory.sharing().is_some());
            #[cfg(feature = "bitmap")]
            if mapped {
                // Bitmap failures must use the backing's fault and fallback
                // handlers, not access its still-zero CPU mapping.
                assert_eq!(
                    &backing.memory.as_ref()[..4]
                        .iter()
                        .map(|b| b.load(Ordering::Relaxed))
                        .collect::<Vec<_>>(),
                    &[0; 4]
                );
                assert_eq!(&backing.fallback.lock()[..4], &8u32.to_ne_bytes());
            }
        }
        let backing = Arc::new(ScopedMapping::new(false, ScopedFault::Retry));
        let memory = GuestMemory::new("adapter-retry", NonLockable(backing.clone()));
        assert_eq!(memory.read_plain::<u8>(8).unwrap(), 0);
        assert_eq!(backing.take_events(), [AccessEvent::Fault]);
    }

    #[test]
    fn mapping_fault_retries_and_failures() {
        let retry = Arc::new(ScopedMapping::new(false, ScopedFault::Retry));
        GuestMemory::new("scoped", retry.clone())
            .read_plain::<u8>(8)
            .unwrap();
        assert_eq!(retry.take_events(), [AccessEvent::Fault]);
        let fail = Arc::new(ScopedMapping::new(false, ScopedFault::Fail));
        let gm = GuestMemory::new("scoped", fail.clone());
        let err = gm.read_plain_inner::<u8>(8).unwrap_err();
        assert_eq!(err.gpa, 8);
        assert!(err.err.downcast_ref::<crate::OutOfRange>().is_some());
        assert_eq!(fail.take_events(), [AccessEvent::Fault]);
    }

    #[test]
    fn mapping_fault_retries_same_offset_until_resolved() {
        let backing = Arc::new(ScopedMapping::new(false, ScopedFault::RetryDelayed));
        let gm = GuestMemory::new("delayed", backing.clone());
        assert_eq!(gm.read_plain::<u64>(0).unwrap(), 0);
        assert_eq!(backing.take_events().len(), 3);
    }

    #[test]
    fn sequential_first_touch_faults_resolve_multiple_pages() {
        let mut backing = ScopedMapping::new(false, ScopedFault::RetryOnePage);
        let pages = 11;
        backing.mapping = SparseMapping::new(pages * PAGE_SIZE).unwrap();
        let backing = Arc::new(backing);
        let gm = GuestMemory::new("first-touch", backing.clone());
        let mut bytes = vec![0xff; pages * PAGE_SIZE];
        gm.read_at(0, &mut bytes).unwrap();
        assert!(bytes.iter().all(|byte| *byte == 0));
        assert_eq!(backing.take_events().len(), pages);
    }

    #[test]
    fn mapping_fault_and_unmapped_fallback() {
        let inner = Arc::new(ScopedMapping::new(true, ScopedFault::Fail));
        let mut outer = ScopedMapping::new(false, ScopedFault::Fallback);
        outer.fallback = Some(GuestMemory::new("inner", inner.clone()));
        let outer = Arc::new(outer);
        GuestMemory::new("outer", outer.clone())
            .read_plain::<u8>(8)
            .unwrap();
        assert_eq!(
            outer.take_events(),
            [AccessEvent::Fault, AccessEvent::Fallback]
        );
        assert!(inner.take_events().is_empty());
        let mut adapter = ScopedMapping::new(false, ScopedFault::Fail);
        adapter.mapped = false;
        adapter.fallback = Some(GuestMemory::new("inner", inner.clone()));
        let adapter = Arc::new(adapter);
        GuestMemory::new("adapter", adapter.clone())
            .read_plain::<u8>(8)
            .unwrap();
        assert_eq!(adapter.take_events(), [AccessEvent::Fallback]);
        assert!(inner.take_events().is_empty());
    }

    #[test]
    fn failed_lock_probe_releases_registered_pages() {
        let backing = Arc::new(LockMapping::new(PAGE_SIZE * 2, true, true));
        backing.mapping.unmap(PAGE_SIZE, PAGE_SIZE).unwrap();
        let memory = GuestMemory::new("probe-rollback", backing.clone());
        for kernel in [false, true] {
            assert!(lock_pages(&memory, AccessType::Read, kernel, &[0, 1]).is_err());
            assert_eq!(
                backing.take_operations(),
                [
                    LockOperation::Lock(vec![0, 1]),
                    LockOperation::Unlock(vec![0, 1])
                ]
            );
        }
    }

    #[test]
    fn multi_region_lock_failure_releases_prior_regions() {
        let first = Arc::new(LockMapping::new(PAGE_SIZE, true, true));
        let mut second = LockMapping::new(PAGE_SIZE, true, true);
        second.reject_lock = true;
        let second = Arc::new(second);
        let memory = GuestMemory::new_multi_region(
            "lock-rollback",
            2 * PAGE_SIZE64,
            vec![Some(first.clone()), Some(second.clone())],
        )
        .unwrap();
        for kernel in [false, true] {
            assert!(lock_pages(&memory, AccessType::Read, kernel, &[0, 2]).is_err());
            assert_eq!(
                first.take_operations(),
                [LockOperation::Lock(vec![0]), LockOperation::Unlock(vec![0])]
            );
            assert!(second.take_operations().is_empty());
        }
    }

    /// An implementation of a GuestMemoryAccess trait that expects all of
    /// guest memory to be mapped at a given base, with mmap or the Windows
    /// equivalent. Pages that are not backed by RAM will return failure
    /// when attempting to access them.
    pub struct GuestMemoryMapping {
        mapping: SparseMapping,
        #[cfg(feature = "bitmap")]
        bitmap: Option<Vec<u8>>,
    }

    // SAFETY: the SparseMapping reserves the full reported range for the
    // object's lifetime, and the optional bitmap is owned heap storage that
    // covers every page and is never mutated.
    unsafe impl GuestMemoryAccess for GuestMemoryMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        #[cfg(feature = "bitmap")]
        fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
            self.bitmap.as_ref().map(|bm| crate::BitmapInfo {
                read_bitmap: NonNull::new(bm.as_ptr().cast_mut()).unwrap(),
                write_bitmap: NonNull::new(bm.as_ptr().cast_mut()).unwrap(),
                bit_offset: 0,
            })
        }
    }

    const PAGE_SIZE: usize = 4096;
    const SIZE_1MB: usize = 1048576;

    /// Create a test guest layout:
    /// 0           -> 1MB          RAM
    /// 1MB         -> 2MB          empty
    /// 2MB         -> 3MB          RAM
    /// 3MB         -> 3MB + 4K     empty
    /// 3MB + 4K    -> 4MB          RAM
    fn create_test_mapping() -> GuestMemoryMapping {
        let mapping = SparseMapping::new(SIZE_1MB * 4).unwrap();
        mapping.alloc(0, SIZE_1MB).unwrap();
        mapping.alloc(2 * SIZE_1MB, SIZE_1MB).unwrap();
        mapping
            .alloc(3 * SIZE_1MB + PAGE_SIZE, SIZE_1MB - PAGE_SIZE)
            .unwrap();

        GuestMemoryMapping {
            mapping,
            #[cfg(feature = "bitmap")]
            bitmap: None,
        }
    }

    #[test]
    fn test_basic_read_write() {
        let mapping = create_test_mapping();
        let gm = GuestMemory::new("test", mapping);

        // Test reading at 0.
        let addr = 0;
        let result = gm.read_plain::<u8>(addr);
        assert_eq!(result.unwrap(), 0);

        // Test read/write to first page
        let write_buffer = [1, 2, 3, 4, 5];
        let mut read_buffer = [0; 5];
        gm.write_at(0, &write_buffer).unwrap();
        gm.read_at(0, &mut read_buffer).unwrap();
        assert_eq!(write_buffer, read_buffer);
        assert_eq!(gm.read_plain::<u8>(0).unwrap(), 1);
        assert_eq!(gm.read_plain::<u8>(1).unwrap(), 2);
        assert_eq!(gm.read_plain::<u8>(2).unwrap(), 3);
        assert_eq!(gm.read_plain::<u8>(3).unwrap(), 4);
        assert_eq!(gm.read_plain::<u8>(4).unwrap(), 5);

        // Test read/write to page at 2MB
        let addr = 2 * SIZE_1MB as u64;
        let write_buffer: Vec<u8> = (0..PAGE_SIZE).map(|x| x as u8).collect();
        let mut read_buffer: Vec<u8> = (0..PAGE_SIZE).map(|_| 0).collect();
        gm.write_at(addr, write_buffer.as_slice()).unwrap();
        gm.read_at(addr, read_buffer.as_mut_slice()).unwrap();
        assert_eq!(write_buffer, read_buffer);

        // Test read/write to first 1MB
        let write_buffer: Vec<u8> = (0..SIZE_1MB).map(|x| x as u8).collect();
        let mut read_buffer: Vec<u8> = (0..SIZE_1MB).map(|_| 0).collect();
        gm.write_at(addr, write_buffer.as_slice()).unwrap();
        gm.read_at(addr, read_buffer.as_mut_slice()).unwrap();
        assert_eq!(write_buffer, read_buffer);

        // Test bad read at 1MB
        let addr = SIZE_1MB as u64;
        let result = gm.read_plain::<u8>(addr);
        assert!(result.is_err());
    }

    #[test]
    fn test_compare_exchange_u128() {
        const OLD: u128 = 0x0123456789abcdef_fedcba9876543210;
        const NEW: u128 = 0x1122334455667788_99aabbccddeeff00;
        let gm = GuestMemory::new("test", create_test_mapping());
        let addr = PAGE_SIZE64 - 16;
        gm.write_plain(addr - 16, &OLD).unwrap();
        gm.write_plain(addr, &OLD).unwrap();
        gm.write_plain(addr + 16, &OLD).unwrap();

        let result = gm.compare_exchange(addr, OLD, NEW);
        // xtask-fmt allow-target-arch cpu-intrinsic
        #[cfg(target_arch = "x86_64")]
        if !std::is_x86_feature_detected!("cmpxchg16b") {
            let error = result.unwrap_err();
            let source = std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<trycopy::MemoryError>()
                .unwrap();
            assert_eq!(
                source.kind(),
                trycopy::MemoryErrorKind::UnsupportedAtomicAccess
            );
            assert_eq!(gm.read_plain::<u128>(addr).unwrap(), OLD);
            return;
        }
        assert_eq!(result.unwrap(), Ok(NEW));
        for current in [NEW ^ 1, NEW ^ (1 << 64)] {
            assert_eq!(gm.compare_exchange(addr, current, OLD).unwrap(), Err(NEW));
            assert_eq!(gm.read_plain::<u128>(addr).unwrap(), NEW);
        }
        assert_eq!(gm.read_plain::<u128>(addr - 16).unwrap(), OLD);
        assert_eq!(gm.read_plain::<u128>(addr + 16).unwrap(), OLD);
        gm.compare_exchange(SIZE_1MB as u64, OLD, NEW).unwrap_err();
        gm.compare_exchange(4 * SIZE_1MB as u64, OLD, NEW)
            .unwrap_err();
    }

    #[test]
    fn test_compare_exchange_u128_concurrent() {
        // test_compare_exchange_u128 covers the unsupported result.
        // xtask-fmt allow-target-arch cpu-intrinsic
        #[cfg(target_arch = "x86_64")]
        if !std::is_x86_feature_detected!("cmpxchg16b") {
            return;
        }
        let gm = GuestMemory::allocate(PAGE_SIZE);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let gm = &gm;
                scope.spawn(move || {
                    let mut current = 0u128;
                    for _ in 0..1000 {
                        loop {
                            let new = current + (1 << 64) + 1;
                            match gm.compare_exchange(0, current, new).unwrap() {
                                Ok(_) => {
                                    current = new;
                                    break;
                                }
                                Err(actual) => {
                                    assert_eq!(actual as u64, (actual >> 64) as u64);
                                    current = actual;
                                }
                            }
                        }
                    }
                });
            }
        });
        assert_eq!(gm.read_plain::<u128>(0).unwrap(), (4000 << 64) | 4000);
    }

    #[test]
    fn test_multi() {
        let len = SIZE_1MB * 4;
        let mapping = SparseMapping::new(len).unwrap();
        mapping.alloc(0, len).unwrap();
        let mapping = Arc::new(GuestMemoryMapping {
            mapping,
            #[cfg(feature = "bitmap")]
            bitmap: None,
        });
        let region_len = 1 << 30;
        let gm = GuestMemory::new_multi_region(
            "test",
            region_len,
            vec![Some(mapping.clone()), None, Some(mapping.clone())],
        )
        .unwrap();

        let mut b = [0];
        let len = len as u64;
        gm.read_at(0, &mut b).unwrap();
        gm.read_at(len, &mut b).unwrap_err();
        gm.read_at(region_len, &mut b).unwrap_err();
        gm.read_at(2 * region_len, &mut b).unwrap();
        gm.read_at(2 * region_len + len, &mut b).unwrap_err();
        gm.read_at(3 * region_len, &mut b).unwrap_err();
    }

    #[cfg(feature = "bitmap")]
    #[test]
    fn test_bitmap() {
        let len = PAGE_SIZE * 4;
        let mapping = SparseMapping::new(len).unwrap();
        mapping.alloc(0, len).unwrap();
        let bitmap = vec![0b0101];
        let mapping = Arc::new(GuestMemoryMapping {
            mapping,
            bitmap: Some(bitmap),
        });
        let gm = GuestMemory::new("test", mapping);

        gm.read_plain::<[u8; 1]>(0).unwrap();
        gm.read_plain::<[u8; 1]>(PAGE_SIZE64 - 1).unwrap();
        gm.read_plain::<[u8; 2]>(PAGE_SIZE64 - 1).unwrap_err();
        gm.read_plain::<[u8; 1]>(PAGE_SIZE64).unwrap_err();
        gm.read_plain::<[u8; 1]>(PAGE_SIZE64 * 2).unwrap();
        gm.read_plain::<[u8; PAGE_SIZE * 2]>(0).unwrap_err();
    }

    struct FaultingMapping {
        mapping: SparseMapping,
    }

    #[derive(Debug, Error)]
    #[error("fault")]
    struct Fault;

    // SAFETY: the SparseMapping reserves the full reported range for the
    // object's lifetime; pages are only committed by `page_fault`.
    unsafe impl GuestMemoryAccess for FaultingMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        fn page_fault(
            &self,
            address: u64,
            _len: usize,
            write: bool,
            bitmap_failure: bool,
        ) -> PageFaultAction {
            assert!(!bitmap_failure);
            let qlen = self.mapping.len() as u64 / 4;
            if address < qlen || address >= 3 * qlen {
                return PageFaultAction::Fail(PageFaultError::other(Fault));
            }
            let page_address = (address as usize) & !(PAGE_SIZE - 1);
            if address >= 2 * qlen {
                if write {
                    return PageFaultAction::Fail(PageFaultError::other(Fault));
                }
                self.mapping.map_zero(page_address, PAGE_SIZE).unwrap();
            } else {
                self.mapping.alloc(page_address, PAGE_SIZE).unwrap();
            }
            PageFaultAction::Retry
        }
    }

    impl FaultingMapping {
        fn new(len: usize) -> Self {
            let mapping = SparseMapping::new(len).unwrap();
            FaultingMapping { mapping }
        }
    }

    #[test]
    fn test_fault() {
        let len = PAGE_SIZE * 4;
        let mapping = FaultingMapping::new(len);
        let gm = GuestMemory::new("test", mapping);

        gm.write_plain::<u8>(0, &0).unwrap_err();
        gm.read_plain::<u8>(PAGE_SIZE64 - 1).unwrap_err();
        gm.read_plain::<u8>(PAGE_SIZE64).unwrap();
        gm.write_plain::<u8>(PAGE_SIZE64, &0).unwrap();
        gm.write_plain::<u16>(PAGE_SIZE64 * 3 - 1, &0).unwrap_err();
        gm.read_plain::<u16>(PAGE_SIZE64 * 3 - 1).unwrap_err();
        gm.read_plain::<u8>(PAGE_SIZE64 * 3 - 1).unwrap();
        gm.write_plain::<u8>(PAGE_SIZE64 * 3 - 1, &0).unwrap_err();
    }

    #[test]
    fn test_compare_exchange_alignment() {
        trycopy::initialize_try_copy();
        let mapping = FaultingMapping::new(PAGE_SIZE * 4);
        mapping.mapping.alloc(0, PAGE_SIZE).unwrap();
        let gm = GuestMemory::new("atomic-alignment", mapping);
        const NEW: u64 = 0x123456789abcdef0;
        for (offset, gpa) in [(0, 1), (1, 0), (1, 7), (0, 8)] {
            let view = gm.subrange(offset, 16, false).unwrap();
            let mut expected = [0xa5; 32];
            gm.write_at(0, &expected).unwrap();

            let result = view.compare_exchange(gpa, u64::from_ne_bytes([0xa5; 8]), NEW);
            // Test expectations depend on host support for unaligned atomic accesses.
            // xtask-fmt allow-target-arch cpu-intrinsic
            if !cfg!(target_arch = "x86_64") && !(offset + gpa).is_multiple_of(8) {
                let error = result.unwrap_err();
                let source = std::error::Error::source(&error)
                    .unwrap()
                    .downcast_ref::<trycopy::MemoryError>()
                    .unwrap();
                assert_eq!(
                    source.kind(),
                    trycopy::MemoryErrorKind::UnalignedAtomicAccess
                );
            } else {
                assert_eq!(result.unwrap(), Ok(NEW));
                let start = (offset + gpa) as usize;
                expected[start..start + 8].copy_from_slice(&NEW.to_ne_bytes());
            }

            let mut actual = [0; 32];
            gm.read_at(0, &mut actual).unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[cfg(feature = "bitmap")]
    #[test]
    fn test_zero_length_access_at_offset_zero() {
        // Regression test for a fuzzing-reported subtract-with-overflow panic
        // in `check_access`: a zero-length access at offset 0 underflowed while
        // computing the index of the last accessed page (`offset + len - 1`).
        // A zero-length access touches no pages and so must succeed without
        // consulting the bitmap, even when the page is marked inaccessible.
        let len = PAGE_SIZE * 4;
        let mapping = SparseMapping::new(len).unwrap();
        mapping.alloc(0, len).unwrap();
        let bitmap = vec![0b0000]; // every page marked inaccessible
        let mapping = Arc::new(GuestMemoryMapping {
            mapping,
            bitmap: Some(bitmap),
        });
        let gm = GuestMemory::new("test", mapping);

        // Zero-sized plain accesses reach `check_access` with offset 0 and
        // len 0; these previously panicked with "attempt to subtract with
        // overflow".
        gm.read_plain::<()>(0).unwrap();
        gm.write_plain::<()>(0, &()).unwrap();
    }

    #[test]
    fn test_allocated() {
        let mut gm = GuestMemory::allocate(0x10000);
        let pattern = [0x42; 0x10000];
        gm.write_at(0, &pattern).unwrap();
        assert_eq!(gm.inner_buf_mut().unwrap(), &pattern);
        gm.inner_buf().unwrap();
        let gm2 = gm.clone();
        assert!(gm.inner_buf_mut().is_none());
        gm.inner_buf().unwrap();
        let mut gm = gm.into_inner_buf().unwrap_err();
        drop(gm2);
        assert_eq!(gm.inner_buf_mut().unwrap(), &pattern);
        gm.into_inner_buf().unwrap();

        // Heap memory that was not created via `allocate` is not exposed.
        let mut gm = GuestMemory::new("heap", AlignedHeapMemory::new(PAGE_SIZE));
        assert!(gm.inner_buf().is_none());
        assert!(gm.inner_buf_mut().is_none());
        gm.into_inner_buf().unwrap_err();
    }

    /// A backing that only supports fallback access, so that the raw pointer
    /// fallback paths can be checked under miri.
    struct FallbackOnly(Mutex<Vec<u8>>);

    // SAFETY: there is no mapping, bitmap, or cache. The fallbacks only access
    // the owned buffer and initialize all of `dest` on success.
    unsafe impl GuestMemoryAccess for FallbackOnly {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }

        fn max_address(&self) -> u64 {
            self.0.lock().len() as u64
        }

        unsafe fn read_fallback(
            &self,
            addr: u64,
            dest: *mut u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let data = self.0.lock();
            let src = &data[addr as usize..][..len];
            // SAFETY: the caller guarantees `dest[..len]` is valid for writes,
            // and the private buffer cannot overlap it.
            unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dest, len) };
            Ok(())
        }

        unsafe fn write_fallback(
            &self,
            addr: u64,
            src: *const u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let mut data = self.0.lock();
            let dest = &mut data[addr as usize..][..len];
            // SAFETY: the caller guarantees `src[..len]` is valid for reads,
            // and the private buffer cannot overlap it.
            unsafe { std::ptr::copy_nonoverlapping(src, dest.as_mut_ptr(), len) };
            Ok(())
        }

        fn fill_fallback(
            &self,
            addr: u64,
            val: u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            self.0.lock()[addr as usize..][..len].fill(val);
            Ok(())
        }

        fn compare_exchange_fallback(
            &self,
            addr: u64,
            current: &mut [u8],
            new: &[u8],
        ) -> Result<bool, GuestMemoryBackingError> {
            let mut data = self.0.lock();
            let bytes = &mut data[addr as usize..][..new.len()];
            if bytes == current {
                bytes.copy_from_slice(new);
                Ok(true)
            } else {
                current.copy_from_slice(bytes);
                Ok(false)
            }
        }
    }

    /// Exercises the typed, atomic, and ranged accessors through the fallback
    /// paths, including subrange translation and bounds checks.
    #[test]
    fn fallback_only_backing_round_trips() {
        use std::sync::atomic::AtomicU8;

        let gm = GuestMemory::new("fallback", FallbackOnly(Mutex::new(vec![0; 2 * PAGE_SIZE])));
        gm.write_at(PAGE_SIZE64 - 2, &[1, 2, 3, 4]).unwrap();
        let mut buf = [0; 4];
        gm.read_at(PAGE_SIZE64 - 2, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
        // An odd-sized plain read is read directly into the returned value.
        assert_eq!(
            gm.read_plain::<[u8; 3]>(PAGE_SIZE64 - 1).unwrap(),
            [2, 3, 4]
        );

        gm.write_plain(8, &0x1122_3344_5566_7788u64).unwrap();
        assert_eq!(gm.read_plain::<u64>(8).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(
            gm.compare_exchange(8, 0x1122_3344_5566_7788u64, 5).unwrap(),
            Ok(5)
        );
        assert_eq!(gm.compare_exchange(8, 0u64, 6).unwrap(), Err(5));

        let src = (10..14).map(AtomicU8::new).collect::<Vec<_>>();
        gm.write_from_atomic(16, &src).unwrap();
        let dest = (0..4).map(|_| AtomicU8::new(0)).collect::<Vec<_>>();
        gm.read_to_atomic(16, &dest).unwrap();
        assert_eq!(
            dest.iter()
                .map(|b| b.load(Ordering::Relaxed))
                .collect::<Vec<_>>(),
            [10, 11, 12, 13]
        );

        gm.fill_at(32, 0xaa, 3).unwrap();
        assert_eq!(gm.read_plain::<[u8; 4]>(32).unwrap(), [0xaa, 0xaa, 0xaa, 0]);

        // A range spanning two pages, mapped in reverse order.
        let gpns = [1, 0];
        let range = crate::ranges::PagedRange::new(PAGE_SIZE - 1, 2, &gpns).unwrap();
        gm.write_range_from_atomic(&range, &src[..2]).unwrap();
        gm.read_range_to_atomic(&range, &dest[..2]).unwrap();
        assert_eq!(dest[0].load(Ordering::Relaxed), 10);
        assert_eq!(dest[1].load(Ordering::Relaxed), 11);
        assert_eq!(gm.read_plain::<u8>(2 * PAGE_SIZE64 - 1).unwrap(), 10);
        assert_eq!(gm.read_plain::<u8>(0).unwrap(), 11);

        // Subranges translate addresses before forwarding to the fallbacks.
        let sub = gm.subrange(PAGE_SIZE64, PAGE_SIZE64, false).unwrap();
        assert_eq!(
            sub.read_plain::<u16>(0).unwrap(),
            u16::from_ne_bytes([3, 4])
        );
        sub.write_at(4, &[9]).unwrap();
        assert_eq!(gm.read_plain::<u8>(PAGE_SIZE64 + 4).unwrap(), 9);

        // Out-of-range accesses fail without reaching the backing.
        assert!(gm.read_plain::<u32>(2 * PAGE_SIZE64 - 2).is_err());
        assert!(sub.write_at(PAGE_SIZE64 - 1, &[0, 0]).is_err());
        assert!(gm.read_at(u64::MAX, &mut buf).is_err());

        // Locking requires a mapping.
        assert!(gm.lock_kernel_gpns(AccessType::Read, &[0]).is_err());
    }

    /// A read lock only requires read access in the bitmap, even when the
    /// page is not writable.
    #[cfg(feature = "bitmap")]
    #[test]
    fn read_lock_of_write_protected_page() {
        struct SplitBitmapMapping {
            mapping: SparseMapping,
            bitmaps: Box<[std::sync::atomic::AtomicU8; 2]>,
        }

        // SAFETY: the SparseMapping reserves the full reported range, and the
        // bitmaps are separately boxed atomics covering its single page.
        unsafe impl GuestMemoryAccess for SplitBitmapMapping {
            fn mapping(&self) -> Option<NonNull<u8>> {
                NonNull::new(self.mapping.as_ptr().cast())
            }

            fn max_address(&self) -> u64 {
                self.mapping.len() as u64
            }

            fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
                let [read, write] = &*self.bitmaps;
                Some(crate::BitmapInfo {
                    read_bitmap: NonNull::new(read.as_ptr()).unwrap(),
                    write_bitmap: NonNull::new(write.as_ptr()).unwrap(),
                    bit_offset: 0,
                })
            }
        }

        struct CountingRange(usize);

        // SAFETY: the supplied references are not retained.
        unsafe impl<'a> crate::LockedRange<'a> for CountingRange {
            fn push_sub_range(&mut self, sub_range: &'a [std::sync::atomic::AtomicU8]) {
                self.0 += sub_range.len();
            }
        }

        let mapping = SparseMapping::new(PAGE_SIZE).unwrap();
        mapping.alloc(0, PAGE_SIZE).unwrap();
        let gm = GuestMemory::new(
            "split-bitmap",
            SplitBitmapMapping {
                mapping,
                bitmaps: Box::new([1.into(), 0.into()]),
            },
        );
        let gpns = [0];
        let range = crate::ranges::PagedRange::new(0, PAGE_SIZE, &gpns).unwrap();
        let locked = gm
            .lock_range(AccessType::Read, range, CountingRange(0))
            .unwrap();
        assert_eq!(locked.get().0, PAGE_SIZE);
        drop(locked);
        assert!(
            gm.lock_range(AccessType::Write, range, CountingRange(0))
                .is_err()
        );
    }

    #[cfg(feature = "bitmap")]
    struct RecordingBitmapMapping {
        mapping: SparseMapping,
        bitmap: std::sync::atomic::AtomicU8,
        faults: Mutex<Vec<(u64, usize, bool, bool)>>,
    }

    // SAFETY: the mapping and bitmap remain valid for the lifetime of this backing.
    #[cfg(feature = "bitmap")]
    unsafe impl GuestMemoryAccess for RecordingBitmapMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
            let bitmap = NonNull::from(&self.bitmap).cast();
            Some(crate::BitmapInfo {
                read_bitmap: bitmap,
                write_bitmap: bitmap,
                bit_offset: 0,
            })
        }

        fn page_fault(
            &self,
            address: u64,
            len: usize,
            write: bool,
            bitmap_failure: bool,
        ) -> PageFaultAction {
            self.faults
                .lock()
                .push((address, len, write, bitmap_failure));
            PageFaultAction::Fail(PageFaultError::other(crate::BitmapFailure))
        }
    }

    #[cfg(feature = "bitmap")]
    #[test]
    fn unaligned_subrange_reports_first_bitmap_denied_byte() {
        let mapping = SparseMapping::new(2 * crate::PAGE_SIZE).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        let backing = Arc::new(RecordingBitmapMapping {
            mapping,
            bitmap: std::sync::atomic::AtomicU8::new(0b01),
            faults: Mutex::new(Vec::new()),
        });
        let memory = GuestMemory::new("bitmap-fault-offset", backing.clone());
        let view = memory.subrange(PAGE_SIZE64 - 2, 4, false).unwrap();

        view.write_plain(0, &0x1234u16).unwrap();
        backing.faults.lock().clear();
        assert!(view.read_plain::<u16>(1).is_err());
        assert_eq!(*backing.faults.lock(), vec![(PAGE_SIZE64, 1, false, true)]);

        backing.faults.lock().clear();
        assert!(view.write_plain(1, &0x5678u16).is_err());
        assert_eq!(*backing.faults.lock(), vec![(PAGE_SIZE64, 1, true, true)]);
    }

    /// An unaligned `subrange` over a bitmap-protected `GuestMemory` must
    /// enforce the bitmap bit of the actual underlying page, not the
    /// shifted subrange-relative page index.
    #[cfg(feature = "bitmap")]
    #[test]
    fn unaligned_subrange_enforces_bitmap_across_page_boundary() {
        struct TwoPageBitmapMapping {
            storage: AlignedHeapMemory,
            bitmaps: Box<[std::sync::atomic::AtomicU8; 2]>,
        }

        // SAFETY: `storage` delegates to `AlignedHeapMemory` which provides valid
        // interior-mutable backing storage for the lifetime of `self`, and
        // `bitmaps` covers both pages (2 bits in 1 byte).
        unsafe impl GuestMemoryAccess for TwoPageBitmapMapping {
            fn mapping(&self) -> Option<NonNull<u8>> {
                self.storage.mapping()
            }

            fn max_address(&self) -> u64 {
                self.storage.max_address()
            }

            fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
                let [read, write] = &*self.bitmaps;
                Some(crate::BitmapInfo {
                    read_bitmap: NonNull::new(read.as_ptr()).unwrap(),
                    write_bitmap: NonNull::new(write.as_ptr()).unwrap(),
                    bit_offset: 0,
                })
            }
        }

        let mut storage = AlignedHeapMemory::new(2 * PAGE_SIZE);
        // Mark page 0 with 0xAA and protected page 1 with sentinel 0x55.
        let bytes: &mut [u8] = storage.as_mut();
        bytes[..PAGE_SIZE].fill(0xAA);
        bytes[PAGE_SIZE..].fill(0x55);

        // Bitmap bit 0 = 1 (page 0 R/W allowed), bit 1 = 0 (page 1 disallowed).
        let gm = GuestMemory::new(
            "two-page-bitmap",
            TwoPageBitmapMapping {
                storage,
                bitmaps: Box::new([0b01.into(), 0b01.into()]),
            },
        );

        // Sanity check: direct access to page 1 is denied.
        assert!(gm.read_plain::<u64>(PAGE_SIZE64 + 0x100).is_err());

        // Create an unaligned subrange starting at 0x800 of length 0x1000
        // (covering base GPAs 0x800..0x1800, spanning page 0 and page 1).
        let sub = gm.subrange(0x800, PAGE_SIZE64, false).unwrap();

        // Subrange offset 0x000 maps to base GPA 0x800 (page 0 -> allowed).
        assert_eq!(sub.read_plain::<u8>(0x000).unwrap(), 0xAA);

        // Subrange offset 0x900 maps to base GPA 0x1100 (page 1 -> MUST BE DENIED!).
        assert!(
            sub.read_plain::<u64>(0x900).is_err(),
            "unaligned subrange bypassed bitmap protection on page 1!"
        );
        assert!(
            sub.write_plain(0x900, &0xdead_beefu32).is_err(),
            "unaligned subrange bypassed write bitmap protection on page 1!"
        );

        // Access spanning across the base page boundary (subrange 0x7fc..0x804 =
        // base 0xffc..0x1004) must also be denied.
        assert!(
            sub.read_plain::<u64>(0x7fc).is_err(),
            "cross-page access via unaligned subrange bypassed bitmap protection!"
        );

        // Nested unaligned subrange must also preserve the cumulative page offset.
        let nested = sub.subrange(0x100, 0x900, false).unwrap();
        assert_eq!(nested.read_plain::<u8>(0x000).unwrap(), 0xAA);
        assert!(
            nested.read_plain::<u8>(0x700).is_err(),
            "nested unaligned subrange bypassed bitmap protection on page 1!"
        );
    }

    /// Exhaustive unaligned subrange bitmap stress test across offsets
    /// `0, 1, 4095, 4096, 4097, 8191`, asymmetric read/write bitmaps,
    /// multi-level nested subranges crossing page boundaries, `probe_gpns`,
    /// `CachedRange`, zero-length access, and `u64::MAX` overflow.
    #[cfg(feature = "bitmap")]
    #[test]
    fn unaligned_subrange_bitmap_exhaustive_edge_vectors() {
        struct FourPageBitmapMapping {
            storage: AlignedHeapMemory,
            // read_bitmap, write_bitmap
            bitmaps: Box<[std::sync::atomic::AtomicU8; 2]>,
        }

        // SAFETY: `storage` delegates to `AlignedHeapMemory` (4 pages alive for
        // `self`), and `bitmaps` has 8 bits >= 4 pages.
        unsafe impl GuestMemoryAccess for FourPageBitmapMapping {
            fn mapping(&self) -> Option<NonNull<u8>> {
                self.storage.mapping()
            }
            fn max_address(&self) -> u64 {
                self.storage.max_address()
            }
            fn access_bitmap(&self) -> Option<crate::BitmapInfo> {
                let [read, write] = &*self.bitmaps;
                Some(crate::BitmapInfo {
                    read_bitmap: NonNull::new(read.as_ptr()).unwrap(),
                    write_bitmap: NonNull::new(write.as_ptr()).unwrap(),
                    bit_offset: 0,
                })
            }
        }

        let mut storage = AlignedHeapMemory::new(4 * PAGE_SIZE);
        let bytes: &mut [u8] = storage.as_mut();
        for p in 0..4 {
            bytes[p * PAGE_SIZE..(p + 1) * PAGE_SIZE].fill(0x10 * (p as u8 + 1));
        }
        // Page 0: RW (bit 0 = R+W)
        // Page 1: None (bit 1 = 0)
        // Page 2: Read-Only (bit 2 = R only)
        // Page 3: Write-Only (bit 3 = W only)
        let gm = GuestMemory::new(
            "four-page-bitmap",
            FourPageBitmapMapping {
                storage,
                bitmaps: Box::new([0b0101.into(), 0b1001.into()]),
            },
        );

        let total = 4 * PAGE_SIZE64;
        for base_off in [0u64, 1, 4095, 4096, 4097, 8191] {
            let sub = gm.subrange(base_off, total - base_off, false).unwrap();
            // Zero-length read/write at offset 0 succeeds without faulting.
            sub.read_at(0, &mut []).unwrap();
            sub.write_at(0, &[]).unwrap();

            // Check every underlying page boundary inside this subrange.
            for target_base_gpa in [0u64, 1, 4095, 4096, 4097, 8191, 8192, 12287, 12288, 16383] {
                if target_base_gpa < base_off {
                    continue;
                }
                let rel = target_base_gpa - base_off;
                let page = target_base_gpa / PAGE_SIZE64;
                let expect_r = matches!(page, 0 | 2);
                let expect_w = matches!(page, 0 | 3);

                let r = sub.read_plain::<u8>(rel);
                assert_eq!(
                    r.is_ok(),
                    expect_r,
                    "read mismatch at base_off={base_off}, rel={rel}, page={page}"
                );
                if expect_r {
                    assert_eq!(r.unwrap(), 0x10 * (page as u8 + 1));
                }

                let w = sub.write_plain(rel, &0x77u8);
                assert_eq!(
                    w.is_ok(),
                    expect_w,
                    "write mismatch at base_off={base_off}, rel={rel}, page={page}"
                );
                if expect_w {
                    // Restore marker byte for subsequent iterations.
                    sub.write_plain(rel, &(0x10 * (page as u8 + 1))).unwrap();
                }

                assert_eq!(sub.probe_gpa_readable(rel).is_ok(), expect_r);
                assert_eq!(sub.probe_gpa_writable(rel).is_ok(), expect_w);
            }
        }

        // Cross-page straddle across page 0 -> page 1 (base 4095..4097) via unaligned subrange.
        let s1 = gm.subrange(1, 3 * PAGE_SIZE64, false).unwrap();
        assert!(s1.read_plain::<u16>(4094).is_err());
        assert!(s1.write_plain(4094, &0u16).is_err());

        // Subrange-of-subrange crossing page 0 -> page 1 -> page 2:
        // s1 starts at 1 (len 12288), s2 at 1 + 4095 = 4096 (page 1, len 8193),
        // s3 at 4096 + 4095 = 8191 (page 1 -> next byte page 2, len 4096).
        let s2 = s1.subrange(4095, 3 * PAGE_SIZE64 - 4095, false).unwrap();
        assert!(s2.read_plain::<u8>(0).is_err()); // base 4096 = page 1 (denied)
        assert_eq!(s2.read_plain::<u8>(4096).unwrap(), 0x30); // base 8192 = page 2 (RO)
        assert!(s2.write_plain(4096, &0u8).is_err()); // page 2 is RO

        let s3 = s2.subrange(4095, PAGE_SIZE64, false).unwrap(); // base 8191..12287
        assert!(s3.read_plain::<u8>(0).is_err()); // base 8191 = page 1 (denied)
        assert_eq!(s3.read_plain::<u8>(1).unwrap(), 0x30); // base 8192 = page 2 (RO)
        assert!(s3.read_plain::<u16>(0).is_err()); // straddles page 1 -> page 2
        assert!(s3.write_plain(1, &0u8).is_err()); // page 2 RO

        // probe_gpns on unaligned subrange (s1 starts at base 1):
        // gpn 0 -> base 1 (page 0, allowed); gpn 1 -> base 4097 (page 1, denied).
        assert!(s1.probe_gpns(&[0]).is_ok());
        assert!(s1.probe_gpns(&[1]).is_err());

        // CachedRange on unaligned subrange respects bitmap.
        let mut cached = s1.cache_range(4095, 4); // base 4096..4100 = page 1 (denied)
        crate::cached::with_access(|scope| {
            assert!(cached.access(scope).read_plain::<u32>(0).is_err());
        });

        // u64::MAX offset/length overflow rejected cleanly.
        assert!(gm.subrange(u64::MAX, 1, false).is_err());
        assert!(gm.subrange(1, u64::MAX, false).is_err());
        assert!(s1.subrange(u64::MAX, 1, false).is_err());
        assert!(s1.subrange(1, u64::MAX, false).is_err());
    }

    /// A backing whose locking support can be toggled, used to exercise
    /// [`GuestMemory::supports_kernel_lock`] aggregation. Backed by a real mapping
    /// so it can participate in single- and multi-region construction.
    struct ToggleLockMapping {
        mapping: SparseMapping,
        lockable: bool,
        locks: AtomicUsize,
        unlocks: AtomicUsize,
        exposures: AtomicUsize,
    }

    impl ToggleLockMapping {
        fn new(size: usize, lockable: bool) -> Self {
            let mapping = SparseMapping::new(size).unwrap();
            mapping.alloc(0, size).unwrap();
            Self {
                mapping,
                lockable,
                locks: AtomicUsize::new(0),
                unlocks: AtomicUsize::new(0),
                exposures: AtomicUsize::new(0),
            }
        }
    }

    // SAFETY: the mapping is valid for the full range reported by `max_address`.
    unsafe impl GuestMemoryAccess for ToggleLockMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }

        fn supports_kernel_lock(&self) -> bool {
            self.lockable
        }

        fn supports_user_lock(&self) -> bool {
            self.lockable
        }

        fn lock_kernel_gpns(&self, _gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
            self.locks.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        }

        fn unlock_gpns(&self, _gpns: &[u64]) {
            self.unlocks.fetch_add(1, Ordering::Relaxed);
        }

        fn expose_va(&self, _address: u64, _len: u64) -> Result<(), GuestMemoryBackingError> {
            self.exposures.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn usermode_locks_do_not_prepare_kernel_io() {
        let backing = Arc::new(ToggleLockMapping::new(PAGE_SIZE, true));
        let gm = GuestMemory::new("lock-access", backing.clone());
        let pages = gm.lock_user_gpns(AccessType::Write, &[0]).unwrap();
        assert_eq!(backing.exposures.load(Ordering::Relaxed), 0);
        assert_eq!(backing.locks.load(Ordering::Relaxed), 1);
        drop(pages);
        assert_eq!(backing.unlocks.load(Ordering::Relaxed), 1);

        let pages = gm.lock_kernel_gpns(AccessType::Write, &[0]).unwrap();
        assert_eq!(backing.exposures.load(Ordering::Relaxed), 1);
        assert_eq!(backing.locks.load(Ordering::Relaxed), 2);
        drop(pages);
        assert_eq!(backing.unlocks.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_arc_lock_forwarding() {
        let backing = Arc::new(ToggleLockMapping::new(PAGE_SIZE, true));
        let gm = GuestMemory::new("arc-lock", backing.clone());
        let pages = gm.lock_kernel_gpns(AccessType::Read, &[0]).unwrap();
        assert_eq!(backing.locks.load(Ordering::Relaxed), 1);
        assert_eq!(backing.exposures.load(Ordering::Relaxed), 1);
        drop(pages);
        assert_eq!(backing.unlocks.load(Ordering::Relaxed), 1);
        let backing = Arc::new(ToggleLockMapping::new(PAGE_SIZE, false));
        let gm = GuestMemory::new("arc-no-lock", backing.clone());
        assert!(!gm.supports_kernel_lock());
        assert!(gm.lock_kernel_gpns(AccessType::Read, &[0]).is_err());
        assert_eq!(backing.locks.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_supports_kernel_lock() {
        // A mapping-backed backing supports locking by default.
        let gm = GuestMemory::allocate(0x10000);
        assert!(gm.supports_kernel_lock());

        // A backing that reports no locking support (e.g. on-demand
        // translation behind an emulated IOMMU) does not support locking, and
        // `supports_kernel_lock` is authoritative: locking fails without touching
        // the backing's `lock_kernel_gpns`.
        let gm = GuestMemory::new("nolock", ToggleLockMapping::new(SIZE_1MB, false));
        assert!(!gm.supports_kernel_lock());
        assert!(gm.lock_user_gpns(AccessType::Write, &[0]).is_err());

        // Multi-region: locking is supported only when every present backing
        // supports it.
        let gm = GuestMemory::new_multi_region(
            "multi-lockable",
            SIZE_1MB as u64,
            vec![
                Some(ToggleLockMapping::new(SIZE_1MB / 2, true)),
                Some(ToggleLockMapping::new(SIZE_1MB / 2, true)),
            ],
        )
        .unwrap();
        assert!(gm.supports_kernel_lock());

        let gm = GuestMemory::new_multi_region(
            "multi-mixed",
            SIZE_1MB as u64,
            vec![
                Some(ToggleLockMapping::new(SIZE_1MB / 2, true)),
                Some(ToggleLockMapping::new(SIZE_1MB / 2, false)),
            ],
        )
        .unwrap();
        assert!(!gm.supports_kernel_lock());
    }
}

#[cfg(test)]
mod lock_mode_tests {
    use super::*;
    use sparse_mmap::SparseMapping;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    struct LockMapping {
        mapping: SparseMapping,
        user_lockable: bool,
        kernel_lockable: bool,
        user_locks: AtomicUsize,
        kernel_locks: AtomicUsize,
        exposures: AtomicUsize,
        unlocks: AtomicUsize,
    }

    impl LockMapping {
        fn new(user_lockable: bool, kernel_lockable: bool) -> Self {
            let mapping = SparseMapping::new(PAGE_SIZE).unwrap();
            mapping.alloc(0, PAGE_SIZE).unwrap();
            Self {
                mapping,
                user_lockable,
                kernel_lockable,
                user_locks: AtomicUsize::new(0),
                kernel_locks: AtomicUsize::new(0),
                exposures: AtomicUsize::new(0),
                unlocks: AtomicUsize::new(0),
            }
        }

        fn counts(&self) -> [usize; 4] {
            [
                self.user_locks.load(Ordering::Relaxed),
                self.kernel_locks.load(Ordering::Relaxed),
                self.exposures.load(Ordering::Relaxed),
                self.unlocks.load(Ordering::Relaxed),
            ]
        }
    }

    // SAFETY: the mapping remains allocated for the full reported range.
    unsafe impl GuestMemoryAccess for LockMapping {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            PAGE_SIZE64
        }

        fn supports_user_lock(&self) -> bool {
            self.user_lockable
        }

        fn supports_kernel_lock(&self) -> bool {
            self.kernel_lockable
        }

        fn lock_user_gpns(&self, _gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
            self.user_locks.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        }

        fn lock_kernel_gpns(&self, _gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
            self.kernel_locks.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        }

        fn expose_va(&self, _address: u64, _len: u64) -> Result<(), GuestMemoryBackingError> {
            self.exposures.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn unlock_gpns(&self, _gpns: &[u64]) {
            self.unlocks.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn check_lock_modes(memory: &GuestMemory, backings: &[Arc<LockMapping>], gpns: &[u64]) {
        let user_lockable = backings.iter().all(|backing| backing.user_lockable);
        let kernel_lockable = backings.iter().all(|backing| backing.kernel_lockable);
        assert_eq!(memory.supports_user_lock(), user_lockable);
        assert_eq!(memory.supports_kernel_lock(), kernel_lockable);

        for access in [AccessType::Read, AccessType::Write] {
            for kernel in [false, true] {
                let before: Vec<_> = backings.iter().map(|backing| backing.counts()).collect();
                let supported = if kernel {
                    kernel_lockable
                } else {
                    user_lockable
                };
                let result = if kernel {
                    memory.lock_kernel_gpns(access, gpns).map(drop)
                } else {
                    memory.lock_user_gpns(access, gpns).map(drop)
                };
                assert_eq!(result.is_ok(), supported, "{access:?}, kernel={kernel}");
                for (backing, [user, kernel_count, exposures, unlocks]) in
                    backings.iter().zip(before)
                {
                    assert_eq!(
                        backing.counts(),
                        [
                            user + usize::from(supported && !kernel),
                            kernel_count + usize::from(supported && kernel),
                            exposures + usize::from(supported && kernel),
                            unlocks + usize::from(supported),
                        ],
                        "{access:?}, kernel={kernel}"
                    );
                }
            }
        }
    }

    #[test]
    fn arc_preserves_independent_lock_modes() {
        for user in [false, true] {
            for kernel in [false, true] {
                let backing = Arc::new(LockMapping::new(user, kernel));
                let memory = GuestMemory::new("lock-modes", backing.clone());
                assert_eq!(memory.full_mapping().is_some(), user);
                memory.write_plain(0, &0x5au8).unwrap();
                assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0x5a);
                check_lock_modes(&memory, &[backing], &[0]);
            }
        }
    }

    #[test]
    fn subranges_preserve_independent_lock_modes() {
        for user in [false, true] {
            for kernel in [false, true] {
                let backing = Arc::new(LockMapping::new(user, kernel));
                let memory = GuestMemory::new("subrange-lock-modes", backing.clone());
                let range = memory.subrange(0, PAGE_SIZE64, false).unwrap();
                assert_eq!(range.full_mapping().is_some(), user);
                check_lock_modes(&range, std::slice::from_ref(&backing), &[0]);
                let nested = range.subrange(0, PAGE_SIZE64, false).unwrap();
                assert_eq!(nested.full_mapping().is_some(), user);
                check_lock_modes(&nested, &[backing], &[0]);
            }
        }
    }

    #[test]
    fn multi_region_aggregates_lock_modes_independently() {
        let modes = [(false, false), (true, false), (false, true), (true, true)];
        for (first_user, first_kernel) in modes {
            for (second_user, second_kernel) in modes {
                let backings = [
                    Arc::new(LockMapping::new(first_user, first_kernel)),
                    Arc::new(LockMapping::new(second_user, second_kernel)),
                ];
                let memory = GuestMemory::new_multi_region(
                    "multi-lock-modes",
                    PAGE_SIZE64 * 2,
                    backings.iter().cloned().map(Some).collect(),
                )
                .unwrap();
                check_lock_modes(&memory, &backings, &[0, 2]);
            }
        }
    }
}
