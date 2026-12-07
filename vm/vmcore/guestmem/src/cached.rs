// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cached access to bounded guest-memory ranges.
//!
//! A backing must explicitly opt in to direct access. Otherwise operations use
//! ordinary fallible [`GuestMemory`] access. Sparse backings report range
//! readiness separately from the lifetime of their VA reservation.
//!
//! One scope can access several caches without entering RCU for every operation:
//!
//! ```
//! use guestmem::cached::with_access;
//! use guestmem::GuestMemory;
//!
//! let mem = GuestMemory::allocate(4096);
//! let mut cache = mem.cache_range(0, 4096);
//! with_access(|scope| {
//!     let access = cache.access(scope);
//!     access.write_plain(8, &42u64)?;
//!     assert_eq!(access.read_plain::<u64>(8)?, 42);
//!     Ok::<_, guestmem::GuestMemoryError>(())
//! })?;
//! # Ok::<_, guestmem::GuestMemoryError>(())
//! ```

use crate::AccessType;
use crate::GuestMemory;
use crate::GuestMemoryBackingError;
use crate::GuestMemoryError;
use crate::GuestMemoryErrorKind;
use crate::GuestMemoryOperation;
use crate::OutOfRange;
use crate::SendPtrU8;
use parking_lot::Mutex;
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// Which directions of a range are ready for direct cached access.
#[derive(Debug, Copy, Clone)]
pub struct CachePermissions {
    pub read: bool,
    pub write: bool,
}

impl CachePermissions {
    /// Direct access is unavailable; use ordinary GuestMemory operations.
    pub const NONE: Self = Self {
        read: false,
        write: false,
    };

    /// Both directions are directly accessible, subject to access bitmaps.
    pub const READ_WRITE: Self = Self {
        read: true,
        write: true,
    };
}

/// A prepared translation, usable only after admission and bitmap validation.
#[derive(Debug, Copy, Clone)]
pub struct CacheMapping {
    pub pointer: NonNull<u8>,
    pub permissions: CachePermissions,
}

impl CacheMapping {
    /// Describes a translation whose lifetime is managed by its backing.
    pub fn new(pointer: NonNull<u8>, permissions: CachePermissions) -> Self {
        Self {
            pointer,
            permissions,
        }
    }
}

/// Backing-specific resources owned by one registered cached range.
///
/// The backing is selected once, using its backing-relative address and length.
/// Resources needed to keep a translation pinned belong in this object and can
/// be replaced on refresh or released on drop. GuestMemory calls `refresh`
/// exclusively, with no view of the previous translation still borrowing it.
///
/// The unsafe [`crate::GuestMemoryAccess`] implementation that returns this
/// registration must uphold the translation and invalidation contracts.
pub trait RegisteredRange: Send + 'static {
    /// Releases resources for the current translation without unregistering.
    ///
    /// Called before refresh, on rejected admission, and on registration drop.
    /// It must tolerate an absent translation and must not wait for RCU readers.
    /// Backings with independently managed mappings can leave this as a no-op.
    fn release_mapping(&mut self) {}

    /// Prepares the bound range's current pointer and permissions.
    ///
    /// Return `None` when a contiguous translation is unavailable or unready.
    /// The caller holds guestmem RCU. Ordinary acquisition/retries are allowed
    /// only when they can make progress independently of its grace period.
    fn refresh(&mut self, scope: &AccessScope, address: u64, len: usize) -> Option<CacheMapping>;
}

/// A movable, non-cloneable registration that owns its backing-specific state.
pub struct CacheRegistration {
    state: SendPtrU8,
    inner: Arc<RegistrationInner<dyn RegisteredRange>>,
    invalidation: Arc<CacheInvalidation>,
}

struct RegistrationInner<T: ?Sized> {
    state: AtomicU64,
    start: u64,
    end: u64,
    backing: UnsafeCell<T>,
}

// SAFETY: the unique CacheRegistration exclusively accesses `backing` through
// &mut self. Registry readers access only immutable bounds and atomic state.
unsafe impl<T: Send + ?Sized> Sync for RegistrationInner<T> {}

impl std::fmt::Debug for CacheRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheRegistration")
            .field("start", &self.inner.start)
            .field("end", &self.inner.end)
            .finish_non_exhaustive()
    }
}

impl CacheRegistration {
    /// Registers a backing-relative range without preparing or pinning it.
    ///
    /// The validity word and `backing` share one stable allocation. Returns
    /// `None` if the range overflows. Dropping the handle unregisters it and
    /// releases the backing-specific resources.
    pub fn new(
        invalidation: Arc<CacheInvalidation>,
        address: u64,
        len: usize,
        backing: impl RegisteredRange,
    ) -> Option<Self> {
        let inner: Arc<RegistrationInner<dyn RegisteredRange>> = Arc::new(RegistrationInner {
            state: AtomicU64::new(0),
            start: address,
            end: address.checked_add(len as u64)?,
            backing: UnsafeCell::new(backing),
        });
        let state = SendPtrU8(NonNull::from(&inner.state).cast());
        invalidation
            .registrations
            .lock()
            .push(Arc::downgrade(&inner));
        Some(Self {
            state,
            inner,
            invalidation,
        })
    }

    /// Registers a translation that remains fixed for the backing's lifetime.
    ///
    /// `mapping.pointer` addresses the first byte of this range, not the
    /// backing's base. Access bitmaps still restrict its permissions.
    pub fn mapped(
        invalidation: Arc<CacheInvalidation>,
        address: u64,
        len: usize,
        mapping: CacheMapping,
    ) -> Option<Self> {
        Self::new(
            invalidation,
            address,
            len,
            MappedRange {
                pointer: SendPtrU8(mapping.pointer),
                permissions: mapping.permissions,
            },
        )
    }

    #[inline]
    fn state(&self) -> &AtomicU64 {
        // SAFETY: `inner` owns the stable atomic whose address was cached by new.
        // Keeping its address avoids dynamic trait-layout work on warm readers.
        unsafe { self.state.0.cast::<AtomicU64>().as_ref() }
    }

    fn backing(&mut self) -> &mut dyn RegisteredRange {
        // SAFETY: this handle is not cloneable, its inner allocation is private,
        // and registry readers never access the backing-specific state.
        unsafe { &mut *self.inner.backing.get() }
    }

    fn refresh(&mut self, scope: &AccessScope) -> Option<CacheMapping> {
        let address = self.inner.start;
        let len = (self.inner.end - address) as usize;
        self.backing().refresh(scope, address, len)
    }
}

impl Drop for CacheRegistration {
    fn drop(&mut self) {
        // Backend cleanup may invalidate or unwind; unregister before calling it.
        let key = Arc::downgrade(&self.inner);
        {
            let mut registrations = self.invalidation.registrations.lock();
            let index = registrations
                .iter()
                .position(|entry| entry.ptr_eq(&key))
                .expect("cache range was registered");
            registrations.swap_remove(index);
        }
        self.backing().release_mapping();
    }
}

struct MappedRange {
    pointer: SendPtrU8,
    permissions: CachePermissions,
}

impl RegisteredRange for MappedRange {
    fn refresh(
        &mut self,
        _scope: &AccessScope,
        _address: u64,
        _len: usize,
    ) -> Option<CacheMapping> {
        Some(CacheMapping::new(self.pointer.0, self.permissions))
    }
}

/// Backing-owned registry whose ranges carry reader-local validation state.
#[derive(Debug, Default)]
pub struct CacheInvalidation {
    registrations: Mutex<Vec<Weak<RegistrationInner<dyn RegisteredRange>>>>,
}

const READ: u64 = 1;
const WRITE: u64 = 2;
const READY: u64 = 4;
const REFRESHING: u64 = 8;

impl CacheInvalidation {
    /// Publishes an invalidation without waiting for readers.
    ///
    /// The backing must close access admission before this call, then await
    /// [`crate::rcu()`]'s grace period outside reader-needed locks/services
    /// before retiring the old backing. Already acquired views can continue
    /// using their pointers until their enclosing scope ends.
    ///
    /// Call again after preparing newly accessible backing or permissions.
    pub fn invalidate(&self) {
        self.invalidate_matching(|_| true);
    }

    /// Invalidates registrations overlapping this half-open backing range.
    pub fn invalidate_range(&self, range: std::ops::Range<u64>) {
        if range.is_empty() {
            return;
        }
        self.invalidate_matching(|entry| {
            entry.start < entry.end && entry.start < range.end && range.start < entry.end
        });
    }

    fn invalidate_matching(
        &self,
        matches: impl Fn(&RegistrationInner<dyn RegisteredRange>) -> bool,
    ) {
        for entry in self.registrations.lock().iter().filter_map(Weak::upgrade) {
            if matches(&entry) {
                entry.state.store(0, Ordering::Release);
            }
        }
    }
}

/// Evidence that the current thread is inside a cached-access RCU scope.
///
/// The scope and views borrowed from it cannot cross threads or escape:
///
/// ```compile_fail
/// use guestmem::{cached::with_access, GuestMemory};
/// let mem = GuestMemory::allocate(4096);
/// let mut cache = mem.cache_range(0, 4096);
/// let escaped = with_access(|scope| cache.access(scope));
/// escaped.read_plain::<u64>(0).unwrap();
/// ```
///
/// ```compile_fail
/// use guestmem::{cached::with_access, GuestMemory};
/// let mem = GuestMemory::allocate(4096);
/// let mut cache = mem.cache_range(0, 4096);
/// with_access(|scope| {
///     let access = cache.access(scope);
///     std::thread::scope(|threads| {
///         threads.spawn(|| access.read_plain::<u64>(0));
///     });
/// });
/// ```
///
/// ```compile_fail
/// use guestmem::{cached::with_access, GuestMemory};
/// let mem = GuestMemory::allocate(4096);
/// let mut cache = mem.cache_range(0, 4096);
/// with_access(|scope| {
///     let first = cache.access(scope);
///     let second = cache.access(scope);
///     first.read_plain::<u64>(0).unwrap();
/// });
/// ```
pub struct AccessScope {
    _thread_bound: PhantomData<*mut ()>,
}

/// Runs bounded synchronous work in one guest-memory RCU critical section.
///
/// Ordinary GuestMemory calls and cache fallbacks are allowed, but must not
/// wait directly or indirectly for this scope's grace period. Do not await or
/// run an unbounded queue-draining loop here. Synchronous acquisition must be
/// able to make progress while the scope remains active.
#[inline]
pub fn with_access<R>(f: impl FnOnce(&AccessScope) -> R) -> R {
    crate::rcu().run(|| {
        f(&AccessScope {
            _thread_bound: PhantomData,
        })
    })
}

/// A persistent bounded range with a lazily replaced translation.
///
/// This object does not hold a read-side critical section. Its backing may
/// retain mapping pins in its registration.
/// Each [`access`](Self::access) checks its registration once for the resulting
/// view. Ranges that cannot use a direct translation retain ordinary per-access
/// handling, including ranges spanning GuestMemory regions or inaccessible memory.
#[derive(Debug, inspect::Inspect)]
#[inspect(skip)]
pub struct CachedRange {
    backing: Option<CachedRangeBacking>,
    memory: GuestMemory,
    gpa: u64,
    len: usize,
    mapping: Option<SendPtrU8>,
}

#[derive(Debug)]
struct CachedRangeBacking {
    registration: CacheRegistration,
    region: usize,
    offset: u64,
}

impl GuestMemory {
    /// Describes a bounded range without locking or faulting in pages.
    ///
    /// Construction does not require the entire range to be accessible or
    /// cacheable. Each access uses a direct translation when available, or
    /// ordinary GuestMemory otherwise, and reports errors for the bytes it uses.
    pub fn cache_range(&self, gpa: u64, len: usize) -> CachedRange {
        let backing =
            self.inner
                .region(gpa, len as u64)
                .ok()
                .and_then(|(_region, offset, index)| {
                    self.inner
                        .imp
                        .register_cache_range(index, offset, len)
                        .map(|registration| CachedRangeBacking {
                            registration,
                            region: index,
                            offset,
                        })
                });
        if backing.is_some() && !cfg!(miri) {
            trycopy::initialize_try_copy();
        }
        CachedRange {
            backing,
            memory: self.clone(),
            gpa,
            len,
            mapping: None,
        }
    }
}

impl CachedRange {
    /// Acquires a view valid until the enclosing RCU scope ends.
    ///
    /// Permission checks are repeated only when the registration is invalidated.
    /// Inaccessible or unsupported direct mappings select the fallible path.
    #[inline]
    pub fn access<'a>(&'a mut self, scope: &'a AccessScope) -> CachedAccess<'a> {
        let (state, mapping) = if let Some(backing) = &self.backing {
            let state = backing.registration.state().load(Ordering::Acquire);
            if state & READY == 0 {
                self.refresh(scope)
            } else {
                (state, self.mapping)
            }
        } else {
            (0, None)
        };
        CachedAccess {
            memory: &self.memory,
            gpa: self.gpa,
            len: self.len,
            read_mapping: if state & READ != 0 {
                mapping.map(|pointer| pointer.0)
            } else {
                None
            },
            write_mapping: if state & WRITE != 0 {
                mapping.map(|pointer| pointer.0)
            } else {
                None
            },
            _scope: PhantomData,
        }
    }

    #[cold]
    fn refresh(&mut self, scope: &AccessScope) -> (u64, Option<SendPtrU8>) {
        self.mapping = None;
        let backing = self.backing.as_mut().expect("cache range was registered");
        backing.registration.backing().release_mapping();
        backing
            .registration
            .state()
            .swap(REFRESHING, Ordering::Acquire);
        let mapping = backing.registration.refresh(scope);
        let region = &self.memory.inner.regions[backing.region];
        let permits = |access| {
            // SAFETY: direct-cache eligibility includes bounds; the backing keeps bitmap
            // storage alive and this is called only inside the RCU scope.
            unsafe {
                region
                    .check_access(access, backing.offset, self.len as u64)
                    .is_ok()
            }
        };
        let mut state = READY;
        if let Some(mapping) = &mapping {
            if mapping.permissions.read && permits(AccessType::Read) {
                state |= READ;
            }
            if mapping.permissions.write && permits(AccessType::Write) {
                state |= WRITE;
            }
        }
        // A writer clears REFRESHING if it invalidates during preparation.
        std::sync::atomic::fence(Ordering::Acquire);
        if backing
            .registration
            .state()
            .compare_exchange(REFRESHING, state, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            state = 0;
        }
        if state & (READ | WRITE) == 0 {
            backing.registration.backing().release_mapping();
        }
        self.mapping = mapping
            .filter(|_| state & (READ | WRITE) != 0)
            .map(|mapping| SendPtrU8(mapping.pointer));
        (state, self.mapping)
    }
}

/// A scoped range view with fallible direct/slow selection per operation.
///
/// Typed and bulk copies retain trycopy's atomicity, unaligned handling, and
/// fault containment. Admitted-pointer faults return errors without retrying
/// ordinary access; unavailable translations retain ordinary fault handling.
pub struct CachedAccess<'a> {
    memory: &'a GuestMemory,
    gpa: u64,
    len: usize,
    read_mapping: Option<NonNull<u8>>,
    write_mapping: Option<NonNull<u8>>,
    _scope: PhantomData<&'a AccessScope>,
}

impl CachedAccess<'_> {
    #[inline]
    fn range(
        &self,
        offset: u64,
        len: usize,
        op: GuestMemoryOperation,
    ) -> Result<(u64, usize), GuestMemoryError> {
        let gpa = self.gpa.wrapping_add(offset);
        if offset <= self.len as u64
            && len <= self.len - offset as usize
            && self
                .gpa
                .checked_add(offset)
                .and_then(|gpa| gpa.checked_add(len as u64))
                .is_some()
        {
            Ok((gpa, offset as usize))
        } else {
            Err(self.memory.wrap_err(
                Some((gpa, len as u64)),
                op,
                GuestMemoryBackingError::new(GuestMemoryErrorKind::OutOfRange, gpa, OutOfRange),
            ))
        }
    }

    /// Reads an object, with the same atomicity guarantees as GuestMemory.
    #[inline]
    pub fn read_plain<T: FromBytes + Immutable + KnownLayout>(
        &self,
        offset: u64,
    ) -> Result<T, GuestMemoryError> {
        let (gpa, offset) = self.range(offset, size_of::<T>(), GuestMemoryOperation::Read)?;
        if let Some(mapping) = self.read_mapping {
            // SAFETY: the range is checked and the scoped pointer was admitted.
            unsafe { trycopy::try_read_volatile(mapping.as_ptr().add(offset).cast::<T>()) }
                .map_err(|fault| self.fault(gpa, size_of::<T>(), GuestMemoryOperation::Read, fault))
        } else {
            self.memory.read_plain(gpa)
        }
    }

    /// Writes an object, with the same atomicity guarantees as GuestMemory.
    #[inline]
    pub fn write_plain<T: IntoBytes + Immutable + KnownLayout>(
        &self,
        offset: u64,
        value: &T,
    ) -> Result<(), GuestMemoryError> {
        let (gpa, offset) = self.range(offset, size_of::<T>(), GuestMemoryOperation::Write)?;
        if let Some(mapping) = self.write_mapping {
            // SAFETY: the range is checked and the scoped pointer was admitted.
            unsafe { trycopy::try_write_volatile(mapping.as_ptr().add(offset).cast::<T>(), value) }
                .map_err(|fault| {
                    self.fault(gpa, size_of::<T>(), GuestMemoryOperation::Write, fault)
                })
        } else {
            self.memory.write_plain(gpa, value)
        }
    }

    /// Copies bytes from the cached range.
    #[inline]
    pub fn read_at(&self, offset: u64, dest: &mut [u8]) -> Result<(), GuestMemoryError> {
        let len = dest.len();
        let (gpa, offset) = self.range(offset, len, GuestMemoryOperation::Read)?;
        if let Some(mapping) = self.read_mapping {
            // SAFETY: both buffers cover dest.len() bytes.
            unsafe { trycopy::try_copy(mapping.as_ptr().add(offset), dest.as_mut_ptr(), len) }
                .map_err(|fault| self.fault(gpa, len, GuestMemoryOperation::Read, fault))
        } else {
            self.memory.read_at(gpa, dest)
        }
    }

    /// Copies bytes into the cached range.
    #[inline]
    pub fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), GuestMemoryError> {
        let len = src.len();
        let (gpa, offset) = self.range(offset, len, GuestMemoryOperation::Write)?;
        if let Some(mapping) = self.write_mapping {
            // SAFETY: both buffers cover src.len() bytes.
            unsafe { trycopy::try_copy(src.as_ptr(), mapping.as_ptr().add(offset), len) }
                .map_err(|fault| self.fault(gpa, len, GuestMemoryOperation::Write, fault))
        } else {
            self.memory.write_at(gpa, src)
        }
    }

    #[cold]
    fn fault(
        &self,
        gpa: u64,
        len: usize,
        op: GuestMemoryOperation,
        fault: trycopy::MemoryError,
    ) -> GuestMemoryError {
        self.memory.wrap_err(
            Some((gpa, len as u64)),
            op,
            GuestMemoryBackingError::other(gpa.wrapping_add(fault.offset() as u64), fault),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AlignedHeapMemory;
    use crate::GuestMemoryAccess;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use test_with_tracing::test;

    #[test]
    fn cleanup_unwind_does_not_leave_a_registration_behind() {
        struct PanickingRange;

        impl RegisteredRange for PanickingRange {
            fn release_mapping(&mut self) {
                panic!("backend cleanup failed");
            }

            fn refresh(
                &mut self,
                _scope: &AccessScope,
                _address: u64,
                _len: usize,
            ) -> Option<CacheMapping> {
                None
            }
        }

        let invalidation = Arc::new(CacheInvalidation::default());
        let registration =
            CacheRegistration::new(invalidation.clone(), 0, 16, PanickingRange).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(registration);
        }));
        assert!(result.is_err());
        assert!(invalidation.registrations.lock().is_empty());
        invalidation.invalidate();
    }

    #[test]
    fn registrations_follow_movable_ranges_and_unregister_on_drop() {
        let backing = MovingMemory::new();
        backing.memories[0].write_plain(64, &11u64).unwrap();
        backing.memories[0].write_plain(128, &22u64).unwrap();
        let memory = GuestMemory::new("registered", backing.clone());
        let mut ranges = vec![memory.cache_range(64, 16), memory.cache_range(128, 16)];
        ranges.reserve(64);
        assert_eq!(backing.invalidation.registrations.lock().len(), 2);
        with_access(|scope| {
            assert_eq!(ranges[0].access(scope).read_plain::<u64>(0).unwrap(), 11);
            assert_eq!(ranges[1].access(scope).read_plain::<u64>(0).unwrap(), 22);
        });
        let checks = backing.checks.load(Ordering::Relaxed);
        backing.invalidation.invalidate_range(64..80);
        with_access(|scope| {
            assert_eq!(ranges[1].access(scope).read_plain::<u64>(0).unwrap(), 22);
            assert_eq!(backing.checks.load(Ordering::Relaxed), checks);
            assert_eq!(ranges[0].access(scope).read_plain::<u64>(0).unwrap(), 11);
            assert_eq!(backing.checks.load(Ordering::Relaxed), checks + 1);
        });
        assert_eq!(backing.registrations.load(Ordering::Relaxed), 2);
        ranges.remove(0);
        assert_eq!(backing.invalidation.registrations.lock().len(), 1);
        drop(ranges);
        assert!(backing.invalidation.registrations.lock().is_empty());
    }

    #[test]
    fn registrations_can_race_invalidation_and_unregistration() {
        let backing = Arc::new(AlignedHeapMemory::new(crate::PAGE_SIZE));
        let invalidation = backing.cache_invalidation.clone();
        let memory = GuestMemory::new("concurrent-registrations", backing);
        memory.write_plain(0, &41u64).unwrap();
        let start = std::sync::Barrier::new(5);
        std::thread::scope(|threads| {
            for _ in 0..4 {
                let memory = &memory;
                let start = &start;
                threads.spawn(move || {
                    start.wait();
                    for _ in 0..64 {
                        let mut range = memory.cache_range(0, 16);
                        with_access(|scope| {
                            assert_eq!(range.access(scope).read_plain::<u64>(0).unwrap(), 41);
                        });
                    }
                });
            }
            start.wait();
            for _ in 0..128 {
                invalidation.invalidate();
            }
        });
        assert!(invalidation.registrations.lock().is_empty());
    }

    #[test]
    fn negative_translations_remain_validated_until_invalidated() {
        #[derive(Clone)]
        struct Unready {
            invalidation: Arc<CacheInvalidation>,
            checks: Arc<AtomicUsize>,
        }

        // SAFETY: this backing never offers a direct pointer.
        unsafe impl GuestMemoryAccess for Unready {
            fn mapping(&self) -> Option<NonNull<u8>> {
                None
            }
            fn max_address(&self) -> u64 {
                crate::PAGE_SIZE64
            }
            fn register_cache_range(&self, address: u64, len: usize) -> Option<CacheRegistration> {
                if address.checked_add(len as u64)? > self.max_address() {
                    return None;
                }
                CacheRegistration::new(self.invalidation.clone(), address, len, self.clone())
            }
        }

        impl RegisteredRange for Unready {
            fn refresh(
                &mut self,
                _scope: &AccessScope,
                _address: u64,
                _len: usize,
            ) -> Option<CacheMapping> {
                self.checks.fetch_add(1, Ordering::Relaxed);
                None
            }
        }

        let backing = Arc::new(Unready {
            invalidation: Arc::new(CacheInvalidation::default()),
            checks: Arc::new(AtomicUsize::new(0)),
        });
        let memory = GuestMemory::new("unready-registered", backing.clone());
        let mut range = memory.cache_range(0, 16);
        assert!(
            CacheRegistration::new(
                backing.invalidation.clone(),
                u64::MAX,
                2,
                backing.as_ref().clone(),
            )
            .is_none()
        );
        assert_eq!(backing.checks.load(Ordering::Relaxed), 0);
        with_access(|scope| {
            let _ = range.access(scope);
            let _ = range.access(scope);
            assert_eq!(backing.checks.load(Ordering::Relaxed), 1);
            backing.invalidation.invalidate();
            let _ = range.access(scope);
            assert_eq!(backing.checks.load(Ordering::Relaxed), 2);
        });
        let mut empty = memory.cache_range(64, 0);
        with_access(|scope| {
            let _ = empty.access(scope);
            let checks = backing.checks.load(Ordering::Relaxed);
            backing.invalidation.invalidate_range(0..128);
            let _ = empty.access(scope);
            assert_eq!(backing.checks.load(Ordering::Relaxed), checks);
            backing.invalidation.invalidate();
            let _ = empty.access(scope);
            assert_eq!(backing.checks.load(Ordering::Relaxed), checks + 1);
        });
    }

    struct OwnedAllocation {
        _memory: AlignedHeapMemory,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for OwnedAllocation {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[derive(Clone)]
    struct OwnedMemory {
        invalidation: Arc<CacheInvalidation>,
        drops: Arc<AtomicUsize>,
        pins: Arc<AtomicUsize>,
        race: Arc<AtomicBool>,
    }

    // Exercise an over-aligned, non-Sync payload behind the erased allocation.
    #[repr(align(128))]
    struct OwnedRange {
        backing: OwnedMemory,
        allocation: Option<OwnedAllocation>,
        refreshes: std::cell::Cell<usize>,
    }

    // SAFETY: registered ranges own their allocations and views borrow them.
    unsafe impl GuestMemoryAccess for OwnedMemory {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }

        fn max_address(&self) -> u64 {
            crate::PAGE_SIZE64
        }

        fn register_cache_range(&self, address: u64, len: usize) -> Option<CacheRegistration> {
            if address.checked_add(len as u64)? > self.max_address() {
                return None;
            }
            CacheRegistration::new(
                self.invalidation.clone(),
                address,
                len,
                OwnedRange {
                    backing: self.clone(),
                    allocation: None,
                    refreshes: std::cell::Cell::new(0),
                },
            )
        }
    }

    impl RegisteredRange for OwnedRange {
        fn release_mapping(&mut self) {
            if self.allocation.take().is_some() {
                self.backing.invalidation.invalidate();
            }
        }

        fn refresh(
            &mut self,
            _scope: &AccessScope,
            address: u64,
            _len: usize,
        ) -> Option<CacheMapping> {
            self.refreshes.set(self.refreshes.get() + 1);
            assert_eq!(
                self.backing.drops.load(Ordering::Relaxed),
                self.backing.pins.fetch_add(1, Ordering::Relaxed),
                "replacing a translation must not require a second pin slot"
            );
            let memory = AlignedHeapMemory::new(crate::PAGE_SIZE);
            // SAFETY: the range was checked against the owned allocation.
            let pointer = unsafe { memory.mapping()?.add(address as usize) };
            if self.backing.race.swap(false, Ordering::Relaxed) {
                self.backing.invalidation.invalidate();
            }
            self.allocation = Some(OwnedAllocation {
                _memory: memory,
                drops: self.backing.drops.clone(),
            });
            Some(CacheMapping::new(pointer, CachePermissions::READ_WRITE))
        }
    }

    #[test]
    fn registration_owns_pin_until_refresh_or_drop() {
        let invalidation = Arc::new(CacheInvalidation::default());
        let drops = Arc::new(AtomicUsize::new(0));
        let memory = GuestMemory::new(
            "owned-mapping",
            OwnedMemory {
                invalidation: invalidation.clone(),
                drops: drops.clone(),
                pins: Arc::new(AtomicUsize::new(0)),
                race: Arc::new(AtomicBool::new(false)),
            },
        );
        let mut range = memory.cache_range(64, 16);
        assert_eq!(invalidation.registrations.lock().len(), 1);
        with_access(|scope| {
            let access = range.access(scope);
            assert_eq!(drops.load(Ordering::Relaxed), 0);
            access.write_plain(0, &41u64).unwrap();
        });
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        with_access(|scope| {
            assert_eq!(range.access(scope).read_plain::<u64>(0).unwrap(), 41);
            invalidation.invalidate();
            let replacement = range.access(scope);
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(replacement.read_plain::<u64>(0).unwrap(), 0);
            drop(range);
            assert_eq!(drops.load(Ordering::Relaxed), 2);
        });
    }

    #[test]
    fn raced_admission_retries_with_the_same_registration() {
        let drops = Arc::new(AtomicUsize::new(0));
        let invalidation = Arc::new(CacheInvalidation::default());
        let memory = GuestMemory::new(
            "raced-owned-mapping",
            OwnedMemory {
                invalidation: invalidation.clone(),
                drops: drops.clone(),
                pins: Arc::new(AtomicUsize::new(0)),
                race: Arc::new(AtomicBool::new(true)),
            },
        );
        let mut range = memory.cache_range(0, 16);
        with_access(|scope| {
            let access = range.access(scope);
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert!(access.read_plain::<u64>(0).is_err());
            assert_eq!(invalidation.registrations.lock().len(), 1);
            range.access(scope).write_plain(0, &42u64).unwrap();
            assert_eq!(drops.load(Ordering::Relaxed), 1);
        });
        drop(range);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert!(invalidation.registrations.lock().is_empty());
    }

    #[derive(Clone)]
    struct MovingMemory {
        memories: [GuestMemory; 2],
        pointers: [SendPtrU8; 2],
        active: Arc<AtomicUsize>,
        registrations: Arc<AtomicUsize>,
        checks: Arc<AtomicUsize>,
        invalidation: Arc<CacheInvalidation>,
    }

    impl MovingMemory {
        fn new() -> Arc<Self> {
            let heaps = [0; 2].map(|_| Arc::new(AlignedHeapMemory::new(crate::PAGE_SIZE)));
            let pointers = heaps
                .each_ref()
                .map(|heap| SendPtrU8(heap.mapping().unwrap()));
            Arc::new(Self {
                memories: heaps.map(|heap| GuestMemory::new("moving-allocation", heap)),
                pointers,
                active: Arc::new(AtomicUsize::new(0)),
                registrations: Arc::new(AtomicUsize::new(0)),
                checks: Arc::new(AtomicUsize::new(0)),
                invalidation: Arc::new(CacheInvalidation::default()),
            })
        }

        fn switch(&self, active: usize) {
            self.invalidation.invalidate();
            self.active.store(active, Ordering::Release);
            self.invalidation.invalidate();
        }
    }

    // SAFETY: both allocations remain accessible for the backing's lifetime;
    // translation changes invalidate all aliases before returning.
    unsafe impl GuestMemoryAccess for MovingMemory {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }
        fn max_address(&self) -> u64 {
            crate::PAGE_SIZE64
        }
        fn register_cache_range(&self, address: u64, len: usize) -> Option<CacheRegistration> {
            if address.checked_add(len as u64)? > self.max_address() {
                return None;
            }
            self.registrations.fetch_add(1, Ordering::Relaxed);
            CacheRegistration::new(self.invalidation.clone(), address, len, self.clone())
        }
    }

    impl RegisteredRange for MovingMemory {
        fn refresh(
            &mut self,
            _scope: &AccessScope,
            address: u64,
            len: usize,
        ) -> Option<CacheMapping> {
            self.checks.fetch_add(1, Ordering::Relaxed);
            if address.checked_add(len as u64)? > self.max_address() {
                return None;
            }
            let active = self.active.load(Ordering::Acquire);
            // SAFETY: bounds were checked and both allocations remain owned.
            let pointer = unsafe { self.pointers[active].0.add(address as usize) };
            Some(CacheMapping::new(pointer, CachePermissions::READ_WRITE))
        }
    }

    #[test]
    fn invalidation_replaces_pointers_without_a_linear_mapping() {
        let backing = MovingMemory::new();
        backing.memories[0].write_plain(0, &11u32).unwrap();
        backing.memories[1].write_plain(0, &22u32).unwrap();
        let memory = GuestMemory::new("moving", backing.clone());
        let mut range = memory.cache_range(0, 64);
        let mut alias = memory.clone().cache_range(0, 64);
        with_access(|scope| {
            let old = range.access(scope);
            assert_eq!(old.read_plain::<u32>(0).unwrap(), 11);
            backing.switch(1);
            assert_eq!(old.read_plain::<u32>(0).unwrap(), 11);
            assert_eq!(alias.access(scope).read_plain::<u32>(0).unwrap(), 22);
        });
        with_access(|scope| {
            let new = range.access(scope);
            assert_eq!(new.read_plain::<u32>(0).unwrap(), 22);
            new.write_plain(0, &99u32).unwrap();
        });
        assert_eq!(backing.memories[0].read_plain::<u32>(0).unwrap(), 11);
        assert_eq!(backing.memories[1].read_plain::<u32>(0).unwrap(), 99);
        let checks = backing.checks.load(Ordering::Relaxed);
        backing.memories[1].write_plain(0, &123u32).unwrap();
        with_access(|scope| {
            assert_eq!(range.access(scope).read_plain::<u32>(0).unwrap(), 123);
            assert_eq!(alias.access(scope).read_plain::<u32>(0).unwrap(), 123);
        });
        assert_eq!(backing.checks.load(Ordering::Relaxed), checks);
        assert_eq!(backing.registrations.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn dynamic_ranges_keep_their_region_and_relative_offset() {
        let first = MovingMemory::new();
        let last = MovingMemory::new();
        first.memories[0].write_plain(64, &11u32).unwrap();
        last.memories[0].write_plain(64, &22u32).unwrap();
        last.memories[1].write_plain(64, &33u32).unwrap();
        let memory = GuestMemory::new_multi_region(
            "dynamic-regions",
            4 * crate::PAGE_SIZE64,
            vec![Some(first.clone()), None, Some(last.clone())],
        )
        .unwrap();
        let mut first_range = memory.cache_range(64, 16);
        let mut last_range = memory.cache_range(8 * crate::PAGE_SIZE64 + 64, 16);
        with_access(|scope| {
            assert_eq!(first_range.access(scope).read_plain::<u32>(0).unwrap(), 11);
            assert_eq!(last_range.access(scope).read_plain::<u32>(0).unwrap(), 22);
        });
        let first_checks = first.checks.load(Ordering::Relaxed);
        last.switch(1);
        with_access(|scope| {
            assert_eq!(last_range.access(scope).read_plain::<u32>(0).unwrap(), 33);
            assert_eq!(first_range.access(scope).read_plain::<u32>(0).unwrap(), 11);
        });
        assert_eq!(first.checks.load(Ordering::Relaxed), first_checks);
        assert_eq!(first.registrations.load(Ordering::Relaxed), 1);
        assert_eq!(last.registrations.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn raced_refresh_falls_back_before_using_an_unready_pointer() {
        #[derive(Clone)]
        struct RacingMemory {
            memory: GuestMemory,
            pointer: SendPtrU8,
            unready: Arc<sparse_mmap::SparseMapping>,
            invalidation: Arc<CacheInvalidation>,
            race: Arc<AtomicBool>,
            replacement: Arc<AtomicBool>,
            ready: Arc<AtomicBool>,
            ordinary_accesses: Arc<AtomicUsize>,
        }

        // SAFETY: the ordinary allocation and both VA reservations stay alive.
        // Replacing a cache translation closes readiness and invalidates before
        // publishing the unready pointer. Ordinary access remains available.
        unsafe impl GuestMemoryAccess for RacingMemory {
            fn mapping(&self) -> Option<NonNull<u8>> {
                None
            }
            fn max_address(&self) -> u64 {
                crate::PAGE_SIZE64
            }
            fn register_cache_range(&self, address: u64, len: usize) -> Option<CacheRegistration> {
                if address.checked_add(len as u64)? > self.max_address() {
                    return None;
                }
                CacheRegistration::new(self.invalidation.clone(), address, len, self.clone())
            }
            unsafe fn read_fallback(
                &self,
                address: u64,
                dest: *mut u8,
                len: usize,
            ) -> Result<(), GuestMemoryBackingError> {
                self.ordinary_accesses.fetch_add(1, Ordering::Relaxed);
                // SAFETY: the caller supplies the destination for this read.
                let dest = unsafe { std::slice::from_raw_parts_mut(dest, len) };
                self.memory
                    .read_at(address, dest)
                    .map_err(|error| GuestMemoryBackingError::other(address, error))
            }
            unsafe fn write_fallback(
                &self,
                address: u64,
                src: *const u8,
                len: usize,
            ) -> Result<(), GuestMemoryBackingError> {
                self.ordinary_accesses.fetch_add(1, Ordering::Relaxed);
                // SAFETY: the caller supplies initialized source bytes.
                let src = unsafe { std::slice::from_raw_parts(src, len) };
                self.memory
                    .write_at(address, src)
                    .map_err(|error| GuestMemoryBackingError::other(address, error))
            }
        }

        impl RegisteredRange for RacingMemory {
            fn refresh(
                &mut self,
                _scope: &AccessScope,
                address: u64,
                _len: usize,
            ) -> Option<CacheMapping> {
                let permissions = if self.ready.load(Ordering::Acquire) {
                    CachePermissions::READ_WRITE
                } else {
                    CachePermissions::NONE
                };
                if self.race.swap(false, Ordering::Relaxed) {
                    self.ready.store(false, Ordering::Release);
                    self.invalidation.invalidate();
                    self.replacement.store(true, Ordering::Release);
                }
                let pointer = if self.replacement.load(Ordering::Acquire) {
                    self.unready.as_ptr().cast::<u8>()
                } else {
                    self.pointer.0.as_ptr()
                };
                Some(CacheMapping::new(
                    NonNull::new(pointer.wrapping_add(address as usize))?,
                    permissions,
                ))
            }
        }

        let heap = Arc::new(AlignedHeapMemory::new(crate::PAGE_SIZE));
        let pointer = SendPtrU8(heap.mapping().unwrap());
        let ordinary = GuestMemory::new("race-ordinary", heap);
        ordinary.write_plain(4, &123u32).unwrap();
        let backing = Arc::new(RacingMemory {
            memory: ordinary,
            pointer,
            unready: Arc::new(sparse_mmap::SparseMapping::new(crate::PAGE_SIZE).unwrap()),
            invalidation: Arc::new(CacheInvalidation::default()),
            race: Arc::new(AtomicBool::new(true)),
            replacement: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            ordinary_accesses: Arc::new(AtomicUsize::new(0)),
        });
        let memory = GuestMemory::new("raced-refresh", backing.clone());
        let mut range = memory.cache_range(0, 64);
        with_access(|scope| {
            let access = range.access(scope);
            assert_eq!(access.read_plain::<u32>(4).unwrap(), 123);
            access.write_plain(4, &456u32).unwrap();
            assert!(access.read_mapping.is_none());
            assert!(access.write_mapping.is_none());
        });
        assert_eq!(backing.ordinary_accesses.load(Ordering::Relaxed), 2);
        assert!(!backing.ready.load(Ordering::Acquire));
        with_access(|scope| {
            assert_eq!(range.access(scope).read_plain::<u32>(4).unwrap(), 456);
        });
        assert_eq!(backing.ordinary_accesses.load(Ordering::Relaxed), 3);

        backing.replacement.store(false, Ordering::Release);
        backing.ready.store(true, Ordering::Release);
        backing.invalidation.invalidate();
        let mut expected = 456;
        for value in [789, 987] {
            with_access(|scope| {
                let access = range.access(scope);
                assert!(access.read_mapping.is_some());
                assert!(access.write_mapping.is_some());
                assert_eq!(access.read_plain::<u32>(4).unwrap(), expected);
                access.write_plain(4, &value).unwrap();
            });
            expected = value;
        }
        assert_eq!(backing.ordinary_accesses.load(Ordering::Relaxed), 3);
        assert_eq!(backing.memory.read_plain::<u32>(4).unwrap(), 987);
    }

    #[test]
    fn admitted_faults_return_errors_without_ordinary_retry() {
        fn assert_fault(error: GuestMemoryError, gpa: u64) {
            assert_eq!(error.kind(), GuestMemoryErrorKind::Other);
            assert!(error.to_string().contains(&format!("{gpa:#x}")));
            let mut source: &(dyn std::error::Error + 'static) = &error;
            while !source.is::<trycopy::MemoryError>() {
                source = source.source().expect("trycopy fault source");
            }
        }
        let memory = GuestMemory::allocate(2 * crate::PAGE_SIZE);
        let gpa = crate::PAGE_SIZE64;
        memory.write_plain(gpa, &[7u8; 64]).unwrap();
        let mut cache = memory.cache_range(gpa, 64);
        let faulting = sparse_mmap::SparseMapping::new(crate::PAGE_SIZE).unwrap();
        let pointer = NonNull::new(faulting.as_ptr().cast()).unwrap();
        with_access(|scope| {
            let mut access = cache.access(scope);
            // Inject an unbacked pointer without violating the real backing's
            // admission contract.
            access.read_mapping = Some(pointer);
            access.write_mapping = Some(pointer);
            assert_fault(access.read_plain::<u32>(4).unwrap_err(), gpa + 4);
            assert_fault(access.write_plain(4, &99u32).unwrap_err(), gpa + 4);
            assert_fault(access.read_plain::<u64>(16).unwrap_err(), gpa + 16);
            assert_fault(access.write_plain(16, &99u64).unwrap_err(), gpa + 16);
            let mut bytes = [0xff; 5];
            assert_fault(access.read_at(32, &mut bytes).unwrap_err(), gpa + 32);
            assert_eq!(bytes, [0xff; 5]);
            assert_fault(access.write_at(32, &[1; 5]).unwrap_err(), gpa + 32);
        });
        assert_eq!(memory.read_plain::<[u8; 64]>(gpa).unwrap(), [7; 64]);
    }

    #[test]
    fn bounded_unaligned_and_cross_page_access() {
        let memory = GuestMemory::allocate(3 * crate::PAGE_SIZE);
        let start = crate::PAGE_SIZE64 - 3;
        let mut cache = memory.cache_range(start, 32);
        with_access(|scope| {
            let access = cache.access(scope);
            assert!(access.read_mapping.is_some());
            assert!(access.write_mapping.is_some());
            access.write_plain(1, &0x1122334455667788u64).unwrap();
            assert_eq!(access.read_plain::<u64>(1).unwrap(), 0x1122334455667788);
            access.write_at(15, &[3; 17]).unwrap();
            let mut data = [0; 17];
            access.read_at(15, &mut data).unwrap();
            assert_eq!(data, [3; 17]);
            assert_eq!(
                access.write_plain(31, &0xffffu16).unwrap_err().kind(),
                GuestMemoryErrorKind::OutOfRange
            );
            assert!(access.read_plain::<u8>(32).is_err());
            assert!(access.read_plain::<u8>(u64::MAX).is_err());
            assert!(access.write_at(31, &[9; 2]).is_err());
            access.read_at(32, &mut []).unwrap();
            access.write_at(32, &[]).unwrap();
        });
        assert_eq!(memory.read_plain::<u8>(start + 31).unwrap(), 3);
        assert_eq!(memory.read_plain::<u8>(start + 32).unwrap(), 0);
    }

    #[test]
    fn uncacheable_extents_defer_errors_without_wrapping_addresses() {
        let memory = GuestMemory::allocate(crate::PAGE_SIZE);
        memory.write_plain(0, &123u32).unwrap();
        let mut partial = memory.cache_range(crate::PAGE_SIZE64 - 8, 32);
        let mut huge = memory.cache_range(0, usize::MAX);
        let mut wrapping = memory.cache_range(u64::MAX - 3, 16);
        with_access(|scope| {
            let partial = partial.access(scope);
            partial.write_plain(0, &456u32).unwrap();
            assert_eq!(partial.read_plain::<u32>(0).unwrap(), 456);
            assert!(partial.read_plain::<u32>(8).is_err());
            assert!(partial.write_plain(8, &789u32).is_err());
            assert!(partial.read_plain::<u8>(32).is_err());
            let huge = huge.access(scope);
            assert_eq!(huge.read_plain::<u32>(0).unwrap(), 123);
            assert!(huge.read_plain::<u32>(crate::PAGE_SIZE64).is_err());
            let wrapping = wrapping.access(scope);
            assert!(wrapping.read_plain::<u32>(4).is_err());
            assert!(wrapping.write_plain(4, &999u32).is_err());
            assert!(wrapping.read_plain::<u64>(0).is_err());
            let mut dest = [0xff; 4];
            assert!(wrapping.read_at(4, &mut dest).is_err());
            assert_eq!(dest, [0xff; 4]);
            assert!(wrapping.write_at(4, &[9; 4]).is_err());
        });
        assert_eq!(memory.read_plain::<u32>(0).unwrap(), 123);
        assert_eq!(
            memory.read_plain::<u32>(crate::PAGE_SIZE64 - 8).unwrap(),
            456
        );
    }

    struct FallbackMemory {
        memory: GuestMemory,
        fail_write: AtomicBool,
    }

    // SAFETY: only fallback operations are exposed, with the caller's buffers.
    unsafe impl GuestMemoryAccess for FallbackMemory {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }
        fn max_address(&self) -> u64 {
            crate::PAGE_SIZE64
        }
        unsafe fn read_fallback(
            &self,
            address: u64,
            dest: *mut u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            // SAFETY: the tests supply unaliased destination buffers.
            let dest = unsafe { std::slice::from_raw_parts_mut(dest, len) };
            self.memory
                .read_at(address, dest)
                .map_err(|err| GuestMemoryBackingError::other(address, err))
        }
        unsafe fn write_fallback(
            &self,
            address: u64,
            src: *const u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            if self.fail_write.load(Ordering::Relaxed) {
                return Err(GuestMemoryBackingError::other(
                    address,
                    std::io::Error::other("injected cached fallback failure"),
                ));
            }
            // SAFETY: the tests supply initialized source buffers.
            let src = unsafe { std::slice::from_raw_parts(src, len) };
            self.memory
                .write_at(address, src)
                .map_err(|err| GuestMemoryBackingError::other(address, err))
        }
    }

    #[test]
    fn pointerless_fallback_and_nested_ordinary_access() {
        let backing = Arc::new(FallbackMemory {
            memory: GuestMemory::allocate(crate::PAGE_SIZE),
            fail_write: AtomicBool::new(false),
        });
        let memory = GuestMemory::new("fallback", backing.clone());
        let mut cache = memory.cache_range(128, 16);
        with_access(|scope| {
            let access = cache.access(scope);
            access.write_plain(0, &1234u32).unwrap();
            assert_eq!(access.read_plain::<u32>(0).unwrap(), 1234);
            access.write_at(4, &[4, 5, 6]).unwrap();
            let mut data = [0; 3];
            access.read_at(4, &mut data).unwrap();
            assert_eq!(data, [4, 5, 6]);
            assert_eq!(memory.read_plain::<u32>(128).unwrap(), 1234);
            backing.fail_write.store(true, Ordering::Relaxed);
            let error = access.write_plain(0, &99u32).unwrap_err();
            let mut source: &dyn std::error::Error = &error;
            while let Some(next) = source.source() {
                source = next;
            }
            assert_eq!(source.to_string(), "injected cached fallback failure");
            assert!(access.write_at(0, &[9]).is_err());
            assert_eq!(access.read_plain::<u32>(0).unwrap(), 1234);
        });
    }

    #[test]
    fn multi_region_and_subrange_fallback() {
        let size = crate::PAGE_SIZE64;
        let memory = GuestMemory::new_multi_region(
            "regions",
            4 * size,
            vec![
                Some(AlignedHeapMemory::new(size as usize)),
                None,
                Some(AlignedHeapMemory::new(size as usize)),
            ],
        )
        .unwrap();
        let mut first = memory.cache_range(64, 16);
        let mut last = memory.cache_range(8 * size + 64, 16);
        let subrange = memory.subrange(8 * size + 64, 16, false).unwrap();
        let mut subrange_cache = subrange.cache_range(0, 16);
        with_access(|scope| {
            let first = first.access(scope);
            let last = last.access(scope);
            let subrange = subrange_cache.access(scope);
            first.write_plain(0, &11u64).unwrap();
            last.write_plain(0, &22u64).unwrap();
            assert_eq!(first.read_plain::<u64>(0).unwrap(), 11);
            assert_eq!(subrange.read_plain::<u64>(0).unwrap(), 22);
            subrange.write_plain(8, &123u32).unwrap();
            assert_eq!(subrange.read_plain::<u32>(8).unwrap(), 123);
        });
        let mut hole = memory.cache_range(4 * size, 1);
        let mut crossing = memory.cache_range(size - 1, 2);
        with_access(|scope| {
            assert!(hole.access(scope).read_plain::<u8>(0).is_err());
            let crossing = crossing.access(scope);
            assert_eq!(crossing.read_plain::<u8>(0).unwrap(), 0);
            assert!(crossing.read_plain::<u8>(1).is_err());
            assert!(crossing.read_plain::<u16>(0).is_err());
        });
    }

    #[test]
    fn unwind_exits_scope() {
        let memory = GuestMemory::allocate(4096);
        let mut cache = memory.cache_range(0, 8);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_access(|scope| {
                cache.access(scope).write_plain(0, &7u64).unwrap();
                panic!("scope unwind");
            });
        }));
        assert!(unwind.is_err());
        crate::rcu().synchronize_blocking();
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 7));
    }

    #[cfg(feature = "bitmap")]
    mod bitmap {
        use super::*;
        use crate::BitmapInfo;
        use sparse_mmap::SparseMapping;
        use std::future::Future;
        use std::sync::atomic::AtomicU8;
        use std::sync::mpsc;
        use std::task::Context;
        use std::task::Poll;
        use std::task::Waker;
        use std::time::Duration;
        use test_with_tracing::test;

        struct RevocableMemory {
            mapping: SparseMapping,
            read: AtomicU8,
            write: AtomicU8,
            invalidation: Arc<CacheInvalidation>,
        }

        impl RevocableMemory {
            fn new() -> Arc<Self> {
                let mapping = SparseMapping::new(2 * crate::PAGE_SIZE).unwrap();
                mapping.alloc(0, mapping.len()).unwrap();
                Arc::new(Self {
                    mapping,
                    read: AtomicU8::new(3),
                    write: AtomicU8::new(3),
                    invalidation: Arc::new(CacheInvalidation::default()),
                })
            }
        }

        // SAFETY: admitted pages remain mapped through the grace period;
        // permissions are closed before invalidation and retirement.
        unsafe impl GuestMemoryAccess for RevocableMemory {
            fn mapping(&self) -> Option<NonNull<u8>> {
                NonNull::new(self.mapping.as_ptr().cast())
            }
            fn max_address(&self) -> u64 {
                self.mapping.len() as u64
            }
            fn register_cache_range(&self, address: u64, len: usize) -> Option<CacheRegistration> {
                if address.checked_add(len as u64)? > self.max_address() {
                    return None;
                }
                // SAFETY: the range fits in the stable VA reservation.
                let pointer = unsafe { self.mapping()?.add(address as usize) };
                CacheRegistration::mapped(
                    self.invalidation.clone(),
                    address,
                    len,
                    CacheMapping::new(pointer, CachePermissions::READ_WRITE),
                )
            }
            fn access_bitmap(&self) -> Option<BitmapInfo> {
                Some(BitmapInfo {
                    read_bitmap: NonNull::from(&self.read).cast(),
                    write_bitmap: NonNull::from(&self.write).cast(),
                    bit_offset: 0,
                })
            }
        }

        #[test]
        fn held_reader_delays_revocation_and_regrant_refreshes() {
            let backing = RevocableMemory::new();
            let memory = GuestMemory::new("revocable", backing.clone());
            let mut cache = memory.cache_range(0, 64);
            let mut alias = memory.clone().cache_range(0, 64);
            let (closed_send, closed_recv) = mpsc::channel();
            let (exited_send, exited_recv) = mpsc::channel();
            std::thread::scope(|threads| {
                with_access(|scope| {
                    let access = cache.access(scope);
                    access.write_plain(0, &123u32).unwrap();
                    let backing = backing.clone();
                    threads.spawn(move || {
                        backing.read.store(0, Ordering::Relaxed);
                        backing.write.store(0, Ordering::Relaxed);
                        backing.invalidation.invalidate();
                        let mut drain = std::pin::pin!(crate::rcu().synchronize(async |_| {
                            std::future::pending::<()>().await;
                        }));
                        let mut cx = Context::from_waker(Waker::noop());
                        assert!(matches!(drain.as_mut().poll(&mut cx), Poll::Pending));
                        closed_send.send(()).unwrap();
                        exited_recv.recv_timeout(Duration::from_secs(5)).unwrap();
                        assert!(matches!(drain.as_mut().poll(&mut cx), Poll::Ready(())));
                        backing.mapping.unmap(0, backing.mapping.len()).unwrap();
                    });
                    closed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
                    access.write_plain(0, &456u32).unwrap();
                    assert_eq!(access.read_plain::<u32>(0).unwrap(), 456);
                    let denied = alias.access(scope);
                    assert!(denied.read_plain::<u64>(0).is_err());
                    assert!(denied.write_plain(0, &0u64).is_err());
                });
                exited_send.send(()).unwrap();
            });
            with_access(|scope| assert!(cache.access(scope).read_plain::<u64>(0).is_err()));
            backing.mapping.alloc(0, backing.mapping.len()).unwrap();
            backing.mapping.write_at(0, &789u64.to_ne_bytes()).unwrap();
            backing.read.store(3, Ordering::Relaxed);
            backing.write.store(3, Ordering::Relaxed);
            backing.invalidation.invalidate();
            with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 789));
        }

        #[test]
        fn direction_and_cross_page_permissions() {
            let backing = RevocableMemory::new();
            let memory = GuestMemory::new("permissions", backing.clone());
            let mut cache = memory.cache_range(0, 16);
            with_access(|scope| cache.access(scope).write_plain(0, &42u64).unwrap());
            backing.write.store(0, Ordering::Relaxed);
            backing.invalidation.invalidate();
            crate::rcu().synchronize_blocking();
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 42);
                assert!(access.write_plain(0, &0u64).is_err());
            });
            backing.write.store(3, Ordering::Relaxed);
            backing.read.store(2, Ordering::Relaxed);
            backing.invalidation.invalidate();
            crate::rcu().synchronize_blocking();
            with_access(|scope| {
                let access = cache.access(scope);
                assert!(access.read_plain::<u64>(0).is_err());
                access.write_plain(0, &99u64).unwrap();
            });
            backing.read.store(1, Ordering::Relaxed);
            backing.write.store(1, Ordering::Relaxed);
            backing.invalidation.invalidate();
            crate::rcu().synchronize_blocking();
            let mut crossing = memory.cache_range(crate::PAGE_SIZE64 - 1, 2);
            with_access(|scope| {
                let access = crossing.access(scope);
                access.write_plain(0, &7u8).unwrap();
                assert_eq!(access.read_plain::<u8>(0).unwrap(), 7);
                assert!(access.read_plain::<u8>(1).is_err());
                assert!(access.read_plain::<u16>(0).is_err());
                assert!(access.write_plain(0, &99u16).is_err());
            });
        }

        #[test]
        fn independent_caches_refresh_during_concurrent_permission_changes() {
            let backing = RevocableMemory::new();
            let memory = GuestMemory::new("shared-cache", backing.clone());
            memory.write_plain(0, &42u64).unwrap();
            let mut cache = memory.cache_range(0, 64);
            let start = std::sync::Barrier::new(5);
            std::thread::scope(|threads| {
                for _ in 0..4 {
                    let mut cache = memory.cache_range(0, 64);
                    let start = &start;
                    threads.spawn(move || {
                        start.wait();
                        for _ in 0..256 {
                            with_access(|scope| {
                                let access = cache.access(scope);
                                assert_eq!(access.read_plain::<u64>(0).unwrap(), 42);
                                let _ = access.write_plain(0, &42u64);
                            });
                        }
                    });
                }
                start.wait();
                for _ in 0..4 {
                    backing.write.store(0, Ordering::Relaxed);
                    backing.invalidation.invalidate();
                    crate::rcu().synchronize_blocking();
                    with_access(|scope| {
                        assert!(cache.access(scope).write_plain(0, &99u64).is_err());
                    });
                    backing.write.store(3, Ordering::Relaxed);
                    backing.invalidation.invalidate();
                }
            });
        }
    }
}
