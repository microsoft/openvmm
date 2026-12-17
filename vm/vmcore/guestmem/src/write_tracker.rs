// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Invalidate cached results when the guest memory they depend on may have changed.
//!
//! A consumer registers the source bytes with a [`WriteTracker`] and gives its
//! [`WriteObserver`] a way to invalidate the result. The tracker remembers
//! which 4 KiB pages to watch, not which bytes changed or who may write them.
//!
//! A writer can race with registration. Ordinary and cached writes stay in one
//! guest-memory RCU scope while they attempt the write, check the page bitmap,
//! and notify the observer, in that order. Registration marks the pages and
//! publishes the target, then waits for a grace period. By the time it returns,
//! any writer that could have missed either step has finished.
//!
//! Writers can still run while the consumer reads. Read only after registration
//! returns and check the result's validity afterward. This is not an atomic
//! snapshot.

use crate::cached::AccessScope;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::ops::Range;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicPtr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use thiserror::Error;

/// Invalidates results that depend on bytes a writer may have changed.
///
/// The callback runs synchronously inside the writer's guest-memory RCU
/// scope. It must not start another write, register pages, communicate with
/// a remote process, or wait for work that depends on this reader exiting.
/// It must not panic, even when the writer is already unwinding.
pub trait WriteObserver: Send + Sync {
    /// Invalidate observations that overlap `range` before returning.
    ///
    /// If the attempt touches a watched page, `range` covers the entire
    /// attempt in the observer's address space, not just the watched bytes
    /// or the bytes actually written. Even a failed write can change memory.
    fn notify_write(&self, range: Range<u64>);
}

struct Inner {
    observer: Arc<dyn WriteObserver>,
    bitmap: AtomicPtr<Bitmap>,
    state: Mutex<BitmapState>,
}

/// Tracks writes to registered pages on behalf of one [`WriteObserver`].
///
/// Use [`Self::with_offset`] to translate a view's addresses into the
/// observer's address space. All views share a sparse bitmap. Writers check
/// it after attempting the write, without taking the registration lock, and
/// skip the callback if no watched page overlaps the attempt.
///
/// A write can fault inside the guest-memory RCU scope. Prefer eager local
/// mappings: a fault handler that waits for [`Self::register`] to finish
/// would deadlock because registration waits for the writer.
#[derive(Clone)]
pub struct WriteTracker {
    inner: Arc<Inner>,
    offset: u64,
}

impl std::fmt::Debug for WriteTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteTracker")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

/// An invalid write-observation address or registration range.
#[derive(Debug, Error)]
pub enum WriteTrackerError {
    /// An offset or exclusive end cannot be represented.
    #[error("write observer address overflow")]
    AddressOverflow,
    /// A registration must cover a nonempty, ordered range.
    #[error("write watch range must be nonempty and ordered")]
    InvalidRange,
}

/// Keeps the intersecting 4 KiB pages eligible for write notifications.
///
/// Store this with the observer's published invalidation target. Drop it only
/// after that target has been invalidated or removed. Overlapping registrations
/// remain independently active; dropping the last one clears the page's bit.
#[must_use = "retain the registration until its observations are invalidated"]
pub struct WriteRegistration {
    inner: Weak<Inner>,
    pages: Range<u64>,
}

impl Drop for WriteRegistration {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let mut state = inner.state.lock();
            for page in self.pages.clone() {
                let count = state.counts.get_mut(&page).expect("live registration");
                *count -= 1;
                if *count == 0 {
                    state.counts.remove(&page);
                    state
                        .current
                        .word(page)
                        .fetch_and(!(1 << (page % u64::BITS as u64)), Ordering::Release);
                }
            }
        }
    }
}

impl WriteTracker {
    /// Creates a tracker for an observer's address space, initially unwatched.
    pub fn new(observer: Arc<dyn WriteObserver>) -> Self {
        let state = BitmapState::default();
        let bitmap = AtomicPtr::new(Arc::as_ptr(&state.current).cast_mut());
        Self {
            inner: Arc::new(Inner {
                observer,
                bitmap,
                state: Mutex::new(state),
            }),
            offset: 0,
        }
    }

    /// Watches every 4 KiB page that overlaps `range`, relative to this view.
    ///
    /// Once the pages are marked, `publish` must store the [`WriteRegistration`]
    /// with the target to invalidate and make that target visible to the
    /// observer before returning. Synchronize publication with the observer's
    /// lookup. Do not hold locks the callback needs across `register`.
    ///
    /// After `publish` returns, `register` waits one guest-memory RCU grace
    /// period for writes and callbacks that might have missed the new target.
    /// Other writers can invalidate it even before `register` returns.
    ///
    /// Wait for `register` to return before reading the source bytes. Check
    /// that the target is still valid after reading, before using the result.
    /// Registration neither excludes writers nor captures an atomic snapshot.
    ///
    /// # Panics
    ///
    /// Panics if called inside a guest-memory RCU scope, including a write
    /// callback or [`crate::cached::with_access`].
    pub fn register<T>(
        &self,
        range: Range<u64>,
        publish: impl FnOnce(WriteRegistration) -> T,
    ) -> Result<T, WriteTrackerError> {
        if range.is_empty() {
            return Err(WriteTrackerError::InvalidRange);
        }
        let start = self
            .offset
            .checked_add(range.start)
            .ok_or(WriteTrackerError::AddressOverflow)?;
        let end = self
            .offset
            .checked_add(range.end)
            .ok_or(WriteTrackerError::AddressOverflow)?;
        let pages = start / crate::PAGE_SIZE64..(end - 1) / crate::PAGE_SIZE64 + 1;
        self.inner.state.lock().watch(&pages, &self.inner.bitmap);
        let registration = WriteRegistration {
            inner: Arc::downgrade(&self.inner),
            pages,
        };
        let observation = publish(registration);
        let mut retired = RetiredBitmaps {
            inner: &self.inner,
            bitmaps: std::mem::take(&mut self.inner.state.lock().retired),
        };
        crate::rcu().synchronize_blocking();
        retired.bitmaps.clear();
        Ok(observation)
    }

    /// Creates a descriptor whose address zero is `offset` in this descriptor.
    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteTrackerError> {
        Ok(Self {
            inner: self.inner.clone(),
            offset: self
                .offset
                .checked_add(offset)
                .ok_or(WriteTrackerError::AddressOverflow)?,
        })
    }

    /// Whether descriptors share their callback and address-space origin.
    pub fn same_domain(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) && self.offset == other.offset
    }

    /// Reports a mapping change that has already taken place.
    ///
    /// Only the notification runs under this method's RCU guard. It cannot
    /// protect the earlier change. To make registration wait for a backing
    /// write, wrap both the write and this call in one outer RCU scope.
    /// Empty ranges are ignored and overflow returns an error without notifying.
    pub fn notify_write(&self, address: u64, len: usize) -> Result<(), WriteTrackerError> {
        if len != 0 {
            self.validate_end(
                address
                    .checked_add(len as u64)
                    .ok_or(WriteTrackerError::AddressOverflow)?,
            )?;
            crate::cached::with_access(|scope| {
                self.scoped(scope).begin_write(address, len).finish();
            });
        }
        Ok(())
    }

    /// Validates a backing-relative exclusive end in the observer's address space.
    #[inline]
    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteTrackerError> {
        self.offset
            .checked_add(end)
            .ok_or(WriteTrackerError::AddressOverflow)?;
        Ok(())
    }

    #[inline]
    pub(crate) fn scoped<'a>(&'a self, _scope: &'a AccessScope) -> ScopedWriteTracker<'a> {
        ScopedWriteTracker {
            tracker: self,
            _scope: PhantomData,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ScopedWriteTracker<'a> {
    tracker: &'a WriteTracker,
    _scope: PhantomData<&'a AccessScope>,
}

impl<'a> ScopedWriteTracker<'a> {
    /// The nonempty range must fit a backing whose full translation was checked
    /// at construction, or have been checked by `WriteTracker::notify_write`.
    #[inline]
    pub(crate) fn begin_write(self, address: u64, len: usize) -> WriteAttempt<'a> {
        let start = self.tracker.offset + address;
        WriteAttempt {
            tracker: Some(self),
            range: start..start + len as u64,
        }
    }

    #[inline]
    fn bitmap(self) -> &'a Bitmap {
        // SAFETY: this capability borrows the RCU scope and cannot cross threads.
        // Published directories remain owned until a subsequent grace period.
        unsafe { &*self.tracker.inner.bitmap.load(Ordering::Acquire) }
    }
}

pub(crate) struct WriteAttempt<'a> {
    tracker: Option<ScopedWriteTracker<'a>>,
    range: Range<u64>,
}

impl WriteAttempt<'_> {
    #[inline]
    pub(crate) fn unobserved() -> Self {
        Self {
            tracker: None,
            range: 0..0,
        }
    }

    // Complete explicitly so the normal path does not go through drop glue.
    #[inline(always)]
    pub(crate) fn finish(self) {
        std::mem::ManuallyDrop::new(self).notify();
    }

    #[inline(always)]
    fn notify(&self) {
        if let Some(tracker) = self.tracker
            && tracker.bitmap().intersects(self.range.clone())
        {
            tracker.tracker.inner.notify_interested(self.range.clone());
        }
    }
}

impl Drop for WriteAttempt<'_> {
    #[cold]
    fn drop(&mut self) {
        self.notify();
    }
}

// Each lazily allocated 512-byte chunk covers 16 MiB of guest addresses.
const WORDS_PER_CHUNK: usize = 64;
const PAGES_PER_CHUNK: u64 = WORDS_PER_CHUNK as u64 * u64::BITS as u64;

#[derive(Clone)]
struct BitmapChunk {
    index: u64,
    words: Arc<[AtomicU64; WORDS_PER_CHUNK]>,
}

#[derive(Default)]
struct Bitmap {
    chunks: Vec<BitmapChunk>,
}

impl Bitmap {
    fn word(&self, page: u64) -> &AtomicU64 {
        &self
            .words(page / PAGES_PER_CHUNK)
            .expect("registered bitmap chunk")
            [((page % PAGES_PER_CHUNK) / u64::BITS as u64) as usize]
    }

    #[inline(never)]
    fn words(&self, index: u64) -> Option<&[AtomicU64; WORDS_PER_CHUNK]> {
        let slot = self.chunks.partition_point(|chunk| chunk.index < index);
        self.chunks
            .get(slot)
            .filter(|chunk| chunk.index == index)
            .map(|chunk| chunk.words.as_ref())
    }

    /// The range must be nonempty and non-wrapping.
    #[inline]
    fn intersects(&self, range: Range<u64>) -> bool {
        let first = range.start / crate::PAGE_SIZE64;
        let last = (range.end - 1) / crate::PAGE_SIZE64;
        if first == last {
            return self.words(first / PAGES_PER_CHUNK).is_some_and(|words| {
                words[((first / u64::BITS as u64) % WORDS_PER_CHUNK as u64) as usize]
                    .load(Ordering::Acquire)
                    & (1 << (first % u64::BITS as u64))
                    != 0
            });
        }
        self.intersects_pages(first, last)
    }

    #[inline(never)]
    fn intersects_pages(&self, first: u64, last: u64) -> bool {
        let start = self
            .chunks
            .partition_point(|chunk| chunk.index < first / PAGES_PER_CHUNK);
        for chunk in &self.chunks[start..] {
            if chunk.index > last / PAGES_PER_CHUNK {
                break;
            }
            let base = chunk.index * PAGES_PER_CHUNK;
            let lo = first.max(base) - base;
            let hi = last.min(base + PAGES_PER_CHUNK - 1) - base;
            for word in lo / u64::BITS as u64..=hi / u64::BITS as u64 {
                let left = if word == lo / u64::BITS as u64 {
                    lo % u64::BITS as u64
                } else {
                    0
                };
                let right = if word == hi / u64::BITS as u64 {
                    hi % u64::BITS as u64
                } else {
                    u64::BITS as u64 - 1
                };
                let mask = (u64::MAX << left) & (u64::MAX >> (u64::BITS as u64 - 1 - right));
                if chunk.words[word as usize].load(Ordering::Acquire) & mask != 0 {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct BitmapState {
    current: Arc<Bitmap>,
    retired: Vec<Arc<Bitmap>>,
    counts: BTreeMap<u64, usize>,
}

impl BitmapState {
    fn watch(&mut self, pages: &Range<u64>, bitmap: &AtomicPtr<Bitmap>) {
        let mut replacement = None;
        for index in pages.start / PAGES_PER_CHUNK..=(pages.end - 1) / PAGES_PER_CHUNK {
            if self
                .current
                .chunks
                .binary_search_by_key(&index, |c| c.index)
                .is_err()
            {
                let chunks = replacement.get_or_insert_with(|| self.current.chunks.clone());
                let slot = chunks.partition_point(|chunk| chunk.index < index);
                chunks.insert(
                    slot,
                    BitmapChunk {
                        index,
                        words: Arc::new(std::array::from_fn(|_| AtomicU64::new(0))),
                    },
                );
            }
        }
        if let Some(chunks) = replacement {
            let next = Arc::new(Bitmap { chunks });
            bitmap.store(Arc::as_ptr(&next).cast_mut(), Ordering::Release);
            self.retired
                .push(std::mem::replace(&mut self.current, next));
        }
        for page in pages.clone() {
            let count = self.counts.entry(page).or_default();
            *count = count
                .checked_add(1)
                .expect("live registrations fit in usize");
            self.current
                .word(page)
                .fetch_or(1 << (page % u64::BITS as u64), Ordering::Release);
        }
    }
}

impl Inner {
    #[cold]
    fn notify_interested(&self, range: Range<u64>) {
        self.observer.notify_write(range);
    }
}

struct RetiredBitmaps<'a> {
    inner: &'a Inner,
    bitmaps: Vec<Arc<Bitmap>>,
}

impl Drop for RetiredBitmaps<'_> {
    fn drop(&mut self) {
        // A panic before the grace period completes must not free old readers'
        // directories. A later successful registration can reclaim them.
        if !self.bitmaps.is_empty() {
            self.inner.state.lock().retired.append(&mut self.bitmaps);
        }
    }
}

#[cfg(test)]
mod tests;
