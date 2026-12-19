// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Notifies a caller when guest memory pages are written so it can invalidate
//! cached copies of those bytes, such as translated code.
//!
//! A [`WriteBitmap`] keeps one armed bit per 4 KiB page over a fixed address
//! range. A consumer installs the state its callback will invalidate, arms the
//! pages it cares about, reads the bytes, and checks whether the callback ran.
//! Writes atomically clear touched bits after attempting the write and call
//! [`WriteObserver::notify_write`] before returning if any were armed,
//! including after partial errors. Notifications are one-shot per page—the
//! consumer owns all watches, cache policy, and callback-state synchronization.
//! Delivery is not guaranteed if a write unwinds.

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use thiserror::Error;

/// Receives one-shot page invalidations after writes or backing changes.
pub trait WriteObserver: Send + Sync {
    /// Supply a fixed bitmap covering `range`, with its address origin at
    /// `range.start`. A larger shared bitmap is allowed; `range` requests
    /// coverage rather than restricting the returned descriptor.
    /// Aliases or replacement backings can return a shared bitmap, but all
    /// views sharing its bits must notify the same invalidation domain.
    fn write_bitmap(&self, range: Range<u64>) -> Result<WriteBitmap, WriteNotifierError>;

    /// Invalidate all observations on every page touched by `range`.
    ///
    /// The range is page-wide, clipped to the shared bitmap's extent, and can
    /// include bytes that did not change. The callback runs before the write returns,
    /// including after partial failure. Delivery is not guaranteed if the write
    /// unwinds.
    /// It can run inside an existing cached-memory RCU scope and must not wait
    /// for that domain or for work that requires this access to finish.
    fn notify_write(&self, range: Range<u64>);
}

struct Bitmap {
    range: Range<u64>,
    bits: Box<[AtomicU64]>,
}

/// A fixed one-bit-per-page notification filter with backing-relative addresses.
#[derive(Clone)]
pub struct WriteBitmap {
    inner: Arc<Bitmap>,
    offset: u64,
}

impl std::fmt::Debug for WriteBitmap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteBitmap")
            .field("range", &self.inner.range)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error)]
pub enum WriteNotifierError {
    #[error("invalid write notification range")]
    InvalidRange,
    #[error("write notification address is outside the backing")]
    OutOfRange,
    #[error("backing has no write notification bitmap")]
    Unobserved,
    #[error("allocating write notification bitmap")]
    Allocation(#[from] std::collections::TryReserveError),
}

impl WriteBitmap {
    /// Allocate an initially unarmed bitmap for this observer address range.
    /// Address zero in the returned descriptor corresponds to `range.start`.
    /// Neither endpoint may have its high bit set.
    pub fn new(range: Range<u64>) -> Result<Self, WriteNotifierError> {
        if range.start > range.end || range.end >= 1 << 63 {
            return Err(WriteNotifierError::InvalidRange);
        }
        let pages = if range.is_empty() {
            0
        } else {
            (range.end - 1) / crate::PAGE_SIZE64 - range.start / crate::PAGE_SIZE64 + 1
        };
        let words = usize::try_from(pages.div_ceil(u64::BITS as u64))
            .map_err(|_| WriteNotifierError::OutOfRange)?;
        let mut bits = Vec::new();
        bits.try_reserve_exact(words)?;
        bits.resize_with(words, || AtomicU64::new(0));
        Ok(Self {
            offset: range.start,
            inner: Arc::new(Bitmap {
                range,
                bits: bits.into_boxed_slice(),
            }),
        })
    }

    /// Request the next write notification for every page overlapping `range`.
    ///
    /// Install the state that the callback will invalidate before arming.
    /// Synchronize access to that state independently of the bitmap.
    /// Repeated arms coalesce; there is no registration count or drop action.
    pub fn arm(&self, range: Range<u64>) -> Result<(), WriteNotifierError> {
        if range.start > range.end {
            return Err(WriteNotifierError::InvalidRange);
        }
        self.validate_end(range.end)?;
        if !range.is_empty() {
            let range = self.offset + range.start..self.offset + range.end;
            for (word, mask) in self.words(range) {
                // Acquire completed writes before the owner's subsequent reads.
                word.fetch_or(mask, Ordering::Acquire);
            }
        }
        Ok(())
    }

    /// Shift the address origin without creating a separately bounded view.
    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteNotifierError> {
        self.validate_end(offset)?;
        Ok(Self {
            inner: self.inner.clone(),
            offset: self.offset + offset,
        })
    }

    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteNotifierError> {
        if end > self.inner.range.end - self.offset {
            return Err(WriteNotifierError::OutOfRange);
        }
        Ok(())
    }

    #[inline]
    fn words(&self, range: Range<u64>) -> impl Iterator<Item = (&AtomicU64, u64)> {
        let first = range.start / crate::PAGE_SIZE64 - self.inner.range.start / crate::PAGE_SIZE64;
        let last =
            (range.end - 1) / crate::PAGE_SIZE64 - self.inner.range.start / crate::PAGE_SIZE64;
        (first / 64..=last / 64).map(move |index| {
            let low = if index == first / 64 { first % 64 } else { 0 };
            let high = if index == last / 64 { last % 64 } else { 63 };
            let mask = (u64::MAX << low) & (u64::MAX >> (63 - high));
            (&self.inner.bits[index as usize], mask)
        })
    }

    #[inline]
    fn consume(&self, range: Range<u64>) -> Option<Range<u64>> {
        let mut armed = false;
        for (word, mask) in self.words(range.clone()) {
            // Release the mutation even if no notification was armed.
            armed |= word.fetch_and(!mask, Ordering::Release) & mask != 0;
        }
        if armed {
            let start = (range.start & !(crate::PAGE_SIZE64 - 1)).max(self.inner.range.start);
            let end = (((range.end - 1) | (crate::PAGE_SIZE64 - 1)) + 1).min(self.inner.range.end);
            Some(start..end)
        } else {
            None
        }
    }
}

/// A backing's notification filter and the callback to invoke when it is armed.
/// Memory-access bounds are enforced by the backing or `GuestMemory`, not here.
#[derive(Clone)]
pub struct WriteNotifier {
    bitmap: WriteBitmap,
    observer: Arc<dyn WriteObserver>,
}

impl std::fmt::Debug for WriteNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteNotifier")
            .field("bitmap", &self.bitmap)
            .finish_non_exhaustive()
    }
}

impl WriteNotifier {
    /// Pair the observer's bitmap with its callback.
    ///
    /// `range` specifies the required coverage and address origin. If the
    /// observer supplies a larger bitmap, this notifier can use its remaining
    /// extent; it does not retain `range` as a separate backing-size limit.
    pub fn new(
        range: Range<u64>,
        observer: Arc<dyn WriteObserver>,
    ) -> Result<Self, WriteNotifierError> {
        if range.start > range.end {
            return Err(WriteNotifierError::InvalidRange);
        }
        let bitmap = observer.write_bitmap(range.clone())?;
        if bitmap.offset != range.start {
            return Err(WriteNotifierError::OutOfRange);
        }
        bitmap.validate_end(range.end - range.start)?;
        Ok(Self { bitmap, observer })
    }

    pub fn arm(&self, range: Range<u64>) -> Result<(), WriteNotifierError> {
        self.bitmap.arm(range)
    }

    /// Shift the address origin while retaining the shared bitmap's extent.
    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteNotifierError> {
        Ok(Self {
            bitmap: self.bitmap.with_offset(offset)?,
            observer: self.observer.clone(),
        })
    }

    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteNotifierError> {
        self.bitmap.validate_end(end)
    }

    /// Report a completed write without accessing memory.
    ///
    /// Nonempty ranges are checked against the shared bitmap, not the coverage
    /// requested at construction. The caller must check the actual write
    /// against its backing's bounds before modifying memory.
    pub fn notify_write(&self, address: u64, len: usize) -> Result<(), WriteNotifierError> {
        if len != 0 {
            let end = address
                .checked_add(len as u64)
                .ok_or(WriteNotifierError::OutOfRange)?;
            self.validate_end(end)?;
            self.notify_write_in_range(address, len);
        }
        Ok(())
    }

    /// Notify after a write whose complete range was checked against the backing.
    #[inline]
    pub(crate) fn notify_write_in_range(&self, address: u64, len: usize) {
        if len != 0 {
            let start = self.bitmap.offset + address;
            if let Some(range) = self.bitmap.consume(start..start + len as u64) {
                self.observer.notify_write(range);
            }
        }
    }
}

#[cfg(test)]
mod tests;
