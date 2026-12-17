// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! One-shot notifications for writes to pages selected by the backing owner.
//!
//! The bitmap has one bit per 4 KiB page and a fixed extent. The owner arms a
//! page before reading bytes it wants to cache. A write attempt atomically clears
//! those bits after touching memory and calls the owner if any were armed.
//! The callback must invalidate everything it observes on the notified pages.
//! Guestmem owns no watches, validity tokens, registrations, or cache policy.
//!
//! Arming and clearing are acquire/release read-modify-writes, even when a bit
//! was already clear. A write either precedes the arm and is ordered before the
//! owner's read, or consumes the armed bit and notifies before returning.
//! Concurrent writes can still invalidate a result after its bytes were read.

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use thiserror::Error;

/// Receives one-shot page invalidations after writes or backing changes.
pub trait WriteObserver: Send + Sync {
    /// Supply the fixed bitmap for this backing's observer address range.
    /// Aliases or replacement backings can return a shared bitmap, but all
    /// views sharing its bits must notify the same invalidation domain.
    fn write_bitmap(&self, range: Range<u64>) -> Result<WriteBitmap, WriteNotifierError> {
        WriteBitmap::new(range)
    }

    /// Invalidate all observations on every page touched by `range`.
    ///
    /// The range is page-wide, clipped to the notifier's extent, and can include
    /// bytes that did not change. The callback runs before the write returns,
    /// including after partial failure, and must not panic during unwind.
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
    pub fn new(range: Range<u64>) -> Result<Self, WriteNotifierError> {
        if range.start > range.end {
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
    /// Repeated arms coalesce; there is no registration count or drop action.
    pub fn arm(&self, range: Range<u64>) -> Result<(), WriteNotifierError> {
        if range.start > range.end {
            return Err(WriteNotifierError::InvalidRange);
        }
        self.validate_end(range.end)?;
        if !range.is_empty() {
            let range = self.offset + range.start..self.offset + range.end;
            for (word, mask) in self.words(range) {
                word.fetch_or(mask, Ordering::AcqRel);
            }
        }
        Ok(())
    }

    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteNotifierError> {
        self.validate_end(offset)?;
        Ok(Self {
            inner: self.inner.clone(),
            offset: self.offset + offset,
        })
    }

    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteNotifierError> {
        self.offset
            .checked_add(end)
            .filter(|&end| end <= self.inner.range.end)
            .ok_or(WriteNotifierError::OutOfRange)?;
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
            armed |= word.fetch_and(!mask, Ordering::AcqRel) & mask != 0;
        }
        if armed {
            let start = (range.start & !(crate::PAGE_SIZE64 - 1)).max(self.inner.range.start);
            let end = ((range.end - 1) | (crate::PAGE_SIZE64 - 1))
                .saturating_add(1)
                .min(self.inner.range.end);
            Some(start..end)
        } else {
            None
        }
    }
}

/// A backing's notification filter and the callback to invoke when it is armed.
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

    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteNotifierError> {
        Ok(Self {
            bitmap: self.bitmap.with_offset(offset)?,
            observer: self.observer.clone(),
        })
    }

    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteNotifierError> {
        self.bitmap.validate_end(end)
    }

    pub fn notify_write(&self, address: u64, len: usize) -> Result<(), WriteNotifierError> {
        if len != 0 {
            let end = address
                .checked_add(len as u64)
                .ok_or(WriteNotifierError::OutOfRange)?;
            self.validate_end(end)?;
            self.begin_write(address, len).finish();
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn begin_write(&self, address: u64, len: usize) -> WriteAttempt<'_> {
        let start = self.bitmap.offset + address;
        WriteAttempt {
            notifier: Some(self),
            range: start..start + len as u64,
        }
    }

    #[inline]
    fn notify(&self, range: Range<u64>) {
        if let Some(range) = self.bitmap.consume(range) {
            self.observer.notify_write(range);
        }
    }
}

pub(crate) struct WriteAttempt<'a> {
    notifier: Option<&'a WriteNotifier>,
    range: Range<u64>,
}

impl WriteAttempt<'_> {
    #[inline]
    pub(crate) fn unobserved() -> Self {
        Self {
            notifier: None,
            range: 0..0,
        }
    }

    #[inline(always)]
    pub(crate) fn finish(self) {
        std::mem::ManuallyDrop::new(self).notify();
    }

    #[inline(always)]
    fn notify(&self) {
        if let Some(notifier) = self.notifier {
            notifier.notify(self.range.clone());
        }
    }
}

impl Drop for WriteAttempt<'_> {
    #[cold]
    fn drop(&mut self) {
        self.notify();
    }
}

#[cfg(test)]
mod tests;
